//! 崩溃诊断：核心转储、panic 记录、致命信号记录、健康状态周期日志。
//!
//! 生产环境（musl 静态、panic=abort）下崩溃现场很容易丢失，这里做三件事：
//! 1. 启动时尽量把 `RLIMIT_CORE` 提到硬上限，并打开内核 `exception-trace`，
//!    让段错误既产生 core 文件、也在 dmesg 留下记录；
//! 2. 设置 panic hook，把 panic 信息写入独立崩溃日志（同时保留默认 stderr 输出）；
//! 3. 给 SIGSEGV/SIGBUS/SIGILL/SIGFPE/SIGABRT/SIGSYS 安装信号处理，收到信号时
//!    以 async-signal-safe 的方式写入崩溃日志，然后恢复默认处理重新抛出（触发 core）。

use std::io::Write;
use std::sync::atomic::{AtomicI32, Ordering};

/// 崩溃日志文件描述符（-1 = 未打开）。
static CRASH_FD: AtomicI32 = AtomicI32::new(-1);
/// 崩溃日志路径。
const DEFAULT_CRASH_LOG: &str = "/tmp/ShellCrash/CrashCore-crash.log";

fn crash_log_path() -> String {
    std::env::var("CRASHCORE_CRASH_LOG")
        .ok()
        .filter(|path| !path.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_CRASH_LOG.to_string())
}

/// 打开崩溃日志（append）。返回原始 fd，交给信号处理用。
fn open_crash_log() -> Option<libc::c_int> {
    let path = crash_log_path();
    if let Some(parent) = std::path::Path::new(&path).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .ok()?;
    use std::os::fd::IntoRawFd;
    Some(file.into_raw_fd())
}

/// 尽量把 core dump 大小限制提高到硬上限。
fn enable_core_dumps() {
    unsafe {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_CORE, &mut limit) != 0 {
            return;
        }
        if limit.rlim_cur == limit.rlim_max {
            return;
        }
        let new_limit = libc::rlimit {
            rlim_cur: limit.rlim_max,
            rlim_max: limit.rlim_max,
        };
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &new_limit);
    }
}

/// 打开内核的未处理信号日志（dmesg 里会出现 segfault 记录），尽力而为。
fn enable_exception_trace() {
    let _ = std::fs::write("/proc/sys/debug/exception-trace", "1\n");
}

/// 尽量把 `RLIMIT_NOFILE` 软限制提到硬限制（最多 65535）。
///
/// 内核每条 TCP 连接 / 每条 UDP 流都占 fd；管理器启动内核时通常不会显式 `ulimit -n`，
/// 继承下来的软限制常见是 1024。软限制提不上去时（硬限制也就这么小），下游会按实际
/// 上限收紧流表（见 `nofile_soft_limit`）。
fn raise_nofile_limit() -> u64 {
    unsafe {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return 0;
        }
        let max = limit.rlim_max.min(u64::MAX as libc::rlim_t);
        let target = max.min(65_535);
        if limit.rlim_cur < target {
            let new_limit = libc::rlimit {
                rlim_cur: target,
                rlim_max: limit.rlim_max,
            };
            let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &new_limit);
        }
        read_nofile_limit().unwrap_or(target)
    }
}

/// 当前进程的 `RLIMIT_NOFILE` 软限制（读取失败返回 None）。
pub fn nofile_soft_limit() -> Option<u64> {
    read_nofile_limit()
}

fn read_nofile_limit() -> Option<u64> {
    unsafe {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return None;
        }
        Some(limit.rlim_cur)
    }
}

/// 信号处理：只做 write(2)，不分配内存、不加锁。
extern "C" fn fatal_signal_handler(sig: libc::c_int) {
    let fd = CRASH_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        let mut buffer = [0u8; 64];
        let mut length = 0usize;
        for byte in b"=== fatal signal " {
            buffer[length] = *byte;
            length += 1;
        }
        let mut digits = [0u8; 8];
        let mut count = 0usize;
        let mut value = sig as u32;
        if value == 0 {
            digits[count] = b'0';
            count += 1;
        }
        while value > 0 {
            digits[count] = b'0' + (value % 10) as u8;
            value /= 10;
            count += 1;
        }
        while count > 0 {
            count -= 1;
            buffer[length] = digits[count];
            length += 1;
        }
        for byte in b" ===\n" {
            buffer[length] = *byte;
            length += 1;
        }
        unsafe {
            libc::write(fd, buffer.as_ptr() as *const libc::c_void, length);
        }
    }
    // 恢复默认处理并重新抛出，保证进程按原信号终止（可产生 core）。
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

fn install_signal_handlers() {
    for signal in [
        libc::SIGSEGV,
        libc::SIGBUS,
        libc::SIGILL,
        libc::SIGFPE,
        libc::SIGABRT,
        libc::SIGSYS,
    ] {
        unsafe {
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = fatal_signal_handler as *const () as usize;
            action.sa_flags = libc::SA_RESETHAND;
            libc::sigemptyset(&mut action.sa_mask);
            let _ = libc::sigaction(signal, &action, std::ptr::null_mut());
        }
    }
}

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let message = format!("\n=== panic at {} ===\n{}\n", crate::log::timestamp(), info);
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(crash_log_path())
        {
            let _ = file.write_all(message.as_bytes());
            let _ = file.flush();
        }
        // 不调用标准 panic hook（其内部 eprintln! 在 stderr 写失败时会二次 panic）；
        // 直接做不 panic 的 stderr 写入，管理器仍能捕获。
        crate::log::write_raw(&message);
    }));
}

/// 初始化崩溃诊断（在日志初始化之后调用一次）。
pub fn init() {
    enable_core_dumps();
    let nofile = raise_nofile_limit();
    if nofile < 512 {
        crate::log::warn(&format!(
            "crash: RLIMIT_NOFILE soft limit is only {nofile}; connection/flow caps will be tight (raise ulimit -n if possible)"
        ));
    } else {
        crate::log::debug(&format!("crash: RLIMIT_NOFILE soft limit = {nofile}"));
    }
    enable_exception_trace();
    match open_crash_log() {
        Some(fd) => {
            CRASH_FD.store(fd, Ordering::Relaxed);
            crate::log::debug(&format!(
                "crash: diagnostics enabled ({})",
                crash_log_path()
            ));
        }
        None => crate::log::debug("crash: cannot open crash log, diagnostics reduced"),
    }
    install_panic_hook();
    install_signal_handlers();
}

/// 健康状态：RSS / 线程数 / fd 数，用于观察崩溃前的资源趋势。
/// 读取当前进程 VmRSS（kB），供内存兜底使用。
pub fn current_rss_kb() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|value| value.parse().ok());
        }
    }
    None
}

pub fn health_snapshot() -> String {
    let mut rss = String::from("?");
    let mut hwm = String::from("?");
    let mut threads = String::from("?");
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                rss = rest.trim().to_string();
            } else if let Some(rest) = line.strip_prefix("VmHWM:") {
                hwm = rest.trim().to_string();
            } else if let Some(rest) = line.strip_prefix("Threads:") {
                threads = rest.trim().to_string();
            }
        }
    }
    let fds = std::fs::read_dir("/proc/self/fd")
        .map(|entries| entries.filter(|entry| entry.is_ok()).count())
        .unwrap_or(0);
    let (large_allocs, large_frees, large_live_bytes) = crate::allocator::stats();
    format!(
        "rss={rss} hwm={hwm} threads={threads} fds={fds} mmap_alloc={large_allocs} mmap_free={large_frees} mmap_live={large_live_bytes}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_snapshot_contains_fields() {
        let snapshot = health_snapshot();
        assert!(snapshot.contains("rss="), "{snapshot}");
        assert!(snapshot.contains("hwm="), "{snapshot}");
        assert!(snapshot.contains("mmap_alloc="), "{snapshot}");
        assert!(snapshot.contains("threads="), "{snapshot}");
        assert!(snapshot.contains("fds="), "{snapshot}");
    }
}
