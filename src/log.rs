//! 日志输出：格式对齐 sing-box（`+0800 2026-12-04 05:30:00 INFO message`）。

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

static LEVEL: AtomicU8 = AtomicU8::new(2);
static TIMESTAMP: AtomicBool = AtomicBool::new(true);

fn parse_level(level: &str) -> u8 {
    match level.trim().to_ascii_lowercase().as_str() {
        "trace" => 0,
        "debug" => 1,
        "" | "info" => 2,
        "warn" | "warning" => 3,
        "error" => 4,
        "fatal" => 5,
        _ => 2,
    }
}

/// 初始化日志级别与时间戳开关（对应配置里的 `log.level` / `log.timestamp`）。
pub fn init(level: &str, timestamp: bool) {
    LEVEL.store(parse_level(level), Ordering::Relaxed);
    TIMESTAMP.store(timestamp, Ordering::Relaxed);
}

/// 当前时间戳（与日志行同格式），供崩溃日志等场景复用。
pub fn timestamp() -> String {
    let now = chrono::Local::now();
    format!("{} {}", now.format("%z"), now.format("%Y-%m-%d %H:%M:%S"))
}

/// 直接写 stderr（不 panic）：日志写失败（例如磁盘满/管道断开）绝不能导致进程退出。
pub fn write_raw(text: &str) {
    use std::io::Write;
    let stderr = std::io::stderr();
    let mut lock = stderr.lock();
    let _ = lock.write_all(text.as_bytes());
    let _ = lock.flush();
}

fn emit(level: u8, name: &str, message: &str) {
    if level < LEVEL.load(Ordering::Relaxed) {
        return;
    }
    use std::fmt::Write as _;
    let mut line = String::with_capacity(48 + name.len() + message.len());
    if TIMESTAMP.load(Ordering::Relaxed) {
        let now = chrono::Local::now();
        let _ = writeln!(
            line,
            "{} {} {name} {message}",
            now.format("%z"),
            now.format("%Y-%m-%d %H:%M:%S")
        );
    } else {
        let _ = writeln!(line, "{name} {message}");
    }
    write_raw(&line);
}

pub fn trace(message: &str) {
    emit(0, "TRACE", message);
}
pub fn debug(message: &str) {
    emit(1, "DEBUG", message);
}
pub fn info(message: &str) {
    emit(2, "INFO", message);
}
pub fn warn(message: &str) {
    emit(3, "WARN", message);
}
pub fn error(message: &str) {
    emit(4, "ERROR", message);
}
pub fn fatal(message: &str) {
    emit(5, "FATAL", message);
}
