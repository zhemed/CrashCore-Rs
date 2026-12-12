//! 命令行入口，兼容管理器（ShellCrash-Rs）对内核的调用契约。

use std::path::PathBuf;

use crate::config;
use crate::{log, runtime, validate, KERNEL_VERSION};

const HELP_TEXT: &str = "\
CrashCore-Rs (Rust kernel) — 兼容 sing-box 配置子集的内核

用法：
  CrashCore [全局选项] <命令> [命令选项]

命令：
  run          启动内核
  check        校验配置
  format       格式化配置
  version      显示版本
  help         显示帮助

全局选项：
  -D, --directory <目录>           工作目录（相对路径基准）
  -C, --config-directory <目录>    从目录加载并合并多个配置文件
  -c, --config <文件>              从单个文件加载配置
  -h, --help                       显示帮助

支持的配置子集：
  入站  tproxy（TCP+UDP）/ direct（DNS 劫持口）/ mixed（HTTP + SOCKS5，支持认证）
  出站  hysteria2 / direct / block / selector
  DNS   udp/tcp/DoT/DoH 上游 / hosts / fakeip / 本地 .srs 规则集（IPv4-only）
  路由  hijack-dns / sniff / route / reject + final
";

#[derive(Debug, Default)]
pub struct Options {
    pub directory: Option<PathBuf>,
    pub config_directory: Option<PathBuf>,
    pub config: Option<PathBuf>,
    pub command: Option<String>,
}

pub fn run(args: Vec<String>) -> i32 {
    let options = match parse_options(&args) {
        Ok(options) => options,
        Err(err) => {
            eprintln!("error: {err}");
            return 1;
        }
    };
    // sing-box 的 `-D` 语义：切换工作目录（相对路径基准、规则集路径）。
    if let Some(directory) = options.directory.as_deref() {
        if let Err(err) = std::env::set_current_dir(directory) {
            eprintln!(
                "error: change working directory to \"{}\": {err}",
                directory.display()
            );
            return 1;
        }
    }
    match options.command.as_deref() {
        None | Some("help") => {
            print!("{HELP_TEXT}");
            0
        }
        Some("version") => {
            print_version();
            0
        }
        Some("format") => command_format(&options),
        Some("check") => command_check(&options),
        Some("run") => command_run(&options),
        Some(other) => {
            eprintln!("error: unknown command: {other}");
            1
        }
    }
}

fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut options = Options::default();
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        match arg {
            "-h" | "--help" => {
                options.command = Some("help".to_string());
                return Ok(options);
            }
            "-D" | "--directory" => options.directory = Some(take_value(args, &mut index)?),
            "-C" | "--config-directory" => {
                options.config_directory = Some(take_value(args, &mut index)?)
            }
            "-c" | "--config" => options.config = Some(take_value(args, &mut index)?),
            _ if arg.starts_with('-') => return Err(format!("unknown option: {arg}")),
            _ => {
                if options.command.is_some() {
                    return Err(format!("unexpected argument: {arg}"));
                }
                options.command = Some(arg.to_string());
            }
        }
        index += 1;
    }
    Ok(options)
}

fn take_value(args: &[String], index: &mut usize) -> Result<PathBuf, String> {
    *index += 1;
    args.get(*index)
        .map(PathBuf::from)
        .ok_or_else(|| format!("missing value for option: {}", args[*index - 1]))
}

fn load_value(options: &Options) -> anyhow::Result<serde_json::Value> {
    if let Some(file) = options.config.as_deref() {
        return config::load_file_value(file);
    }
    if let Some(dir) = options.config_directory.as_deref() {
        return config::load_dir_value(dir);
    }
    anyhow::bail!("missing config: use -c <file> or -C <directory>")
}

fn load_config(options: &Options) -> anyhow::Result<config::Config> {
    if let Some(file) = options.config.as_deref() {
        return config::load_file(file);
    }
    if let Some(dir) = options.config_directory.as_deref() {
        return config::load_dir(dir);
    }
    anyhow::bail!("missing config: use -c <file> or -C <directory>")
}

/// 默认 worker 线程上限。
///
/// 单条 TCP/UDP 流的处理会在「收包任务 → 流任务 → 回写任务」之间接力，核数 ≥ 3 时这些
/// 任务会被分到不同核上，跨核唤醒/缓存失效反而更贵：实测 8 核机器上 UDP 转发
/// 2 worker 比 8 worker 省约一半 CPU、pps 高约一倍，而 TCP/QUIC 吞吐不变。
const MAX_DEFAULT_WORKERS: usize = 2;

/// 解析 worker 线程数：环境变量优先，否则给内核软中断留一个核，最多 2 个。
fn resolve_worker_threads(raw: Option<&str>, available: usize) -> usize {
    if let Some(workers) = raw
        .and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|workers| *workers > 0)
    {
        return workers;
    }
    available.saturating_sub(1).clamp(1, MAX_DEFAULT_WORKERS)
}

fn print_version() {
    let target = format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS);
    println!("CrashCore-Rs version {KERNEL_VERSION}");
    println!();
    println!("Environment: rust kernel {KERNEL_VERSION} {target}");
    println!("Tags: with_hysteria2,with_tproxy,with_fakeip,with_srs,with_sniff");
    println!("CGO: disabled");
}

fn command_format(options: &Options) -> i32 {
    let value = match load_value(options) {
        Ok(value) => value,
        Err(err) => {
            eprintln!("error: {err:#}");
            return 1;
        }
    };
    match serde_json::to_string_pretty(&value) {
        Ok(text) => {
            println!("{text}");
            0
        }
        Err(err) => {
            eprintln!("error: {err}");
            1
        }
    }
}

fn command_check(options: &Options) -> i32 {
    let config = match load_config(options) {
        Ok(config) => config,
        Err(err) => {
            eprintln!("error: {err:#}");
            return 1;
        }
    };
    match validate::validate(&config) {
        Ok(()) => {
            // 真正加载一遍本地 .srs：validate 只查路径，无法发现文件损坏/格式错误，
            // 否则 run 阶段才 panic/退出，管理器会陷入重启循环。
            if let Err(err) = crate::ruleset::RuleSetStore::load(&config.route) {
                eprintln!("error: {err:#}");
                return 1;
            }
            println!("configuration is valid");
            0
        }
        Err(err) => {
            if let Some(name) = attribute_config_error(options, &err) {
                eprintln!("error: invalid config file \"{name}\": {err:#}");
            } else {
                eprintln!("error: {err:#}");
            }
            1
        }
    }
}

/// 逐文件排除法定位是哪个自定义配置片段导致校验失败（管理器据此提示文件名）。
fn attribute_config_error(options: &Options, _original: &anyhow::Error) -> Option<String> {
    let dir = options.config_directory.as_deref()?;
    let files = config::config_files(dir).ok()?;
    for skip in &files {
        let name = skip.file_name()?.to_str()?.to_string();
        if !name.starts_with("cust_") {
            continue;
        }
        let rest: Vec<std::path::PathBuf> = files.iter().filter(|f| *f != skip).cloned().collect();
        let candidate: config::Config = config::load_files(&rest).ok()?;
        if validate::validate(&candidate).is_ok() {
            return Some(name);
        }
    }
    None
}

fn command_run(options: &Options) -> i32 {
    let config = match load_config(options) {
        Ok(config) => config,
        Err(err) => {
            log::fatal(&format!("initialize config: {err:#}"));
            return 1;
        }
    };
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder.enable_all();
    let available = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(2);
    let workers = resolve_worker_threads(
        std::env::var("CRASHCORE_WORKER_THREADS").ok().as_deref(),
        available,
    );
    builder.worker_threads(workers);
    let runtime = match builder.build() {
        Ok(runtime) => runtime,
        Err(err) => {
            log::fatal(&format!("create runtime: {err}"));
            return 1;
        }
    };
    match runtime.block_on(runtime::run(config)) {
        Ok(()) => 0,
        Err(err) => {
            log::fatal(&format!("initialize: {err:#}"));
            1
        }
    }
}

#[cfg(test)]
mod worker_tests {
    use super::{resolve_worker_threads, MAX_DEFAULT_WORKERS};

    #[test]
    fn default_leaves_one_core_and_caps_at_two() {
        assert_eq!(resolve_worker_threads(None, 1), 1);
        assert_eq!(resolve_worker_threads(None, 2), 1);
        assert_eq!(resolve_worker_threads(None, 3), MAX_DEFAULT_WORKERS);
        assert_eq!(resolve_worker_threads(None, 8), MAX_DEFAULT_WORKERS);
    }

    #[test]
    fn env_override_wins() {
        assert_eq!(resolve_worker_threads(Some("4"), 8), 4);
        assert_eq!(resolve_worker_threads(Some(" 1 "), 8), 1);
    }

    #[test]
    fn invalid_override_falls_back_to_default() {
        assert_eq!(resolve_worker_threads(Some("0"), 4), 2);
        assert_eq!(resolve_worker_threads(Some("abc"), 4), 2);
        assert_eq!(resolve_worker_threads(Some(""), 4), 2);
    }
}
