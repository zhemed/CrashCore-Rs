//! 命令行入口，兼容管理器（ShellCrash-Rs）对内核的调用契约。

use std::path::PathBuf;

use crate::config;
use crate::{log, validate, KERNEL_VERSION, VERSION};

const HELP_TEXT: &str = "\
sing-box (Rust kernel) — 兼容 sing-box 1.13.18 配置子集的内核

用法：
  sing-box [全局选项] <命令> [命令选项]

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
  入站  tproxy（TCP+UDP）/ direct（DNS 劫持口）/ mixed（SOCKS5）
  出站  hysteria2 / direct / block / selector
  DNS   udp 上游 / hosts / fakeip + 本地 .srs 规则集（IPv4-only）
  路由  hijack-dns + final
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

fn print_version() {
    let target = format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS);
    println!("sing-box version {VERSION}");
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
        let value = config::load_files_value(&rest).ok()?;
        let candidate: config::Config = serde_json::from_value(value).ok()?;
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
    log::init(&config.log.level, config.log.timestamp);
    if let Err(err) = validate::validate(&config) {
        log::fatal(&format!("initialize config: {err:#}"));
        return 1;
    }
    log::info(&format!(
        "sing-box {VERSION} (rust kernel {KERNEL_VERSION}) starting, {} inbound(s), {} outbound(s)",
        config.inbounds.len(),
        config.outbounds.len()
    ));
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            log::fatal(&format!("create runtime: {err}"));
            return 1;
        }
    };
    runtime.block_on(async {
        let mut sigterm = match tokio::signal::unix::signal(
            tokio::signal::unix::SignalKind::terminate(),
        ) {
            Ok(signal) => signal,
            Err(err) => {
                log::fatal(&format!("install signal handler: {err}"));
                return;
            }
        };
        tokio::select! {
            _ = sigterm.recv() => log::info("received SIGTERM, shutting down"),
            _ = tokio::signal::ctrl_c() => log::info("received SIGINT, shutting down"),
        }
    });
    log::info("sing-box stopped");
    0
}
