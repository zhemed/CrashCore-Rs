fn main() {
    // POC：允许用环境变量覆盖大块 mmap 阈值（0 = 退回纯 System 分配器）。
    if let Ok(value) = std::env::var("CRASHCORE_MMAP_THRESHOLD") {
        if let Ok(threshold) = value.parse::<usize>() {
            crashcore::allocator::set_threshold_bytes(threshold);
        }
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(crashcore::cli::run(args));
}
