//! Hysteria2 的 Brutal 拥塞控制（对齐 sing-quic `hysteria/congestion/brutal.go`）。
//!
//! Brutal 是「固定速率 + 忽略丢包」的拥塞控制：
//! - 发送窗口 ≈ `rate × srtt / ackRate`，其中 `ackRate` 是最近 5 秒的 ACK 率
//!   （ack / (ack + loss)，下限 0.8），用丢包补偿来维持有效吞吐；
//! - 丢包不缩窗（与 BBR/Cubic 相反），因此在高丢包链路上也能打满配置带宽；
//! - `rate = 0` 时退化为一个简单的 Reno（用于服务端要求自动带宽探测的场景）。
//!
//! quinn 的 pacing 由「窗口 / RTT」推导（`1.25 × window / srtt`），所以这里窗口直接取
//! `rate × srtt / ackRate`，让实际发送速率约等于目标速率；丢包补偿通过 ackRate 生效。

use std::any::Any;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn_proto::congestion::{Controller, ControllerFactory};
use quinn_proto::RttEstimator;

/// ACK 率统计窗口（秒）。
const ACK_RATE_WINDOW_SECS: u64 = 5;
/// ACK 率下限（对齐 sing-quic `minAckRate`）。
const MIN_ACK_RATE: f64 = 0.8;
/// 统计 ACK 率所需的最小采样字节数（约 50 个满包）。
const MIN_SAMPLE_BYTES: u64 = 50 * 1200;
/// 初始 RTT 估计（未测量前）。
const INITIAL_RTT: Duration = Duration::from_millis(100);
/// 窗口上限，避免异常 RTT/速率导致溢出的巨大窗口。
const MAX_WINDOW: u64 = 64 * 1024 * 1024;
/// 最小窗口 = 10 × MTU。
const MIN_WINDOW_MTU_FACTOR: u64 = 10;
/// Reno 模式的初始慢启动阈值。
const RENO_INITIAL_SSTHRESH: u64 = 64 * 1024;

/// 每个控制器读取共享的发送速率（bytes/s）；0 表示 fallback 到 Reno。
#[derive(Clone)]
pub struct BrutalConfig {
    pub rate: Arc<AtomicU64>,
}

impl BrutalConfig {
    pub fn new(rate_bytes_per_sec: u64) -> Self {
        Self {
            rate: Arc::new(AtomicU64::new(rate_bytes_per_sec)),
        }
    }

    pub fn set_rate(&self, rate_bytes_per_sec: u64) {
        self.rate.store(rate_bytes_per_sec, Ordering::Relaxed);
    }

    pub fn rate(&self) -> u64 {
        self.rate.load(Ordering::Relaxed)
    }
}

/// quinn 的拥塞控制器工厂：连接建立时创建一个 Brutal 控制器。
pub struct BrutalControllerFactory {
    config: BrutalConfig,
}

impl BrutalControllerFactory {
    pub fn new(config: BrutalConfig) -> Self {
        Self { config }
    }
}

impl ControllerFactory for BrutalControllerFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(BrutalController::new(self.config.clone(), now, current_mtu))
    }
}

#[derive(Clone, Copy, Default)]
struct AckSlot {
    /// 该秒的时间戳（从控制器创建起算），u64::MAX = 未使用。
    timestamp: u64,
    acked: u64,
    lost: u64,
}

pub struct BrutalController {
    config: BrutalConfig,
    /// 平滑 RTT（来自 quinn 的 RttEstimator）。
    srtt: Duration,
    /// 当前拥塞窗口。
    window: u64,
    mtu: u16,
    /// 控制器创建时间（用于把 Instant 换算成秒）。
    start: Instant,
    /// 最近一次事件的时刻（`on_mtu_update` 没有 now 参数，用它近似）。
    last_event: Instant,
    ack_slots: [AckSlot; ACK_RATE_WINDOW_SECS as usize],
    /// Reno fallback 的慢启动阈值。
    reno_ssthresh: u64,
}

impl BrutalController {
    fn new(config: BrutalConfig, now: Instant, current_mtu: u16) -> Self {
        let mtu = current_mtu.max(1200);
        let mut controller = Self {
            config,
            srtt: INITIAL_RTT,
            window: u64::from(mtu) * MIN_WINDOW_MTU_FACTOR,
            mtu,
            start: now,
            last_event: now,
            ack_slots: [AckSlot {
                timestamp: u64::MAX,
                acked: 0,
                lost: 0,
            }; ACK_RATE_WINDOW_SECS as usize],
            reno_ssthresh: RENO_INITIAL_SSTHRESH,
        };
        controller.recompute_window(now);
        controller
    }

    fn min_window(&self) -> u64 {
        u64::from(self.mtu) * MIN_WINDOW_MTU_FACTOR
    }

    fn now_secs(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.start).as_secs()
    }

    /// 记录 ACK / 丢包字节数到当前秒的槽位。
    fn record(&mut self, now: Instant, acked: u64, lost: u64) {
        let timestamp = self.now_secs(now);
        let slot = &mut self.ack_slots[(timestamp % ACK_RATE_WINDOW_SECS) as usize];
        if slot.timestamp != timestamp {
            slot.timestamp = timestamp;
            slot.acked = 0;
            slot.lost = 0;
        }
        slot.acked += acked;
        slot.lost += lost;
    }

    /// 最近 5 秒的 ACK 率（ACK 字节 / (ACK + 丢包字节)），下限 0.8。
    fn ack_rate(&self, now: Instant) -> f64 {
        let now = self.now_secs(now);
        let min_timestamp = now.saturating_sub(ACK_RATE_WINDOW_SECS);
        let mut acked = 0u64;
        let mut lost = 0u64;
        for slot in &self.ack_slots {
            if slot.timestamp == u64::MAX || slot.timestamp < min_timestamp {
                continue;
            }
            acked += slot.acked;
            lost += slot.lost;
        }
        if acked + lost < MIN_SAMPLE_BYTES {
            return 1.0;
        }
        let rate = acked as f64 / (acked + lost) as f64;
        rate.clamp(MIN_ACK_RATE, 1.0)
    }

    /// 按当前模式重新计算窗口。
    fn recompute_window(&mut self, now: Instant) {
        let rate = self.config.rate();
        if rate == 0 {
            // Reno fallback：窗口由 on_ack / on_congestion_event 维护。
            self.window = self.window.clamp(self.min_window(), MAX_WINDOW);
            return;
        }
        let ack_rate = self.ack_rate(now);
        // 对齐 sing-quic：cwnd = 2 × rate × srtt / ackRate（quinn 的 pacing 由窗口推导，
        // 实测 1× 窗口只能达到目标速率的约一半，2× 与 Go 版 Brutal 的 cwnd 公式一致）。
        let window = 2.0 * (rate as f64) * self.srtt.as_secs_f64() / ack_rate;
        self.window = (window as u64).clamp(self.min_window(), MAX_WINDOW);
    }

    /// 处理一次 ACK（供 trait 与单测共用）。
    fn handle_ack(&mut self, now: Instant, bytes: u64, srtt: Duration) {
        self.last_event = now;
        self.srtt = srtt;
        self.record(now, bytes, 0);
        if self.config.rate() == 0 {
            self.reno_on_ack(bytes);
        } else {
            self.recompute_window(now);
        }
    }

    /// 处理一次丢包事件。
    fn handle_loss(&mut self, now: Instant, lost_bytes: u64) {
        self.last_event = now;
        self.record(now, 0, lost_bytes);
        if self.config.rate() == 0 {
            self.reno_ssthresh = (self.window / 2).max(self.min_window());
            self.window = (self.window / 2).max(self.min_window());
        } else {
            self.recompute_window(now);
        }
    }

    fn reno_on_ack(&mut self, bytes: u64) {
        if self.window < self.reno_ssthresh {
            // 慢启动：每 ACK 增加 ACK 的字节数。
            self.window = self.window.saturating_add(bytes);
        } else {
            // 拥塞避免：约每个 RTT 增加一个 MTU。
            let increment = (u64::from(self.mtu) * bytes) / self.window.max(1);
            self.window = self.window.saturating_add(increment.max(1));
        }
        self.window = self.window.clamp(self.min_window(), MAX_WINDOW);
    }
}

impl Controller for BrutalController {
    fn on_sent(&mut self, _now: Instant, _bytes: u64, _last_packet_number: u64) {}

    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.handle_ack(now, bytes, rtt.get());
    }

    fn on_end_acks(
        &mut self,
        _now: Instant,
        _in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        // Brutal 模式忽略丢包（仅更新 ACK 率）；Reno fallback 减半窗口。
        self.handle_loss(now, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu.max(1200);
        let now = self.last_event;
        self.recompute_window(now);
    }

    fn window(&self) -> u64 {
        self.window.max(self.min_window())
    }

    fn initial_window(&self) -> u64 {
        let rate = self.config.rate();
        if rate == 0 {
            return self.min_window();
        }
        let window = 2.0 * (rate as f64) * INITIAL_RTT.as_secs_f64();
        (window as u64).clamp(self.min_window(), MAX_WINDOW)
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            config: self.config.clone(),
            srtt: self.srtt,
            window: self.window,
            mtu: self.mtu,
            start: self.start,
            last_event: self.last_event,
            ack_slots: self.ack_slots,
            reno_ssthresh: self.reno_ssthresh,
        })
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(rate: u64) -> (BrutalConfig, BrutalController) {
        let config = BrutalConfig::new(rate);
        let controller = BrutalController::new(config.clone(), Instant::now(), 1200);
        (config, controller)
    }

    #[test]
    fn factory_builds_controller() {
        let factory = Arc::new(BrutalControllerFactory::new(BrutalConfig::new(1_000_000)));
        let controller = Arc::clone(&factory).build(Instant::now(), 1200);
        assert!(controller.initial_window() >= 1200 * 10);
        assert!(controller.window() >= 1200 * 10);
    }

    #[test]
    fn brutal_window_scales_with_rate_and_rtt() {
        let (_config, mut controller) = build(1_250_000); // 10 Mbps
                                                          // 未测量 RTT 前用 100ms：窗口 = 10Mbps × 0.1s ≈ 125000 字节。
        let initial = controller.initial_window();
        assert!(
            (200_000..=300_000).contains(&initial),
            "initial window = {initial}"
        );
        // 有 ACK 后窗口按 srtt 重算，保持同一数量级。
        controller.handle_ack(Instant::now(), 10_000, INITIAL_RTT);
        assert!(controller.window() >= 1200 * 10);
    }

    #[test]
    fn brutal_ignores_loss() {
        let (_config, mut controller) = build(2_500_000);
        controller.handle_ack(Instant::now(), 100_000, INITIAL_RTT);
        let before = controller.window();
        controller.handle_loss(Instant::now(), 50_000);
        let after = controller.window();
        assert!(
            after >= before,
            "Brutal 不应因丢包缩窗（before={before}, after={after}）"
        );
    }

    #[test]
    fn reno_fallback_halves_on_loss() {
        let (_config, mut controller) = build(0);
        controller.handle_ack(Instant::now(), 100_000, INITIAL_RTT);
        let before = controller.window();
        controller.handle_loss(Instant::now(), 50_000);
        let after = controller.window();
        assert!(after < before, "Reno fallback 丢包应缩窗");
        assert!(after >= controller.initial_window());
    }

    #[test]
    fn rate_update_takes_effect() {
        let (config, mut controller) = build(1_000_000);
        controller.handle_ack(Instant::now(), 50_000, INITIAL_RTT);
        let small = controller.window();
        config.set_rate(10_000_000);
        controller.handle_ack(Instant::now(), 50_000, INITIAL_RTT);
        let large = controller.window();
        assert!(large > small * 5, "提高速率后窗口应明显变大");
    }

    #[test]
    fn ack_rate_compensation_grows_window() {
        let (_config, mut controller) = build(1_000_000);
        // 伪造 5 秒内 50% 丢包 + 50% ACK，ACK 率下限 0.8。
        let start = controller.start;
        for second in 0..5 {
            let now = start + Duration::from_secs(second);
            controller.record(now, 30_000, 30_000);
        }
        let ack_rate = controller.ack_rate(start + Duration::from_secs(5));
        assert!((ack_rate - MIN_ACK_RATE).abs() < f64::EPSILON);
        controller.recompute_window(start + Duration::from_secs(5));
        let window = controller.window();
        let base = 2.0 * 1_000_000_f64 * controller.srtt.as_secs_f64();
        assert!((window as f64) > base, "丢包后窗口应按 ackRate 放大");
    }
}
