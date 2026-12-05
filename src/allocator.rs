//! 全局分配器：大块分配走 mmap，释放时立即 munmap 归还内核；小块继续用 musl malloc。
//!
//! 动机：quinn/tokio 在大量并发连接/下载时会分配 1–4MB 的大缓冲；musl 在碎片化后
//! 不一定及时把这些大块还给 OS（RSS 高水位）。把 ≥128KiB 的分配单独交给 mmap，
//! free 时 munmap，可让空闲 RSS 更快回落，且不影响小对象的分配性能。
//!
//! 这是 POC：可通过 `CRASHCORE_MMAP_THRESHOLD` 环境变量覆盖阈值（字节），
//! 0 表示退回纯 System 分配器（方便 A/B）。

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};

/// 默认阈值：128KiB。
const DEFAULT_THRESHOLD: usize = 128 * 1024;
/// mmap 只能保证页对齐；更大的对齐需求交给 System 处理。
const PAGE_ALIGN: usize = 4096;

static THRESHOLD: AtomicUsize = AtomicUsize::new(DEFAULT_THRESHOLD);
static LARGE_ALLOCS: AtomicU64 = AtomicU64::new(0);
static LARGE_FREES: AtomicU64 = AtomicU64::new(0);
static LARGE_BYTES: AtomicI64 = AtomicI64::new(0);

pub struct LargeMmapAlloc;

impl LargeMmapAlloc {
    fn threshold(&self) -> usize {
        THRESHOLD.load(Ordering::Relaxed)
    }

    fn is_large(layout: &Layout, threshold: usize) -> bool {
        threshold > 0 && layout.size() >= threshold && layout.align() <= PAGE_ALIGN
    }

    unsafe fn mmap_alloc(layout: &Layout) -> *mut u8 {
        let pointer = libc::mmap(
            std::ptr::null_mut(),
            layout.size(),
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if pointer == libc::MAP_FAILED {
            std::ptr::null_mut()
        } else {
            pointer.cast::<u8>()
        }
    }

    unsafe fn mmap_free(pointer: *mut u8, layout: &Layout) {
        let _ = libc::munmap(pointer.cast::<libc::c_void>(), layout.size());
    }
}

unsafe impl GlobalAlloc for LargeMmapAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let threshold = self.threshold();
        if Self::is_large(&layout, threshold) {
            let pointer = Self::mmap_alloc(&layout);
            if !pointer.is_null() {
                LARGE_ALLOCS.fetch_add(1, Ordering::Relaxed);
                LARGE_BYTES.fetch_add(layout.size() as i64, Ordering::Relaxed);
            }
            pointer
        } else {
            System.alloc(layout)
        }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let threshold = self.threshold();
        if Self::is_large(&layout, threshold) {
            // mmap 的匿名页天然是零页。
            let pointer = Self::mmap_alloc(&layout);
            if !pointer.is_null() {
                LARGE_ALLOCS.fetch_add(1, Ordering::Relaxed);
                LARGE_BYTES.fetch_add(layout.size() as i64, Ordering::Relaxed);
            }
            pointer
        } else {
            System.alloc_zeroed(layout)
        }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        let threshold = self.threshold();
        if Self::is_large(&layout, threshold) {
            Self::mmap_free(pointer, &layout);
            LARGE_FREES.fetch_add(1, Ordering::Relaxed);
            LARGE_BYTES.fetch_sub(layout.size() as i64, Ordering::Relaxed);
        } else {
            System.dealloc(pointer, layout);
        }
    }
}

/// 健康日志用：`(large_allocs, large_frees, live_bytes)`。
pub fn stats() -> (u64, u64, i64) {
    (
        LARGE_ALLOCS.load(Ordering::Relaxed),
        LARGE_FREES.load(Ordering::Relaxed),
        LARGE_BYTES.load(Ordering::Relaxed),
    )
}

/// 允许运行时覆盖阈值（字节），0 = 禁用 mmap 路径（完全退回 System）。
pub fn set_threshold_bytes(threshold: usize) {
    THRESHOLD.store(threshold, Ordering::Relaxed);
}

/// 默认阈值（供测试/文档引用）。
pub fn default_threshold() -> usize {
    DEFAULT_THRESHOLD
}

#[cfg(test)]
mod tests {
    use super::*;

    // 分配器测试会改全局阈值/读全局计数，串行执行避免互相干扰。
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn small_alloc_still_works() {
        let _guard = TEST_LOCK.lock().unwrap();
        let layout = Layout::from_size_align(64, 8).unwrap();
        unsafe {
            let pointer = System.alloc(layout);
            assert!(!pointer.is_null());
            pointer.write(0xAB);
            assert_eq!(*pointer, 0xAB);
            System.dealloc(pointer, layout);
        }
    }

    #[test]
    fn large_alloc_is_mmap_and_returns_to_os() {
        let _guard = TEST_LOCK.lock().unwrap();
        let (allocs_before, frees_before, _) = stats();
        let layout = Layout::from_size_align(2 * 1024 * 1024, 64).unwrap();
        unsafe {
            let pointer = LargeMmapAlloc.alloc(layout);
            assert!(!pointer.is_null());
            pointer.write(1);
            pointer.add(layout.size() - 1).write(2);
            LargeMmapAlloc.dealloc(pointer, layout);
        }
        let (allocs_after, frees_after, _) = stats();
        assert!(allocs_after > allocs_before);
        assert!(frees_after > frees_before);
    }

    #[test]
    fn zeroed_large_alloc_is_zero() {
        let _guard = TEST_LOCK.lock().unwrap();
        let layout = Layout::from_size_align(256 * 1024, 128).unwrap();
        unsafe {
            let pointer = LargeMmapAlloc.alloc_zeroed(layout);
            assert!(!pointer.is_null());
            for index in (0..layout.size()).step_by(4096) {
                assert_eq!(*pointer.add(index), 0);
            }
            LargeMmapAlloc.dealloc(pointer, layout);
        }
    }

    #[test]
    fn disabled_threshold_uses_system() {
        let _guard = TEST_LOCK.lock().unwrap();
        set_threshold_bytes(0);
        let (allocs_before, _, _) = stats();
        let layout = Layout::from_size_align(256 * 1024, 64).unwrap();
        unsafe {
            let pointer = LargeMmapAlloc.alloc(layout);
            assert!(!pointer.is_null());
            LargeMmapAlloc.dealloc(pointer, layout);
        }
        assert_eq!(stats().0, allocs_before, "阈值 0 时不应走 mmap 路径");
        set_threshold_bytes(DEFAULT_THRESHOLD);
    }
}
