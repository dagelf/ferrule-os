use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU32, Ordering};

#[repr(C, align(64))]
struct CachePadded<T>(T);

/// Lock-free Single-Producer Single-Consumer (SPSC) ring buffer.
///
/// Uses only Acquire/Release loads and stores on cache-line separated
/// head/tail indices — zero spinlocks, zero CAS loops, zero global contention.
#[repr(C)]
pub struct SpscRing<T: Copy, const N: usize> {
    head: CachePadded<AtomicU32>,
    tail: CachePadded<AtomicU32>,
    slots: [UnsafeCell<MaybeUninit<T>>; N],
}

unsafe impl<T: Copy + Send, const N: usize> Sync for SpscRing<T, N> {}

impl<T: Copy, const N: usize> SpscRing<T, N> {
    pub fn init(&self) {
        self.head.0.store(0, Ordering::Relaxed);
        self.tail.0.store(0, Ordering::Relaxed);
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        let h = self.head.0.load(Ordering::Acquire);
        let t = self.tail.0.load(Ordering::Acquire);
        h == t
    }

    #[inline]
    pub fn len(&self) -> u32 {
        let t = self.tail.0.load(Ordering::Acquire);
        let h = self.head.0.load(Ordering::Acquire);
        t.wrapping_sub(h)
    }

    /// Producer-only push. Returns `Err(item)` if full.
    #[inline]
    pub fn try_push(&self, item: T) -> Result<(), T> {
        debug_assert!(N.is_power_of_two());
        let mask = (N as u32) - 1;
        let tail = self.tail.0.load(Ordering::Relaxed);
        let head = self.head.0.load(Ordering::Acquire);
        if tail.wrapping_sub(head) >= N as u32 {
            return Err(item);
        }
        let idx = (tail & mask) as usize;
        unsafe {
            (*self.slots[idx].get()).write(item);
        }
        self.tail.0.store(tail.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    /// Consumer-only pop. Returns `None` if empty.
    #[inline]
    pub fn try_pop(&self) -> Option<T> {
        debug_assert!(N.is_power_of_two());
        let mask = (N as u32) - 1;
        let head = self.head.0.load(Ordering::Relaxed);
        let tail = self.tail.0.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        let idx = (head & mask) as usize;
        let item = unsafe { (*self.slots[idx].get()).assume_init_read() };
        self.head.0.store(head.wrapping_add(1), Ordering::Release);
        Some(item)
    }
}
