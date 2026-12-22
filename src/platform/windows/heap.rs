//! The program's allocator on Windows, which zeros memory as it frees it.
//! Tokio's named pipes copy what they send and receive into buffers that
//! op-cache can't reach, so this is what wipes the secrets in them.

use std::alloc::{GlobalAlloc, Layout, System};
use std::mem::MaybeUninit;
use std::slice;

use zeroize::Zeroize;

#[global_allocator]
static HEAP: Wiping<System> = Wiping(System);

/// An allocator that zeros each block before `A` frees it. Growing or shrinking
/// a block goes through the default `realloc`, which allocates a new block and
/// frees the old one here, so that one is zeroed too.
struct Wiping<A>(A);

// SAFETY: every block comes from `A` and goes back to it with the same layout.
unsafe impl<A: GlobalAlloc> GlobalAlloc for Wiping<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller keeps `alloc`'s contract.
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller keeps `alloc_zeroed`'s contract.
        unsafe { self.0.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller owns the block of `layout.size()` bytes at `ptr`
        // and is giving it up, and `MaybeUninit` allows bytes never written.
        unsafe { slice::from_raw_parts_mut(ptr.cast::<MaybeUninit<u8>>(), layout.size()) }
            .zeroize();
        // SAFETY: the caller keeps `dealloc`'s contract.
        unsafe { self.0.dealloc(ptr, layout) }
    }
}

#[cfg(test)]
mod tests {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::slice;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::Wiping;

    /// Counts the blocks freed, and those freed with a byte that isn't zero.
    #[derive(Default)]
    struct Checked {
        freed: AtomicUsize,
        dirty: AtomicUsize,
    }

    // SAFETY: every call goes to `System` as it came.
    unsafe impl GlobalAlloc for Checked {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: the caller keeps `alloc`'s contract.
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: the test writes the whole of each block before freeing it.
            let block = unsafe { slice::from_raw_parts(ptr, layout.size()) };
            if block.iter().any(|&byte| byte != 0) {
                self.dirty.fetch_add(1, Ordering::Relaxed);
            }
            self.freed.fetch_add(1, Ordering::Relaxed);
            // SAFETY: the caller keeps `dealloc`'s contract.
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    #[test]
    fn blocks_are_zeroed_when_freed_or_resized() {
        let heap = Wiping(Checked::default());
        let layout = Layout::from_size_align(64, 8).unwrap();
        let larger = Layout::from_size_align(128, 8).unwrap();

        // SAFETY: each block is written within its size, and resized or freed
        // once with the layout it has.
        unsafe {
            let block = heap.alloc(layout);
            assert!(!block.is_null());
            block.write_bytes(0xaa, layout.size());
            let block = heap.realloc(block, layout, larger.size());
            assert!(!block.is_null());
            block.write_bytes(0xbb, larger.size());
            heap.dealloc(block, larger);
        }

        assert_eq!(heap.0.freed.load(Ordering::Relaxed), 2);
        assert_eq!(heap.0.dirty.load(Ordering::Relaxed), 0);
    }
}
