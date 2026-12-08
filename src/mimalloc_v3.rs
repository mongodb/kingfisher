use std::{
    alloc::{GlobalAlloc, Layout},
    ffi::c_void,
};

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

struct MiMalloc;

unsafe extern "C" {
    fn mi_malloc_aligned(size: usize, alignment: usize) -> *mut c_void;
    fn mi_zalloc_aligned(size: usize, alignment: usize) -> *mut c_void;
    fn mi_realloc_aligned(ptr: *mut c_void, size: usize, alignment: usize) -> *mut c_void;
    fn mi_free(ptr: *mut c_void);
}

// GlobalAlloc guarantees valid layouts and that freed or resized pointers came
// from this allocator. The mi_* functions do not replace the native allocator.
unsafe impl GlobalAlloc for MiMalloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { mi_malloc_aligned(layout.size(), layout.align()).cast() }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { mi_zalloc_aligned(layout.size(), layout.align()).cast() }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        unsafe { mi_realloc_aligned(ptr.cast(), new_size, layout.align()).cast() }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        unsafe { mi_free(ptr.cast()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{alloc, ffi::c_int, slice};

    #[test]
    fn pinned_mimalloc_preserves_aligned_allocations() {
        unsafe extern "C" {
            fn mi_version() -> c_int;
        }

        assert_eq!(unsafe { mi_version() }, 30702);
        let layout = Layout::from_size_align(64, 256).unwrap();
        let grown = Layout::from_size_align(512, layout.align()).unwrap();
        unsafe {
            let ptr = alloc::alloc_zeroed(layout);
            assert!(!ptr.is_null());
            assert_eq!(ptr.align_offset(layout.align()), 0);
            let bytes = slice::from_raw_parts_mut(ptr, layout.size());
            assert!(bytes.iter().all(|&b| b == 0));
            bytes.fill(0xA5);

            let ptr = alloc::realloc(ptr, layout, grown.size());
            assert!(!ptr.is_null());
            assert_eq!(ptr.align_offset(grown.align()), 0);
            assert!(slice::from_raw_parts(ptr, layout.size()).iter().all(|&b| b == 0xA5));
            alloc::dealloc(ptr, grown);
        }
    }
}
