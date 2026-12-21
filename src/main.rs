// ────────────────────────────────────────────────────────────
// Global allocator setup
//   * Default  - mimalloc (`use-mimalloc`)
//   * Opt-in   - jemalloc (`use-jemalloc`) for one-off debugging
//   * Explicit - system allocator on Darwin (`system-alloc`)
// ────────────────────────────────────────────────────────────

#[cfg(all(feature = "use-jemalloc", feature = "system-alloc"))]
compile_error!("`use-jemalloc` and `system-alloc` are mutually exclusive");

#[cfg(all(feature = "use-jemalloc", feature = "use-mimalloc"))]
compile_error!("`use-jemalloc` and `use-mimalloc` are mutually exclusive");

#[cfg(all(feature = "system-alloc", not(target_os = "macos")))]
compile_error!("`system-alloc` is only supported on Darwin targets");

// --- jemalloc (opt-in) ---
#[cfg(feature = "use-jemalloc")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Linux and Windows use the pinned mimalloc v3, even without default features.
#[cfg(all(
    not(feature = "use-jemalloc"),
    not(feature = "system-alloc"),
    any(target_os = "linux", target_os = "windows")
))]
mod mimalloc_v3;

#[cfg(all(
    feature = "use-mimalloc",
    not(feature = "use-jemalloc"),
    not(feature = "system-alloc"),
    not(any(target_os = "linux", target_os = "windows"))
))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

// --- system allocator (fallback, explicit on Darwin) ---
#[cfg(any(
    feature = "system-alloc",
    all(
        not(feature = "use-jemalloc"),
        not(feature = "system-alloc"),
        not(any(feature = "use-mimalloc", target_os = "linux", target_os = "windows"))
    )
))]
use std::alloc::System;
#[cfg(any(
    feature = "system-alloc",
    all(
        not(feature = "use-jemalloc"),
        not(feature = "system-alloc"),
        not(any(feature = "use-mimalloc", target_os = "linux", target_os = "windows"))
    )
))]
#[global_allocator]
static GLOBAL: System = System;

// Exercise the glibc startup regression through its ELF preinit hook.
#[cfg(all(test, target_os = "linux", target_env = "gnu"))]
mod allocator_startup_tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    static PREINIT_COMPLETED: AtomicBool = AtomicBool::new(false);

    unsafe extern "C" fn free_null_before_initializers() {
        // glibc can call free(NULL) before mimalloc's constructor runs (#549).
        // Keep the call from being optimized away, even in release tests.
        unsafe { libc::free(std::hint::black_box(std::ptr::null_mut())) };
        PREINIT_COMPLETED.store(true, Ordering::Relaxed);
    }

    // ELF preinit runs before executable and shared-library constructors. This
    // exercises the binary's real global allocator even with an older glibc.
    #[used]
    #[unsafe(link_section = ".preinit_array")]
    static PREINIT: unsafe extern "C" fn() = free_null_before_initializers;

    #[test]
    fn libc_free_null_is_safe_before_process_initializers() {
        assert!(PREINIT_COMPLETED.load(Ordering::Relaxed));
    }
}

fn main() -> anyhow::Result<std::process::ExitCode> {
    kingfisher::cli_main()
}
