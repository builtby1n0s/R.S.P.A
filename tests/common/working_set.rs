/// Provision the current Windows test process for several simultaneous locked
/// buffers. Only isolated tests and opt-in benchmarks call this function.
pub fn provision() {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut std::ffi::c_void;
        fn SetProcessWorkingSetSize(process: *mut std::ffi::c_void, min: usize, max: usize) -> i32;
    }
    // SAFETY: the current-process pseudo-handle accepts these explicit limits.
    assert_ne!(
        unsafe { SetProcessWorkingSetSize(GetCurrentProcess(), 8 << 20, 64 << 20) },
        0
    );
}
