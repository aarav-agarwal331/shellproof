//! Three plain functions JavaScript calls on the WebAssembly module.
//! Text goes in and out as (pointer, length) in the module's memory.

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    Box::into_raw(vec![0u8; len].into_boxed_slice()) as *mut u8
}

/// # Safety
/// `ptr` and `len` must come from `alloc` or `check`, and be freed once.
#[no_mangle]
pub unsafe extern "C" fn free(ptr: *mut u8, len: usize) {
    drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)));
}

/// Returns the JSON report as `length << 32 | pointer`. The caller frees both buffers.
///
/// # Safety
/// `ptr` must point to `len` bytes from `alloc`.
#[no_mangle]
pub unsafe extern "C" fn check(ptr: *const u8, len: usize) -> u64 {
    let text = String::from_utf8_lossy(std::slice::from_raw_parts(ptr, len));
    let out = shellproof::check(&text).to_json().into_bytes().into_boxed_slice();
    let n = out.len() as u64;
    n << 32 | Box::into_raw(out) as *mut u8 as usize as u64
}
