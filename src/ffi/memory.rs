use {
    crate::memory::{constant_time_eq, wipe, wipe_stack},
    core::{ffi::c_void, slice},
};

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_constant_time_eq(
    a: *const u8,
    a_size: usize,
    b: *const u8,
    b_size: usize,
) -> bool {
    let a = if a_size == 0 {
        &[]
    } else if a.is_null() {
        return false;
    } else {
        slice::from_raw_parts(a, a_size)
    };
    let b = if b_size == 0 {
        &[]
    } else if b.is_null() {
        return false;
    } else {
        slice::from_raw_parts(b, b_size)
    };
    constant_time_eq(a, b)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_wipe(data: *mut c_void, size: usize) {
    let data = if size == 0 {
        &mut []
    } else if data.is_null() {
        return;
    } else {
        slice::from_raw_parts_mut(data.cast::<u8>(), size)
    };
    wipe(data);
}

#[unsafe(no_mangle)]
pub extern "C" fn stedy_wipe_stack(size: usize) {
    wipe_stack(size);
}
