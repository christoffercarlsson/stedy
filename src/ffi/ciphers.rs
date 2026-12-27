use {
    crate::{
        Error,
        ciphers::{ChaCha20, Salsa20, XChaCha20, XSalsa20},
    },
    core::{ffi::c_int, slice},
};

#[cfg(feature = "aes")]
use crate::ciphers::{Aes128Ctr, Aes256Ctr};

const STEDY_CHACHA20_STATE_WORDS: usize = 18;

#[repr(C)]
pub struct StedyChaCha20State {
    opaque: [u64; STEDY_CHACHA20_STATE_WORDS],
}

const _: () = assert!(
    size_of::<ChaCha20>() <= size_of::<StedyChaCha20State>()
        && align_of::<ChaCha20>() <= align_of::<StedyChaCha20State>()
);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_chacha20_init(
    state: *mut StedyChaCha20State,
    key: *const u8,
    nonce: *const u8,
) -> c_int {
    let key = &*key.cast::<[u8; 32]>();
    let nonce = &*nonce.cast::<[u8; 12]>();
    let value = ChaCha20::new(key, nonce);
    state
        .cast::<ChaCha20>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_chacha20_apply_keystream(
    state: *mut StedyChaCha20State,
    data: *mut u8,
    data_size: usize,
) -> c_int {
    let state = &mut *state.cast::<ChaCha20>();
    let data = if data_size == 0 {
        &mut []
    } else if data.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(data, data_size)
    };
    Error::status(state.apply_keystream(data))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_chacha20_seek(
    state: *mut StedyChaCha20State,
    counter: u32,
) -> c_int {
    let state = &mut *state.cast::<ChaCha20>();
    state.seek(counter);
    0
}

const STEDY_XCHACHA20_STATE_WORDS: usize = 18;

#[repr(C)]
pub struct StedyXChaCha20State {
    opaque: [u64; STEDY_XCHACHA20_STATE_WORDS],
}

const _: () = assert!(
    size_of::<XChaCha20>() <= size_of::<StedyXChaCha20State>()
        && align_of::<XChaCha20>() <= align_of::<StedyXChaCha20State>()
);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_xchacha20_init(
    state: *mut StedyXChaCha20State,
    key: *const u8,
    nonce: *const u8,
) -> c_int {
    let key = &*key.cast::<[u8; 32]>();
    let nonce = &*nonce.cast::<[u8; 24]>();
    let value = XChaCha20::new(key, nonce);
    state
        .cast::<XChaCha20>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_xchacha20_apply_keystream(
    state: *mut StedyXChaCha20State,
    data: *mut u8,
    data_size: usize,
) -> c_int {
    let state = &mut *state.cast::<XChaCha20>();
    let data = if data_size == 0 {
        &mut []
    } else if data.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(data, data_size)
    };
    Error::status(state.apply_keystream(data))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_xchacha20_seek(
    state: *mut StedyXChaCha20State,
    counter: u32,
) -> c_int {
    let state = &mut *state.cast::<XChaCha20>();
    state.seek(counter);
    0
}

const STEDY_SALSA20_STATE_WORDS: usize = 17;

#[repr(C)]
pub struct StedySalsa20State {
    opaque: [u64; STEDY_SALSA20_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Salsa20>() <= size_of::<StedySalsa20State>()
        && align_of::<Salsa20>() <= align_of::<StedySalsa20State>()
);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_salsa20_init(
    state: *mut StedySalsa20State,
    key: *const u8,
    nonce: *const u8,
) -> c_int {
    let key = &*key.cast::<[u8; 32]>();
    let nonce = &*nonce.cast::<[u8; 8]>();
    let value = Salsa20::new(key, nonce);
    state
        .cast::<Salsa20>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_salsa20_apply_keystream(
    state: *mut StedySalsa20State,
    data: *mut u8,
    data_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Salsa20>();
    let data = if data_size == 0 {
        &mut []
    } else if data.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(data, data_size)
    };
    Error::status(state.apply_keystream(data))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_salsa20_seek(state: *mut StedySalsa20State, counter: u32) -> c_int {
    let state = &mut *state.cast::<Salsa20>();
    state.seek(counter);
    0
}

const STEDY_XSALSA20_STATE_WORDS: usize = 17;

#[repr(C)]
pub struct StedyXSalsa20State {
    opaque: [u64; STEDY_XSALSA20_STATE_WORDS],
}

const _: () = assert!(
    size_of::<XSalsa20>() <= size_of::<StedyXSalsa20State>()
        && align_of::<XSalsa20>() <= align_of::<StedyXSalsa20State>()
);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_xsalsa20_init(
    state: *mut StedyXSalsa20State,
    key: *const u8,
    nonce: *const u8,
) -> c_int {
    let key = &*key.cast::<[u8; 32]>();
    let nonce = &*nonce.cast::<[u8; 24]>();
    let value = XSalsa20::new(key, nonce);
    state
        .cast::<XSalsa20>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_xsalsa20_apply_keystream(
    state: *mut StedyXSalsa20State,
    data: *mut u8,
    data_size: usize,
) -> c_int {
    let state = &mut *state.cast::<XSalsa20>();
    let data = if data_size == 0 {
        &mut []
    } else if data.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(data, data_size)
    };
    Error::status(state.apply_keystream(data))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_xsalsa20_seek(
    state: *mut StedyXSalsa20State,
    counter: u32,
) -> c_int {
    let state = &mut *state.cast::<XSalsa20>();
    state.seek(counter);
    0
}

#[cfg(feature = "aes")]
const STEDY_AES128_CTR_STATE_WORDS: usize = 50;

#[cfg(feature = "aes")]
#[repr(C)]
pub struct StedyAes128CtrState {
    opaque: [u64; STEDY_AES128_CTR_STATE_WORDS],
}

#[cfg(feature = "aes")]
const _: () = assert!(
    size_of::<Aes128Ctr>() <= size_of::<StedyAes128CtrState>()
        && align_of::<Aes128Ctr>() <= align_of::<StedyAes128CtrState>()
);

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub extern "C" fn stedy_aes128_ctr_is_accelerated() -> bool {
    Aes128Ctr::is_accelerated()
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes128_ctr_init(
    state: *mut StedyAes128CtrState,
    key: *const u8,
    nonce: *const u8,
) -> c_int {
    let key = &*key.cast::<[u8; 16]>();
    let nonce = &*nonce.cast::<[u8; 12]>();
    let value = Aes128Ctr::new(key, nonce);
    state
        .cast::<Aes128Ctr>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes128_ctr_apply_keystream(
    state: *mut StedyAes128CtrState,
    data: *mut u8,
    data_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Aes128Ctr>();
    let data = if data_size == 0 {
        &mut []
    } else if data.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(data, data_size)
    };
    Error::status(state.apply_keystream(data))
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes128_ctr_seek(
    state: *mut StedyAes128CtrState,
    counter: u32,
) -> c_int {
    let state = &mut *state.cast::<Aes128Ctr>();
    state.seek(counter);
    0
}

#[cfg(feature = "aes")]
const STEDY_AES256_CTR_STATE_WORDS: usize = 50;

#[cfg(feature = "aes")]
#[repr(C)]
pub struct StedyAes256CtrState {
    opaque: [u64; STEDY_AES256_CTR_STATE_WORDS],
}

#[cfg(feature = "aes")]
const _: () = assert!(
    size_of::<Aes256Ctr>() <= size_of::<StedyAes256CtrState>()
        && align_of::<Aes256Ctr>() <= align_of::<StedyAes256CtrState>()
);

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub extern "C" fn stedy_aes256_ctr_is_accelerated() -> bool {
    Aes256Ctr::is_accelerated()
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes256_ctr_init(
    state: *mut StedyAes256CtrState,
    key: *const u8,
    nonce: *const u8,
) -> c_int {
    let key = &*key.cast::<[u8; 32]>();
    let nonce = &*nonce.cast::<[u8; 12]>();
    let value = Aes256Ctr::new(key, nonce);
    state
        .cast::<Aes256Ctr>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes256_ctr_apply_keystream(
    state: *mut StedyAes256CtrState,
    data: *mut u8,
    data_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Aes256Ctr>();
    let data = if data_size == 0 {
        &mut []
    } else if data.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(data, data_size)
    };
    Error::status(state.apply_keystream(data))
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes256_ctr_seek(
    state: *mut StedyAes256CtrState,
    counter: u32,
) -> c_int {
    let state = &mut *state.cast::<Aes256Ctr>();
    state.seek(counter);
    0
}
