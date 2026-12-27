use {
    crate::{
        Error,
        hashes::{Sha3_224, Sha3_256, Sha3_384, Sha3_512, Sha256, Sha384, Sha512},
        macs::Hmac,
        memory::Wipe,
    },
    core::{ffi::c_int, slice},
};

#[cfg(feature = "hazmat")]
use crate::hashes::Sha1;

const STEDY_HMAC_SHA256_STATE_WORDS: usize = 42;

#[repr(C)]
pub struct StedyHmacSha256State {
    opaque: [u64; STEDY_HMAC_SHA256_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Hmac<Sha256>>() <= size_of::<StedyHmacSha256State>()
        && align_of::<Hmac<Sha256>>() <= align_of::<StedyHmacSha256State>()
);

const STEDY_HMAC_SHA384_STATE_WORDS: usize = 78;

#[repr(C)]
pub struct StedyHmacSha384State {
    opaque: [u64; STEDY_HMAC_SHA384_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Hmac<Sha384>>() <= size_of::<StedyHmacSha384State>()
        && align_of::<Hmac<Sha384>>() <= align_of::<StedyHmacSha384State>()
);

const STEDY_HMAC_SHA512_STATE_WORDS: usize = 78;

#[repr(C)]
pub struct StedyHmacSha512State {
    opaque: [u64; STEDY_HMAC_SHA512_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Hmac<Sha512>>() <= size_of::<StedyHmacSha512State>()
        && align_of::<Hmac<Sha512>>() <= align_of::<StedyHmacSha512State>()
);

const STEDY_HMAC_SHA3_224_STATE_WORDS: usize = 132;

#[repr(C)]
pub struct StedyHmacSha3224State {
    opaque: [u64; STEDY_HMAC_SHA3_224_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Hmac<Sha3_224>>() <= size_of::<StedyHmacSha3224State>()
        && align_of::<Hmac<Sha3_224>>() <= align_of::<StedyHmacSha3224State>()
);

const STEDY_HMAC_SHA3_256_STATE_WORDS: usize = 129;

#[repr(C)]
pub struct StedyHmacSha3256State {
    opaque: [u64; STEDY_HMAC_SHA3_256_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Hmac<Sha3_256>>() <= size_of::<StedyHmacSha3256State>()
        && align_of::<Hmac<Sha3_256>>() <= align_of::<StedyHmacSha3256State>()
);

const STEDY_HMAC_SHA3_384_STATE_WORDS: usize = 117;

#[repr(C)]
pub struct StedyHmacSha3384State {
    opaque: [u64; STEDY_HMAC_SHA3_384_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Hmac<Sha3_384>>() <= size_of::<StedyHmacSha3384State>()
        && align_of::<Hmac<Sha3_384>>() <= align_of::<StedyHmacSha3384State>()
);

const STEDY_HMAC_SHA3_512_STATE_WORDS: usize = 105;

#[repr(C)]
pub struct StedyHmacSha3512State {
    opaque: [u64; STEDY_HMAC_SHA3_512_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Hmac<Sha3_512>>() <= size_of::<StedyHmacSha3512State>()
        && align_of::<Hmac<Sha3_512>>() <= align_of::<StedyHmacSha3512State>()
);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha256_init(
    state: *mut StedyHmacSha256State,
    key: *const u8,
    key_size: usize,
) -> c_int {
    let key = if key_size == 0 {
        &[]
    } else if key.is_null() {
        (*state).opaque.wipe();
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(key, key_size)
    };
    let value = Hmac::new(key);
    state
        .cast::<Hmac<Sha256>>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha256_update(
    state: *mut StedyHmacSha256State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Hmac<Sha256>>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    state.update(message);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha256_finalize(
    state: *mut StedyHmacSha256State,
    code: *mut u8,
) -> c_int {
    let code = &mut *code.cast::<[u8; 32]>();
    (*state.cast::<Hmac<Sha256>>()).finalize_into(code);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha256_verify(
    state: *mut StedyHmacSha256State,
    code: *const u8,
) -> c_int {
    let code = &*code.cast::<[u8; 32]>();
    let result = (*state.cast::<Hmac<Sha256>>()).verify(code);
    Error::status(result)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha384_init(
    state: *mut StedyHmacSha384State,
    key: *const u8,
    key_size: usize,
) -> c_int {
    let key = if key_size == 0 {
        &[]
    } else if key.is_null() {
        (*state).opaque.wipe();
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(key, key_size)
    };
    let value = Hmac::new(key);
    state
        .cast::<Hmac<Sha384>>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha384_update(
    state: *mut StedyHmacSha384State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Hmac<Sha384>>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    state.update(message);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha384_finalize(
    state: *mut StedyHmacSha384State,
    code: *mut u8,
) -> c_int {
    let code = &mut *code.cast::<[u8; 48]>();
    (*state.cast::<Hmac<Sha384>>()).finalize_into(code);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha384_verify(
    state: *mut StedyHmacSha384State,
    code: *const u8,
) -> c_int {
    let code = &*code.cast::<[u8; 48]>();
    let result = (*state.cast::<Hmac<Sha384>>()).verify(code);
    Error::status(result)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha512_init(
    state: *mut StedyHmacSha512State,
    key: *const u8,
    key_size: usize,
) -> c_int {
    let key = if key_size == 0 {
        &[]
    } else if key.is_null() {
        (*state).opaque.wipe();
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(key, key_size)
    };
    let value = Hmac::new(key);
    state
        .cast::<Hmac<Sha512>>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha512_update(
    state: *mut StedyHmacSha512State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Hmac<Sha512>>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    state.update(message);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha512_finalize(
    state: *mut StedyHmacSha512State,
    code: *mut u8,
) -> c_int {
    let code = &mut *code.cast::<[u8; 64]>();
    (*state.cast::<Hmac<Sha512>>()).finalize_into(code);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha512_verify(
    state: *mut StedyHmacSha512State,
    code: *const u8,
) -> c_int {
    let code = &*code.cast::<[u8; 64]>();
    let result = (*state.cast::<Hmac<Sha512>>()).verify(code);
    Error::status(result)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha3_224_init(
    state: *mut StedyHmacSha3224State,
    key: *const u8,
    key_size: usize,
) -> c_int {
    let key = if key_size == 0 {
        &[]
    } else if key.is_null() {
        (*state).opaque.wipe();
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(key, key_size)
    };
    let value = Hmac::new(key);
    state
        .cast::<Hmac<Sha3_224>>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha3_224_update(
    state: *mut StedyHmacSha3224State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Hmac<Sha3_224>>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    state.update(message);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha3_224_finalize(
    state: *mut StedyHmacSha3224State,
    code: *mut u8,
) -> c_int {
    let code = &mut *code.cast::<[u8; 28]>();
    (*state.cast::<Hmac<Sha3_224>>()).finalize_into(code);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha3_224_verify(
    state: *mut StedyHmacSha3224State,
    code: *const u8,
) -> c_int {
    let code = &*code.cast::<[u8; 28]>();
    let result = (*state.cast::<Hmac<Sha3_224>>()).verify(code);
    Error::status(result)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha3_256_init(
    state: *mut StedyHmacSha3256State,
    key: *const u8,
    key_size: usize,
) -> c_int {
    let key = if key_size == 0 {
        &[]
    } else if key.is_null() {
        (*state).opaque.wipe();
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(key, key_size)
    };
    let value = Hmac::new(key);
    state
        .cast::<Hmac<Sha3_256>>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha3_256_update(
    state: *mut StedyHmacSha3256State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Hmac<Sha3_256>>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    state.update(message);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha3_256_finalize(
    state: *mut StedyHmacSha3256State,
    code: *mut u8,
) -> c_int {
    let code = &mut *code.cast::<[u8; 32]>();
    (*state.cast::<Hmac<Sha3_256>>()).finalize_into(code);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha3_256_verify(
    state: *mut StedyHmacSha3256State,
    code: *const u8,
) -> c_int {
    let code = &*code.cast::<[u8; 32]>();
    let result = (*state.cast::<Hmac<Sha3_256>>()).verify(code);
    Error::status(result)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha3_384_init(
    state: *mut StedyHmacSha3384State,
    key: *const u8,
    key_size: usize,
) -> c_int {
    let key = if key_size == 0 {
        &[]
    } else if key.is_null() {
        (*state).opaque.wipe();
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(key, key_size)
    };
    let value = Hmac::new(key);
    state
        .cast::<Hmac<Sha3_384>>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha3_384_update(
    state: *mut StedyHmacSha3384State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Hmac<Sha3_384>>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    state.update(message);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha3_384_finalize(
    state: *mut StedyHmacSha3384State,
    code: *mut u8,
) -> c_int {
    let code = &mut *code.cast::<[u8; 48]>();
    (*state.cast::<Hmac<Sha3_384>>()).finalize_into(code);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha3_384_verify(
    state: *mut StedyHmacSha3384State,
    code: *const u8,
) -> c_int {
    let code = &*code.cast::<[u8; 48]>();
    let result = (*state.cast::<Hmac<Sha3_384>>()).verify(code);
    Error::status(result)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha3_512_init(
    state: *mut StedyHmacSha3512State,
    key: *const u8,
    key_size: usize,
) -> c_int {
    let key = if key_size == 0 {
        &[]
    } else if key.is_null() {
        (*state).opaque.wipe();
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(key, key_size)
    };
    let value = Hmac::new(key);
    state
        .cast::<Hmac<Sha3_512>>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha3_512_update(
    state: *mut StedyHmacSha3512State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Hmac<Sha3_512>>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    state.update(message);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha3_512_finalize(
    state: *mut StedyHmacSha3512State,
    code: *mut u8,
) -> c_int {
    let code = &mut *code.cast::<[u8; 64]>();
    (*state.cast::<Hmac<Sha3_512>>()).finalize_into(code);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha3_512_verify(
    state: *mut StedyHmacSha3512State,
    code: *const u8,
) -> c_int {
    let code = &*code.cast::<[u8; 64]>();
    let result = (*state.cast::<Hmac<Sha3_512>>()).verify(code);
    Error::status(result)
}

#[cfg(feature = "hazmat")]
const STEDY_HMAC_SHA1_STATE_WORDS: usize = 36;

#[cfg(feature = "hazmat")]
#[repr(C)]
pub struct StedyHmacSha1State {
    opaque: [u64; STEDY_HMAC_SHA1_STATE_WORDS],
}

#[cfg(feature = "hazmat")]
const _: () = assert!(
    size_of::<Hmac<Sha1>>() <= size_of::<StedyHmacSha1State>()
        && align_of::<Hmac<Sha1>>() <= align_of::<StedyHmacSha1State>()
);

#[cfg(feature = "hazmat")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha1_init(
    state: *mut StedyHmacSha1State,
    key: *const u8,
    key_size: usize,
) -> c_int {
    let key = if key_size == 0 {
        &[]
    } else if key.is_null() {
        (*state).opaque.wipe();
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(key, key_size)
    };
    let value = Hmac::new(key);
    state
        .cast::<Hmac<Sha1>>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[cfg(feature = "hazmat")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha1_update(
    state: *mut StedyHmacSha1State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Hmac<Sha1>>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    state.update(message);
    0
}

#[cfg(feature = "hazmat")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha1_finalize(
    state: *mut StedyHmacSha1State,
    code: *mut u8,
) -> c_int {
    let code = &mut *code.cast::<[u8; 20]>();
    (*state.cast::<Hmac<Sha1>>()).finalize_into(code);
    0
}

#[cfg(feature = "hazmat")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_sha1_verify(
    state: *mut StedyHmacSha1State,
    code: *const u8,
) -> c_int {
    let code = &*code.cast::<[u8; 20]>();
    let result = (*state.cast::<Hmac<Sha1>>()).verify(code);
    Error::status(result)
}
