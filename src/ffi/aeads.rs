use {
    super::csprngs::StedyCsprng,
    crate::{
        Error,
        aeads::{ChaCha20Poly1305, XChaCha20Poly1305, XSalsa20Poly1305},
        csprngs::ChaCha20Rng,
    },
    core::{ffi::c_int, slice},
};

#[cfg(feature = "aes")]
use crate::aeads::{Aes128Gcm, Aes256Gcm};

const STEDY_CHACHA20POLY1305_STATE_WORDS: usize = 4;

#[repr(C)]
pub struct StedyChaCha20Poly1305State {
    opaque: [u64; STEDY_CHACHA20POLY1305_STATE_WORDS],
}

const _: () = assert!(
    size_of::<ChaCha20Poly1305>() <= size_of::<StedyChaCha20Poly1305State>()
        && align_of::<ChaCha20Poly1305>() <= align_of::<StedyChaCha20Poly1305State>()
);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_chacha20poly1305_init(
    state: *mut StedyChaCha20Poly1305State,
    key: *const u8,
) -> c_int {
    let key = &*key.cast::<[u8; 32]>();
    let value = ChaCha20Poly1305::new(key);
    state
        .cast::<ChaCha20Poly1305>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_chacha20poly1305_encrypt(
    state: *const StedyChaCha20Poly1305State,
    nonce: *const u8,
    aad: *const u8,
    aad_size: usize,
    message: *mut u8,
    message_size: usize,
    tag: *mut u8,
) -> c_int {
    let state = &*state.cast::<ChaCha20Poly1305>();
    let nonce = &*nonce.cast::<[u8; 12]>();
    let aad = if aad_size == 0 {
        None
    } else if aad.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(aad, aad_size))
    };
    let message = if message_size == 0 {
        &mut []
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(message, message_size)
    };
    let tag = &mut *tag.cast::<[u8; 16]>();
    Error::status(state.encrypt(nonce, aad, message, tag))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_chacha20poly1305_decrypt(
    state: *const StedyChaCha20Poly1305State,
    nonce: *const u8,
    aad: *const u8,
    aad_size: usize,
    message: *mut u8,
    message_size: usize,
    tag: *const u8,
) -> c_int {
    let state = &*state.cast::<ChaCha20Poly1305>();
    let nonce = &*nonce.cast::<[u8; 12]>();
    let aad = if aad_size == 0 {
        None
    } else if aad.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(aad, aad_size))
    };
    let message = if message_size == 0 {
        &mut []
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(message, message_size)
    };
    let tag = &*tag.cast::<[u8; 16]>();
    Error::status(state.decrypt(nonce, aad, message, tag))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_chacha20poly1305_generate_key(
    csprng: *mut StedyCsprng,
    key: *mut u8,
) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let key = &mut *key.cast::<[u8; 32]>();
    Error::status(ChaCha20Poly1305::generate_key(csprng, key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_chacha20poly1305_increment_nonce(nonce: *mut u8) -> c_int {
    let nonce = &mut *nonce.cast::<[u8; 12]>();
    Error::status(ChaCha20Poly1305::increment_nonce(nonce))
}

const STEDY_XCHACHA20POLY1305_STATE_WORDS: usize = 4;

#[repr(C)]
pub struct StedyXChaCha20Poly1305State {
    opaque: [u64; STEDY_XCHACHA20POLY1305_STATE_WORDS],
}

const _: () = assert!(
    size_of::<XChaCha20Poly1305>() <= size_of::<StedyXChaCha20Poly1305State>()
        && align_of::<XChaCha20Poly1305>() <= align_of::<StedyXChaCha20Poly1305State>()
);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_xchacha20poly1305_init(
    state: *mut StedyXChaCha20Poly1305State,
    key: *const u8,
) -> c_int {
    let key = &*key.cast::<[u8; 32]>();
    let value = XChaCha20Poly1305::new(key);
    state
        .cast::<XChaCha20Poly1305>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_xchacha20poly1305_encrypt(
    state: *const StedyXChaCha20Poly1305State,
    nonce: *const u8,
    aad: *const u8,
    aad_size: usize,
    message: *mut u8,
    message_size: usize,
    tag: *mut u8,
) -> c_int {
    let state = &*state.cast::<XChaCha20Poly1305>();
    let nonce = &*nonce.cast::<[u8; 24]>();
    let aad = if aad_size == 0 {
        None
    } else if aad.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(aad, aad_size))
    };
    let message = if message_size == 0 {
        &mut []
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(message, message_size)
    };
    let tag = &mut *tag.cast::<[u8; 16]>();
    Error::status(state.encrypt(nonce, aad, message, tag))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_xchacha20poly1305_decrypt(
    state: *const StedyXChaCha20Poly1305State,
    nonce: *const u8,
    aad: *const u8,
    aad_size: usize,
    message: *mut u8,
    message_size: usize,
    tag: *const u8,
) -> c_int {
    let state = &*state.cast::<XChaCha20Poly1305>();
    let nonce = &*nonce.cast::<[u8; 24]>();
    let aad = if aad_size == 0 {
        None
    } else if aad.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(aad, aad_size))
    };
    let message = if message_size == 0 {
        &mut []
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(message, message_size)
    };
    let tag = &*tag.cast::<[u8; 16]>();
    Error::status(state.decrypt(nonce, aad, message, tag))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_xchacha20poly1305_generate_key(
    csprng: *mut StedyCsprng,
    key: *mut u8,
) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let key = &mut *key.cast::<[u8; 32]>();
    Error::status(XChaCha20Poly1305::generate_key(csprng, key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_xchacha20poly1305_generate_nonce(
    csprng: *mut StedyCsprng,
    nonce: *mut u8,
) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let nonce = &mut *nonce.cast::<[u8; 24]>();
    Error::status(XChaCha20Poly1305::generate_nonce(csprng, nonce))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_xchacha20poly1305_increment_nonce(nonce: *mut u8) -> c_int {
    let nonce = &mut *nonce.cast::<[u8; 24]>();
    Error::status(XChaCha20Poly1305::increment_nonce(nonce))
}

const STEDY_XSALSA20POLY1305_STATE_WORDS: usize = 4;

#[repr(C)]
pub struct StedyXSalsa20Poly1305State {
    opaque: [u64; STEDY_XSALSA20POLY1305_STATE_WORDS],
}

const _: () = assert!(
    size_of::<XSalsa20Poly1305>() <= size_of::<StedyXSalsa20Poly1305State>()
        && align_of::<XSalsa20Poly1305>() <= align_of::<StedyXSalsa20Poly1305State>()
);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_xsalsa20poly1305_init(
    state: *mut StedyXSalsa20Poly1305State,
    key: *const u8,
) -> c_int {
    let key = &*key.cast::<[u8; 32]>();
    let value = XSalsa20Poly1305::new(key);
    state
        .cast::<XSalsa20Poly1305>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_xsalsa20poly1305_encrypt(
    state: *const StedyXSalsa20Poly1305State,
    nonce: *const u8,
    message: *mut u8,
    message_size: usize,
    tag: *mut u8,
) -> c_int {
    let state = &*state.cast::<XSalsa20Poly1305>();
    let nonce = &*nonce.cast::<[u8; 24]>();
    let message = if message_size == 0 {
        &mut []
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(message, message_size)
    };
    let tag = &mut *tag.cast::<[u8; 16]>();
    Error::status(state.encrypt(nonce, message, tag))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_xsalsa20poly1305_decrypt(
    state: *const StedyXSalsa20Poly1305State,
    nonce: *const u8,
    message: *mut u8,
    message_size: usize,
    tag: *const u8,
) -> c_int {
    let state = &*state.cast::<XSalsa20Poly1305>();
    let nonce = &*nonce.cast::<[u8; 24]>();
    let message = if message_size == 0 {
        &mut []
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(message, message_size)
    };
    let tag = &*tag.cast::<[u8; 16]>();
    Error::status(state.decrypt(nonce, message, tag))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_xsalsa20poly1305_generate_key(
    csprng: *mut StedyCsprng,
    key: *mut u8,
) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let key = &mut *key.cast::<[u8; 32]>();
    Error::status(XSalsa20Poly1305::generate_key(csprng, key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_xsalsa20poly1305_generate_nonce(
    csprng: *mut StedyCsprng,
    nonce: *mut u8,
) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let nonce = &mut *nonce.cast::<[u8; 24]>();
    Error::status(XSalsa20Poly1305::generate_nonce(csprng, nonce))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_xsalsa20poly1305_increment_nonce(nonce: *mut u8) -> c_int {
    let nonce = &mut *nonce.cast::<[u8; 24]>();
    Error::status(XSalsa20Poly1305::increment_nonce(nonce))
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub extern "C" fn stedy_aes128_gcm_is_accelerated() -> bool {
    Aes128Gcm::is_accelerated()
}

#[cfg(feature = "aes")]
const STEDY_AES128_GCM_STATE_WORDS: usize = 32;

#[cfg(feature = "aes")]
#[repr(C)]
pub struct StedyAes128GcmState {
    opaque: [u64; STEDY_AES128_GCM_STATE_WORDS],
}

#[cfg(feature = "aes")]
const _: () = assert!(
    size_of::<Aes128Gcm>() <= size_of::<StedyAes128GcmState>()
        && align_of::<Aes128Gcm>() <= align_of::<StedyAes128GcmState>()
);

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes128_gcm_init(
    state: *mut StedyAes128GcmState,
    key: *const u8,
) -> c_int {
    let key = &*key.cast::<[u8; 16]>();
    let value = Aes128Gcm::new(key);
    state
        .cast::<Aes128Gcm>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes128_gcm_encrypt(
    state: *const StedyAes128GcmState,
    nonce: *const u8,
    aad: *const u8,
    aad_size: usize,
    message: *mut u8,
    message_size: usize,
    tag: *mut u8,
) -> c_int {
    let state = &*state.cast::<Aes128Gcm>();
    let nonce = &*nonce.cast::<[u8; 12]>();
    let aad = if aad_size == 0 {
        None
    } else if aad.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(aad, aad_size))
    };
    let message = if message_size == 0 {
        &mut []
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(message, message_size)
    };
    let tag = &mut *tag.cast::<[u8; 16]>();
    Error::status(state.encrypt(nonce, aad, message, tag))
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes128_gcm_decrypt(
    state: *const StedyAes128GcmState,
    nonce: *const u8,
    aad: *const u8,
    aad_size: usize,
    message: *mut u8,
    message_size: usize,
    tag: *const u8,
) -> c_int {
    let state = &*state.cast::<Aes128Gcm>();
    let nonce = &*nonce.cast::<[u8; 12]>();
    let aad = if aad_size == 0 {
        None
    } else if aad.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(aad, aad_size))
    };
    let message = if message_size == 0 {
        &mut []
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(message, message_size)
    };
    let tag = &*tag.cast::<[u8; 16]>();
    Error::status(state.decrypt(nonce, aad, message, tag))
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes128_gcm_generate_key(
    csprng: *mut StedyCsprng,
    key: *mut u8,
) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let key = &mut *key.cast::<[u8; 16]>();
    Error::status(Aes128Gcm::generate_key(csprng, key))
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes128_gcm_increment_nonce(nonce: *mut u8) -> c_int {
    let nonce = &mut *nonce.cast::<[u8; 12]>();
    Error::status(Aes128Gcm::increment_nonce(nonce))
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub extern "C" fn stedy_aes256_gcm_is_accelerated() -> bool {
    Aes256Gcm::is_accelerated()
}

#[cfg(feature = "aes")]
const STEDY_AES256_GCM_STATE_WORDS: usize = 32;

#[cfg(feature = "aes")]
#[repr(C)]
pub struct StedyAes256GcmState {
    opaque: [u64; STEDY_AES256_GCM_STATE_WORDS],
}

#[cfg(feature = "aes")]
const _: () = assert!(
    size_of::<Aes256Gcm>() <= size_of::<StedyAes256GcmState>()
        && align_of::<Aes256Gcm>() <= align_of::<StedyAes256GcmState>()
);

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes256_gcm_init(
    state: *mut StedyAes256GcmState,
    key: *const u8,
) -> c_int {
    let key = &*key.cast::<[u8; 32]>();
    let value = Aes256Gcm::new(key);
    state
        .cast::<Aes256Gcm>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes256_gcm_encrypt(
    state: *const StedyAes256GcmState,
    nonce: *const u8,
    aad: *const u8,
    aad_size: usize,
    message: *mut u8,
    message_size: usize,
    tag: *mut u8,
) -> c_int {
    let state = &*state.cast::<Aes256Gcm>();
    let nonce = &*nonce.cast::<[u8; 12]>();
    let aad = if aad_size == 0 {
        None
    } else if aad.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(aad, aad_size))
    };
    let message = if message_size == 0 {
        &mut []
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(message, message_size)
    };
    let tag = &mut *tag.cast::<[u8; 16]>();
    Error::status(state.encrypt(nonce, aad, message, tag))
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes256_gcm_decrypt(
    state: *const StedyAes256GcmState,
    nonce: *const u8,
    aad: *const u8,
    aad_size: usize,
    message: *mut u8,
    message_size: usize,
    tag: *const u8,
) -> c_int {
    let state = &*state.cast::<Aes256Gcm>();
    let nonce = &*nonce.cast::<[u8; 12]>();
    let aad = if aad_size == 0 {
        None
    } else if aad.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(aad, aad_size))
    };
    let message = if message_size == 0 {
        &mut []
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(message, message_size)
    };
    let tag = &*tag.cast::<[u8; 16]>();
    Error::status(state.decrypt(nonce, aad, message, tag))
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes256_gcm_generate_key(
    csprng: *mut StedyCsprng,
    key: *mut u8,
) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let key = &mut *key.cast::<[u8; 32]>();
    Error::status(Aes256Gcm::generate_key(csprng, key))
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes256_gcm_increment_nonce(nonce: *mut u8) -> c_int {
    let nonce = &mut *nonce.cast::<[u8; 12]>();
    Error::status(Aes256Gcm::increment_nonce(nonce))
}
