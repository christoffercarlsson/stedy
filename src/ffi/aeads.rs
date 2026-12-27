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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_chacha20poly1305_encrypt(
    key: *const u8,
    nonce: *const u8,
    aad: *const u8,
    aad_size: usize,
    message: *mut u8,
    message_size: usize,
    tag: *mut u8,
) -> c_int {
    let key = &*key.cast::<[u8; 32]>();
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
    Error::status(ChaCha20Poly1305::encrypt(key, nonce, aad, message, tag))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_chacha20poly1305_decrypt(
    key: *const u8,
    nonce: *const u8,
    aad: *const u8,
    aad_size: usize,
    message: *mut u8,
    message_size: usize,
    tag: *const u8,
) -> c_int {
    let key = &*key.cast::<[u8; 32]>();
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
    Error::status(ChaCha20Poly1305::decrypt(key, nonce, aad, message, tag))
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_xchacha20poly1305_encrypt(
    key: *const u8,
    nonce: *const u8,
    aad: *const u8,
    aad_size: usize,
    message: *mut u8,
    message_size: usize,
    tag: *mut u8,
) -> c_int {
    let key = &*key.cast::<[u8; 32]>();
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
    Error::status(XChaCha20Poly1305::encrypt(key, nonce, aad, message, tag))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_xchacha20poly1305_decrypt(
    key: *const u8,
    nonce: *const u8,
    aad: *const u8,
    aad_size: usize,
    message: *mut u8,
    message_size: usize,
    tag: *const u8,
) -> c_int {
    let key = &*key.cast::<[u8; 32]>();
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
    Error::status(XChaCha20Poly1305::decrypt(key, nonce, aad, message, tag))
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_xsalsa20poly1305_encrypt(
    key: *const u8,
    nonce: *const u8,
    message: *mut u8,
    message_size: usize,
    tag: *mut u8,
) -> c_int {
    let key = &*key.cast::<[u8; 32]>();
    let nonce = &*nonce.cast::<[u8; 24]>();
    let message = if message_size == 0 {
        &mut []
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(message, message_size)
    };
    let tag = &mut *tag.cast::<[u8; 16]>();
    Error::status(XSalsa20Poly1305::encrypt(key, nonce, message, tag))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_xsalsa20poly1305_decrypt(
    key: *const u8,
    nonce: *const u8,
    message: *mut u8,
    message_size: usize,
    tag: *const u8,
) -> c_int {
    let key = &*key.cast::<[u8; 32]>();
    let nonce = &*nonce.cast::<[u8; 24]>();
    let message = if message_size == 0 {
        &mut []
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(message, message_size)
    };
    let tag = &*tag.cast::<[u8; 16]>();
    Error::status(XSalsa20Poly1305::decrypt(key, nonce, message, tag))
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
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes128_gcm_encrypt(
    key: *const u8,
    nonce: *const u8,
    aad: *const u8,
    aad_size: usize,
    message: *mut u8,
    message_size: usize,
    tag: *mut u8,
) -> c_int {
    let key = &*key.cast::<[u8; 16]>();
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
    Error::status(Aes128Gcm::encrypt(key, nonce, aad, message, tag))
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes128_gcm_decrypt(
    key: *const u8,
    nonce: *const u8,
    aad: *const u8,
    aad_size: usize,
    message: *mut u8,
    message_size: usize,
    tag: *const u8,
) -> c_int {
    let key = &*key.cast::<[u8; 16]>();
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
    Error::status(Aes128Gcm::decrypt(key, nonce, aad, message, tag))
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
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes256_gcm_encrypt(
    key: *const u8,
    nonce: *const u8,
    aad: *const u8,
    aad_size: usize,
    message: *mut u8,
    message_size: usize,
    tag: *mut u8,
) -> c_int {
    let key = &*key.cast::<[u8; 32]>();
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
    Error::status(Aes256Gcm::encrypt(key, nonce, aad, message, tag))
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes256_gcm_decrypt(
    key: *const u8,
    nonce: *const u8,
    aad: *const u8,
    aad_size: usize,
    message: *mut u8,
    message_size: usize,
    tag: *const u8,
) -> c_int {
    let key = &*key.cast::<[u8; 32]>();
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
    Error::status(Aes256Gcm::decrypt(key, nonce, aad, message, tag))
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
