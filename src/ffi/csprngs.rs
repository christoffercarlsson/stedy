use {
    crate::{
        Error,
        csprngs::{ChaCha20Rng, HmacDrbg},
        hashes::{Sha256, Sha384, Sha512},
        memory::Wipe,
    },
    core::{ffi::c_int, slice},
};

#[cfg(feature = "aes")]
use crate::csprngs::{Aes128CtrRng, Aes256CtrRng};

const STEDY_CSPRNG_WORDS: usize = 19;

#[repr(C)]
pub struct StedyCsprng {
    opaque: [u64; STEDY_CSPRNG_WORDS],
}

const _: () = assert!(
    size_of::<ChaCha20Rng>() <= size_of::<StedyCsprng>()
        && align_of::<ChaCha20Rng>() <= align_of::<StedyCsprng>()
);

#[cfg(feature = "aes")]
const STEDY_AES128_CTR_CSPRNG_WORDS: usize = 51;

#[cfg(feature = "aes")]
#[repr(C)]
pub struct StedyAes128CtrCsprng {
    opaque: [u64; STEDY_AES128_CTR_CSPRNG_WORDS],
}

#[cfg(feature = "aes")]
const _: () = assert!(
    size_of::<Aes128CtrRng>() <= size_of::<StedyAes128CtrCsprng>()
        && align_of::<Aes128CtrRng>() <= align_of::<StedyAes128CtrCsprng>()
);

#[cfg(feature = "aes")]
const STEDY_AES256_CTR_CSPRNG_WORDS: usize = 51;

#[cfg(feature = "aes")]
#[repr(C)]
pub struct StedyAes256CtrCsprng {
    opaque: [u64; STEDY_AES256_CTR_CSPRNG_WORDS],
}

#[cfg(feature = "aes")]
const _: () = assert!(
    size_of::<Aes256CtrRng>() <= size_of::<StedyAes256CtrCsprng>()
        && align_of::<Aes256CtrRng>() <= align_of::<StedyAes256CtrCsprng>()
);

const STEDY_HMAC_DRBG_SHA256_WORDS: usize = 9;

#[repr(C)]
pub struct StedyHmacDrbgSha256 {
    opaque: [u64; STEDY_HMAC_DRBG_SHA256_WORDS],
}

const _: () = assert!(
    size_of::<HmacDrbg<Sha256>>() <= size_of::<StedyHmacDrbgSha256>()
        && align_of::<HmacDrbg<Sha256>>() <= align_of::<StedyHmacDrbgSha256>()
);

const STEDY_HMAC_DRBG_SHA384_WORDS: usize = 13;

#[repr(C)]
pub struct StedyHmacDrbgSha384 {
    opaque: [u64; STEDY_HMAC_DRBG_SHA384_WORDS],
}

const _: () = assert!(
    size_of::<HmacDrbg<Sha384>>() <= size_of::<StedyHmacDrbgSha384>()
        && align_of::<HmacDrbg<Sha384>>() <= align_of::<StedyHmacDrbgSha384>()
);

const STEDY_HMAC_DRBG_SHA512_WORDS: usize = 17;

#[repr(C)]
pub struct StedyHmacDrbgSha512 {
    opaque: [u64; STEDY_HMAC_DRBG_SHA512_WORDS],
}

const _: () = assert!(
    size_of::<HmacDrbg<Sha512>>() <= size_of::<StedyHmacDrbgSha512>()
        && align_of::<HmacDrbg<Sha512>>() <= align_of::<StedyHmacDrbgSha512>()
);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_csprng_from(seed: *const u8, csprng: *mut StedyCsprng) -> c_int {
    let seed = &*seed.cast::<[u8; 96]>();
    let value = ChaCha20Rng::from(seed);
    csprng
        .cast::<ChaCha20Rng>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_csprng_fill(
    csprng: *mut StedyCsprng,
    bytes: *mut u8,
    bytes_size: usize,
) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let bytes = if bytes_size == 0 {
        &mut []
    } else if bytes.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(bytes, bytes_size)
    };
    Error::status(csprng.fill(bytes))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_csprng_next_u32(csprng: *mut StedyCsprng, value: *mut u32) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let value = &mut *value;
    match csprng.next_u32() {
        Ok(next) => {
            *value = next;
            0
        }
        Err(error) => error.code(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_csprng_next_u64(csprng: *mut StedyCsprng, value: *mut u64) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let value = &mut *value;
    match csprng.next_u64() {
        Ok(next) => {
            *value = next;
            0
        }
        Err(error) => error.code(),
    }
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes128_ctr_csprng_from(
    seed: *const u8,
    csprng: *mut StedyAes128CtrCsprng,
) -> c_int {
    let seed = &*seed.cast::<[u8; 64]>();
    let value = Aes128CtrRng::from(seed);
    csprng
        .cast::<Aes128CtrRng>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes128_ctr_csprng_fill(
    csprng: *mut StedyAes128CtrCsprng,
    bytes: *mut u8,
    bytes_size: usize,
) -> c_int {
    let csprng = &mut *csprng.cast::<Aes128CtrRng>();
    let bytes = if bytes_size == 0 {
        &mut []
    } else if bytes.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(bytes, bytes_size)
    };
    Error::status(csprng.fill(bytes))
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes128_ctr_csprng_next_u32(
    csprng: *mut StedyAes128CtrCsprng,
    value: *mut u32,
) -> c_int {
    let csprng = &mut *csprng.cast::<Aes128CtrRng>();
    let value = &mut *value;
    match csprng.next_u32() {
        Ok(next) => {
            *value = next;
            0
        }
        Err(error) => error.code(),
    }
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes128_ctr_csprng_next_u64(
    csprng: *mut StedyAes128CtrCsprng,
    value: *mut u64,
) -> c_int {
    let csprng = &mut *csprng.cast::<Aes128CtrRng>();
    let value = &mut *value;
    match csprng.next_u64() {
        Ok(next) => {
            *value = next;
            0
        }
        Err(error) => error.code(),
    }
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes256_ctr_csprng_from(
    seed: *const u8,
    csprng: *mut StedyAes256CtrCsprng,
) -> c_int {
    let seed = &*seed.cast::<[u8; 96]>();
    let value = Aes256CtrRng::from(seed);
    csprng
        .cast::<Aes256CtrRng>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes256_ctr_csprng_fill(
    csprng: *mut StedyAes256CtrCsprng,
    bytes: *mut u8,
    bytes_size: usize,
) -> c_int {
    let csprng = &mut *csprng.cast::<Aes256CtrRng>();
    let bytes = if bytes_size == 0 {
        &mut []
    } else if bytes.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(bytes, bytes_size)
    };
    Error::status(csprng.fill(bytes))
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes256_ctr_csprng_next_u32(
    csprng: *mut StedyAes256CtrCsprng,
    value: *mut u32,
) -> c_int {
    let csprng = &mut *csprng.cast::<Aes256CtrRng>();
    let value = &mut *value;
    match csprng.next_u32() {
        Ok(next) => {
            *value = next;
            0
        }
        Err(error) => error.code(),
    }
}

#[cfg(feature = "aes")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_aes256_ctr_csprng_next_u64(
    csprng: *mut StedyAes256CtrCsprng,
    value: *mut u64,
) -> c_int {
    let csprng = &mut *csprng.cast::<Aes256CtrRng>();
    let value = &mut *value;
    match csprng.next_u64() {
        Ok(next) => {
            *value = next;
            0
        }
        Err(error) => error.code(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_drbg_sha256_from(
    seed: *const u8,
    csprng: *mut StedyHmacDrbgSha256,
) -> c_int {
    let seed = &*seed.cast::<[u8; 32]>();
    let value = HmacDrbg::<Sha256>::from(seed);
    csprng
        .cast::<HmacDrbg<Sha256>>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_drbg_sha256_instantiate(
    entropy: *const u8,
    entropy_size: usize,
    nonce: *const u8,
    nonce_size: usize,
    csprng: *mut StedyHmacDrbgSha256,
) -> c_int {
    let entropy = if entropy_size == 0 {
        &[]
    } else if entropy.is_null() {
        (*csprng).opaque.wipe();
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(entropy, entropy_size)
    };
    let nonce = if nonce_size == 0 {
        &[]
    } else if nonce.is_null() {
        (*csprng).opaque.wipe();
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(nonce, nonce_size)
    };
    if entropy.len() < HmacDrbg::<Sha256>::MIN_ENTROPY_SIZE {
        (*csprng).opaque.wipe();
        return Error::Misuse.code();
    }
    let value = HmacDrbg::<Sha256>::new(entropy, nonce);
    csprng
        .cast::<HmacDrbg<Sha256>>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_drbg_sha256_fill(
    csprng: *mut StedyHmacDrbgSha256,
    bytes: *mut u8,
    bytes_size: usize,
) -> c_int {
    let csprng = &mut *csprng.cast::<HmacDrbg<Sha256>>();
    let bytes = if bytes_size == 0 {
        &mut []
    } else if bytes.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(bytes, bytes_size)
    };
    Error::status(csprng.fill(bytes))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_drbg_sha256_next_u32(
    csprng: *mut StedyHmacDrbgSha256,
    value: *mut u32,
) -> c_int {
    let csprng = &mut *csprng.cast::<HmacDrbg<Sha256>>();
    let value = &mut *value;
    match csprng.next_u32() {
        Ok(next) => {
            *value = next;
            0
        }
        Err(error) => error.code(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_drbg_sha256_next_u64(
    csprng: *mut StedyHmacDrbgSha256,
    value: *mut u64,
) -> c_int {
    let csprng = &mut *csprng.cast::<HmacDrbg<Sha256>>();
    let value = &mut *value;
    match csprng.next_u64() {
        Ok(next) => {
            *value = next;
            0
        }
        Err(error) => error.code(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_drbg_sha384_from(
    seed: *const u8,
    csprng: *mut StedyHmacDrbgSha384,
) -> c_int {
    let seed = &*seed.cast::<[u8; 48]>();
    let value = HmacDrbg::<Sha384>::from(seed);
    csprng
        .cast::<HmacDrbg<Sha384>>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_drbg_sha384_instantiate(
    entropy: *const u8,
    entropy_size: usize,
    nonce: *const u8,
    nonce_size: usize,
    csprng: *mut StedyHmacDrbgSha384,
) -> c_int {
    let entropy = if entropy_size == 0 {
        &[]
    } else if entropy.is_null() {
        (*csprng).opaque.wipe();
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(entropy, entropy_size)
    };
    let nonce = if nonce_size == 0 {
        &[]
    } else if nonce.is_null() {
        (*csprng).opaque.wipe();
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(nonce, nonce_size)
    };
    if entropy.len() < HmacDrbg::<Sha384>::MIN_ENTROPY_SIZE {
        (*csprng).opaque.wipe();
        return Error::Misuse.code();
    }
    let value = HmacDrbg::<Sha384>::new(entropy, nonce);
    csprng
        .cast::<HmacDrbg<Sha384>>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_drbg_sha384_fill(
    csprng: *mut StedyHmacDrbgSha384,
    bytes: *mut u8,
    bytes_size: usize,
) -> c_int {
    let csprng = &mut *csprng.cast::<HmacDrbg<Sha384>>();
    let bytes = if bytes_size == 0 {
        &mut []
    } else if bytes.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(bytes, bytes_size)
    };
    Error::status(csprng.fill(bytes))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_drbg_sha384_next_u32(
    csprng: *mut StedyHmacDrbgSha384,
    value: *mut u32,
) -> c_int {
    let csprng = &mut *csprng.cast::<HmacDrbg<Sha384>>();
    let value = &mut *value;
    match csprng.next_u32() {
        Ok(next) => {
            *value = next;
            0
        }
        Err(error) => error.code(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_drbg_sha384_next_u64(
    csprng: *mut StedyHmacDrbgSha384,
    value: *mut u64,
) -> c_int {
    let csprng = &mut *csprng.cast::<HmacDrbg<Sha384>>();
    let value = &mut *value;
    match csprng.next_u64() {
        Ok(next) => {
            *value = next;
            0
        }
        Err(error) => error.code(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_drbg_sha512_from(
    seed: *const u8,
    csprng: *mut StedyHmacDrbgSha512,
) -> c_int {
    let seed = &*seed.cast::<[u8; 64]>();
    let value = HmacDrbg::<Sha512>::from(seed);
    csprng
        .cast::<HmacDrbg<Sha512>>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_drbg_sha512_instantiate(
    entropy: *const u8,
    entropy_size: usize,
    nonce: *const u8,
    nonce_size: usize,
    csprng: *mut StedyHmacDrbgSha512,
) -> c_int {
    let entropy = if entropy_size == 0 {
        &[]
    } else if entropy.is_null() {
        (*csprng).opaque.wipe();
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(entropy, entropy_size)
    };
    let nonce = if nonce_size == 0 {
        &[]
    } else if nonce.is_null() {
        (*csprng).opaque.wipe();
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(nonce, nonce_size)
    };
    if entropy.len() < HmacDrbg::<Sha512>::MIN_ENTROPY_SIZE {
        (*csprng).opaque.wipe();
        return Error::Misuse.code();
    }
    let value = HmacDrbg::<Sha512>::new(entropy, nonce);
    csprng
        .cast::<HmacDrbg<Sha512>>()
        .copy_from_nonoverlapping(&raw const value, 1);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_drbg_sha512_fill(
    csprng: *mut StedyHmacDrbgSha512,
    bytes: *mut u8,
    bytes_size: usize,
) -> c_int {
    let csprng = &mut *csprng.cast::<HmacDrbg<Sha512>>();
    let bytes = if bytes_size == 0 {
        &mut []
    } else if bytes.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(bytes, bytes_size)
    };
    Error::status(csprng.fill(bytes))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_drbg_sha512_next_u32(
    csprng: *mut StedyHmacDrbgSha512,
    value: *mut u32,
) -> c_int {
    let csprng = &mut *csprng.cast::<HmacDrbg<Sha512>>();
    let value = &mut *value;
    match csprng.next_u32() {
        Ok(next) => {
            *value = next;
            0
        }
        Err(error) => error.code(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hmac_drbg_sha512_next_u64(
    csprng: *mut StedyHmacDrbgSha512,
    value: *mut u64,
) -> c_int {
    let csprng = &mut *csprng.cast::<HmacDrbg<Sha512>>();
    let value = &mut *value;
    match csprng.next_u64() {
        Ok(next) => {
            *value = next;
            0
        }
        Err(error) => error.code(),
    }
}
