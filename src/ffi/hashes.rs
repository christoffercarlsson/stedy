use {
    crate::{
        Error,
        hashes::{
            Blake2b160, Blake2b256, Blake2b384, Blake2b512, Blake2s128, Blake2s160, Blake2s224,
            Blake2s256, Sha3_224, Sha3_256, Sha3_384, Sha3_512, Sha256, Sha384, Sha512, Shake128,
            Shake128Reader, Shake256, Shake256Reader,
        },
        memory::Wipe,
    },
    core::{ffi::c_int, slice},
};

#[cfg(feature = "hazmat")]
use crate::hashes::Sha1;

#[cfg(feature = "hazmat")]
const STEDY_SHA1_STATE_WORDS: usize = 12;

#[cfg(feature = "hazmat")]
#[repr(C)]
pub struct StedySha1State {
    opaque: [u64; STEDY_SHA1_STATE_WORDS],
}

#[cfg(feature = "hazmat")]
const _: () = assert!(
    size_of::<Sha1>() <= size_of::<StedySha1State>()
        && align_of::<Sha1>() <= align_of::<StedySha1State>()
);

const STEDY_SHA256_STATE_WORDS: usize = 14;

#[repr(C)]
pub struct StedySha256State {
    opaque: [u64; STEDY_SHA256_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Sha256>() <= size_of::<StedySha256State>()
        && align_of::<Sha256>() <= align_of::<StedySha256State>()
);

const STEDY_SHA384_STATE_WORDS: usize = 26;

#[repr(C)]
pub struct StedySha384State {
    opaque: [u64; STEDY_SHA384_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Sha384>() <= size_of::<StedySha384State>()
        && align_of::<Sha384>() <= align_of::<StedySha384State>()
);

const STEDY_SHA512_STATE_WORDS: usize = 26;

#[repr(C)]
pub struct StedySha512State {
    opaque: [u64; STEDY_SHA512_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Sha512>() <= size_of::<StedySha512State>()
        && align_of::<Sha512>() <= align_of::<StedySha512State>()
);

const STEDY_SHA3_224_STATE_WORDS: usize = 44;

#[repr(C)]
pub struct StedySha3224State {
    opaque: [u64; STEDY_SHA3_224_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Sha3_224>() <= size_of::<StedySha3224State>()
        && align_of::<Sha3_224>() <= align_of::<StedySha3224State>()
);

const STEDY_SHA3_256_STATE_WORDS: usize = 43;

#[repr(C)]
pub struct StedySha3256State {
    opaque: [u64; STEDY_SHA3_256_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Sha3_256>() <= size_of::<StedySha3256State>()
        && align_of::<Sha3_256>() <= align_of::<StedySha3256State>()
);

const STEDY_SHA3_384_STATE_WORDS: usize = 39;

#[repr(C)]
pub struct StedySha3384State {
    opaque: [u64; STEDY_SHA3_384_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Sha3_384>() <= size_of::<StedySha3384State>()
        && align_of::<Sha3_384>() <= align_of::<StedySha3384State>()
);

const STEDY_SHA3_512_STATE_WORDS: usize = 35;

#[repr(C)]
pub struct StedySha3512State {
    opaque: [u64; STEDY_SHA3_512_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Sha3_512>() <= size_of::<StedySha3512State>()
        && align_of::<Sha3_512>() <= align_of::<StedySha3512State>()
);

const STEDY_BLAKE2B160_STATE_WORDS: usize = 36;

#[repr(C)]
pub struct StedyBlake2b160State {
    opaque: [u64; STEDY_BLAKE2B160_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Blake2b160>() <= size_of::<StedyBlake2b160State>()
        && align_of::<Blake2b160>() <= align_of::<StedyBlake2b160State>()
);

const STEDY_BLAKE2B256_STATE_WORDS: usize = 36;

#[repr(C)]
pub struct StedyBlake2b256State {
    opaque: [u64; STEDY_BLAKE2B256_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Blake2b256>() <= size_of::<StedyBlake2b256State>()
        && align_of::<Blake2b256>() <= align_of::<StedyBlake2b256State>()
);

const STEDY_BLAKE2B384_STATE_WORDS: usize = 36;

#[repr(C)]
pub struct StedyBlake2b384State {
    opaque: [u64; STEDY_BLAKE2B384_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Blake2b384>() <= size_of::<StedyBlake2b384State>()
        && align_of::<Blake2b384>() <= align_of::<StedyBlake2b384State>()
);

const STEDY_BLAKE2B512_STATE_WORDS: usize = 36;

#[repr(C)]
pub struct StedyBlake2b512State {
    opaque: [u64; STEDY_BLAKE2B512_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Blake2b512>() <= size_of::<StedyBlake2b512State>()
        && align_of::<Blake2b512>() <= align_of::<StedyBlake2b512State>()
);

const STEDY_BLAKE2S128_STATE_WORDS: usize = 19;

#[repr(C)]
pub struct StedyBlake2s128State {
    opaque: [u64; STEDY_BLAKE2S128_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Blake2s128>() <= size_of::<StedyBlake2s128State>()
        && align_of::<Blake2s128>() <= align_of::<StedyBlake2s128State>()
);

const STEDY_BLAKE2S160_STATE_WORDS: usize = 19;

#[repr(C)]
pub struct StedyBlake2s160State {
    opaque: [u64; STEDY_BLAKE2S160_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Blake2s160>() <= size_of::<StedyBlake2s160State>()
        && align_of::<Blake2s160>() <= align_of::<StedyBlake2s160State>()
);

const STEDY_BLAKE2S224_STATE_WORDS: usize = 19;

#[repr(C)]
pub struct StedyBlake2s224State {
    opaque: [u64; STEDY_BLAKE2S224_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Blake2s224>() <= size_of::<StedyBlake2s224State>()
        && align_of::<Blake2s224>() <= align_of::<StedyBlake2s224State>()
);

const STEDY_BLAKE2S256_STATE_WORDS: usize = 19;

#[repr(C)]
pub struct StedyBlake2s256State {
    opaque: [u64; STEDY_BLAKE2S256_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Blake2s256>() <= size_of::<StedyBlake2s256State>()
        && align_of::<Blake2s256>() <= align_of::<StedyBlake2s256State>()
);

const STEDY_SHAKE128_STATE_WORDS: usize = 47;

#[repr(C)]
pub struct StedyShake128State {
    opaque: [u64; STEDY_SHAKE128_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Shake128>() <= size_of::<StedyShake128State>()
        && align_of::<Shake128>() <= align_of::<StedyShake128State>()
);

const STEDY_SHAKE128_READER_STATE_WORDS: usize = 48;

#[repr(C)]
pub struct StedyShake128ReaderState {
    opaque: [u64; STEDY_SHAKE128_READER_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Shake128Reader>() <= size_of::<StedyShake128ReaderState>()
        && align_of::<Shake128Reader>() <= align_of::<StedyShake128ReaderState>()
);

const STEDY_SHAKE256_STATE_WORDS: usize = 43;

#[repr(C)]
pub struct StedyShake256State {
    opaque: [u64; STEDY_SHAKE256_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Shake256>() <= size_of::<StedyShake256State>()
        && align_of::<Shake256>() <= align_of::<StedyShake256State>()
);

const STEDY_SHAKE256_READER_STATE_WORDS: usize = 44;

#[repr(C)]
pub struct StedyShake256ReaderState {
    opaque: [u64; STEDY_SHAKE256_READER_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Shake256Reader>() <= size_of::<StedyShake256ReaderState>()
        && align_of::<Shake256Reader>() <= align_of::<StedyShake256ReaderState>()
);

#[unsafe(no_mangle)]
pub extern "C" fn stedy_sha256_is_accelerated() -> bool {
    Sha256::is_accelerated()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha256(
    message: *const u8,
    message_size: usize,
    digest: *mut u8,
) -> c_int {
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let digest = &mut *digest.cast::<[u8; 32]>();
    Sha256::digest(message, digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha256_init(state: *mut StedySha256State) -> c_int {
    state.cast::<Sha256>().write(Sha256::new());
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha256_update(
    state: *mut StedySha256State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Sha256>();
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
pub unsafe extern "C" fn stedy_sha256_finalize(
    state: *mut StedySha256State,
    digest: *mut u8,
) -> c_int {
    let digest = &mut *digest.cast::<[u8; 32]>();
    (*state.cast::<Sha256>()).finalize_into(digest);
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn stedy_sha384_is_accelerated() -> bool {
    Sha384::is_accelerated()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha384(
    message: *const u8,
    message_size: usize,
    digest: *mut u8,
) -> c_int {
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let digest = &mut *digest.cast::<[u8; 48]>();
    Sha384::digest(message, digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha384_init(state: *mut StedySha384State) -> c_int {
    state.cast::<Sha384>().write(Sha384::new());
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha384_update(
    state: *mut StedySha384State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Sha384>();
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
pub unsafe extern "C" fn stedy_sha384_finalize(
    state: *mut StedySha384State,
    digest: *mut u8,
) -> c_int {
    let digest = &mut *digest.cast::<[u8; 48]>();
    (*state.cast::<Sha384>()).finalize_into(digest);
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn stedy_sha512_is_accelerated() -> bool {
    Sha512::is_accelerated()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha512(
    message: *const u8,
    message_size: usize,
    digest: *mut u8,
) -> c_int {
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let digest = &mut *digest.cast::<[u8; 64]>();
    Sha512::digest(message, digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha512_init(state: *mut StedySha512State) -> c_int {
    state.cast::<Sha512>().write(Sha512::new());
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha512_update(
    state: *mut StedySha512State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Sha512>();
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
pub unsafe extern "C" fn stedy_sha512_finalize(
    state: *mut StedySha512State,
    digest: *mut u8,
) -> c_int {
    let digest = &mut *digest.cast::<[u8; 64]>();
    (*state.cast::<Sha512>()).finalize_into(digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha3_224(
    message: *const u8,
    message_size: usize,
    digest: *mut u8,
) -> c_int {
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let digest = &mut *digest.cast::<[u8; 28]>();
    Sha3_224::digest(message, digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha3_224_init(state: *mut StedySha3224State) -> c_int {
    state.cast::<Sha3_224>().write(Sha3_224::new());
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha3_224_update(
    state: *mut StedySha3224State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Sha3_224>();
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
pub unsafe extern "C" fn stedy_sha3_224_finalize(
    state: *mut StedySha3224State,
    digest: *mut u8,
) -> c_int {
    let digest = &mut *digest.cast::<[u8; 28]>();
    (*state.cast::<Sha3_224>()).finalize_into(digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha3_256(
    message: *const u8,
    message_size: usize,
    digest: *mut u8,
) -> c_int {
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let digest = &mut *digest.cast::<[u8; 32]>();
    Sha3_256::digest(message, digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha3_256_init(state: *mut StedySha3256State) -> c_int {
    state.cast::<Sha3_256>().write(Sha3_256::new());
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha3_256_update(
    state: *mut StedySha3256State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Sha3_256>();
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
pub unsafe extern "C" fn stedy_sha3_256_finalize(
    state: *mut StedySha3256State,
    digest: *mut u8,
) -> c_int {
    let digest = &mut *digest.cast::<[u8; 32]>();
    (*state.cast::<Sha3_256>()).finalize_into(digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha3_384(
    message: *const u8,
    message_size: usize,
    digest: *mut u8,
) -> c_int {
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let digest = &mut *digest.cast::<[u8; 48]>();
    Sha3_384::digest(message, digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha3_384_init(state: *mut StedySha3384State) -> c_int {
    state.cast::<Sha3_384>().write(Sha3_384::new());
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha3_384_update(
    state: *mut StedySha3384State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Sha3_384>();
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
pub unsafe extern "C" fn stedy_sha3_384_finalize(
    state: *mut StedySha3384State,
    digest: *mut u8,
) -> c_int {
    let digest = &mut *digest.cast::<[u8; 48]>();
    (*state.cast::<Sha3_384>()).finalize_into(digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha3_512(
    message: *const u8,
    message_size: usize,
    digest: *mut u8,
) -> c_int {
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let digest = &mut *digest.cast::<[u8; 64]>();
    Sha3_512::digest(message, digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha3_512_init(state: *mut StedySha3512State) -> c_int {
    state.cast::<Sha3_512>().write(Sha3_512::new());
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha3_512_update(
    state: *mut StedySha3512State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Sha3_512>();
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
pub unsafe extern "C" fn stedy_sha3_512_finalize(
    state: *mut StedySha3512State,
    digest: *mut u8,
) -> c_int {
    let digest = &mut *digest.cast::<[u8; 64]>();
    (*state.cast::<Sha3_512>()).finalize_into(digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2b160(
    message: *const u8,
    message_size: usize,
    digest: *mut u8,
) -> c_int {
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let digest = &mut *digest.cast::<[u8; 20]>();
    Blake2b160::digest(message, digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2b160_init(
    state: *mut StedyBlake2b160State,
    key: *const u8,
    key_size: usize,
) -> c_int {
    let key = if key_size == 0 {
        None
    } else if key.is_null() {
        (*state).opaque.wipe();
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(key, key_size))
    };
    match Blake2b160::new(key) {
        Ok(hasher) => {
            state.cast::<Blake2b160>().write(hasher);
            0
        }
        Err(error) => {
            (*state).opaque.wipe();
            error.code()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2b160_update(
    state: *mut StedyBlake2b160State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Blake2b160>();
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
pub unsafe extern "C" fn stedy_blake2b160_finalize(
    state: *mut StedyBlake2b160State,
    digest: *mut u8,
) -> c_int {
    let digest = &mut *digest.cast::<[u8; 20]>();
    (*state.cast::<Blake2b160>()).finalize_into(digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2b160_verify(
    state: *mut StedyBlake2b160State,
    code: *const u8,
) -> c_int {
    let code = &*code.cast::<[u8; 20]>();
    let result = (*state.cast::<Blake2b160>()).verify(code);
    Error::status(result)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2b256(
    message: *const u8,
    message_size: usize,
    digest: *mut u8,
) -> c_int {
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let digest = &mut *digest.cast::<[u8; 32]>();
    Blake2b256::digest(message, digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2b256_init(
    state: *mut StedyBlake2b256State,
    key: *const u8,
    key_size: usize,
) -> c_int {
    let key = if key_size == 0 {
        None
    } else if key.is_null() {
        (*state).opaque.wipe();
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(key, key_size))
    };
    match Blake2b256::new(key) {
        Ok(hasher) => {
            state.cast::<Blake2b256>().write(hasher);
            0
        }
        Err(error) => {
            (*state).opaque.wipe();
            error.code()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2b256_update(
    state: *mut StedyBlake2b256State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Blake2b256>();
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
pub unsafe extern "C" fn stedy_blake2b256_finalize(
    state: *mut StedyBlake2b256State,
    digest: *mut u8,
) -> c_int {
    let digest = &mut *digest.cast::<[u8; 32]>();
    (*state.cast::<Blake2b256>()).finalize_into(digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2b256_verify(
    state: *mut StedyBlake2b256State,
    code: *const u8,
) -> c_int {
    let code = &*code.cast::<[u8; 32]>();
    let result = (*state.cast::<Blake2b256>()).verify(code);
    Error::status(result)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2b384(
    message: *const u8,
    message_size: usize,
    digest: *mut u8,
) -> c_int {
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let digest = &mut *digest.cast::<[u8; 48]>();
    Blake2b384::digest(message, digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2b384_init(
    state: *mut StedyBlake2b384State,
    key: *const u8,
    key_size: usize,
) -> c_int {
    let key = if key_size == 0 {
        None
    } else if key.is_null() {
        (*state).opaque.wipe();
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(key, key_size))
    };
    match Blake2b384::new(key) {
        Ok(hasher) => {
            state.cast::<Blake2b384>().write(hasher);
            0
        }
        Err(error) => {
            (*state).opaque.wipe();
            error.code()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2b384_update(
    state: *mut StedyBlake2b384State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Blake2b384>();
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
pub unsafe extern "C" fn stedy_blake2b384_finalize(
    state: *mut StedyBlake2b384State,
    digest: *mut u8,
) -> c_int {
    let digest = &mut *digest.cast::<[u8; 48]>();
    (*state.cast::<Blake2b384>()).finalize_into(digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2b384_verify(
    state: *mut StedyBlake2b384State,
    code: *const u8,
) -> c_int {
    let code = &*code.cast::<[u8; 48]>();
    let result = (*state.cast::<Blake2b384>()).verify(code);
    Error::status(result)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2b512(
    message: *const u8,
    message_size: usize,
    digest: *mut u8,
) -> c_int {
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let digest = &mut *digest.cast::<[u8; 64]>();
    Blake2b512::digest(message, digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2b512_init(
    state: *mut StedyBlake2b512State,
    key: *const u8,
    key_size: usize,
) -> c_int {
    let key = if key_size == 0 {
        None
    } else if key.is_null() {
        (*state).opaque.wipe();
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(key, key_size))
    };
    match Blake2b512::new(key) {
        Ok(hasher) => {
            state.cast::<Blake2b512>().write(hasher);
            0
        }
        Err(error) => {
            (*state).opaque.wipe();
            error.code()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2b512_update(
    state: *mut StedyBlake2b512State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Blake2b512>();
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
pub unsafe extern "C" fn stedy_blake2b512_finalize(
    state: *mut StedyBlake2b512State,
    digest: *mut u8,
) -> c_int {
    let digest = &mut *digest.cast::<[u8; 64]>();
    (*state.cast::<Blake2b512>()).finalize_into(digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2b512_verify(
    state: *mut StedyBlake2b512State,
    code: *const u8,
) -> c_int {
    let code = &*code.cast::<[u8; 64]>();
    let result = (*state.cast::<Blake2b512>()).verify(code);
    Error::status(result)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2s128(
    message: *const u8,
    message_size: usize,
    digest: *mut u8,
) -> c_int {
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let digest = &mut *digest.cast::<[u8; 16]>();
    Blake2s128::digest(message, digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2s128_init(
    state: *mut StedyBlake2s128State,
    key: *const u8,
    key_size: usize,
) -> c_int {
    let key = if key_size == 0 {
        None
    } else if key.is_null() {
        (*state).opaque.wipe();
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(key, key_size))
    };
    match Blake2s128::new(key) {
        Ok(hasher) => {
            state.cast::<Blake2s128>().write(hasher);
            0
        }
        Err(error) => {
            (*state).opaque.wipe();
            error.code()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2s128_update(
    state: *mut StedyBlake2s128State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Blake2s128>();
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
pub unsafe extern "C" fn stedy_blake2s128_finalize(
    state: *mut StedyBlake2s128State,
    digest: *mut u8,
) -> c_int {
    let digest = &mut *digest.cast::<[u8; 16]>();
    (*state.cast::<Blake2s128>()).finalize_into(digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2s128_verify(
    state: *mut StedyBlake2s128State,
    code: *const u8,
) -> c_int {
    let code = &*code.cast::<[u8; 16]>();
    let result = (*state.cast::<Blake2s128>()).verify(code);
    Error::status(result)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2s160(
    message: *const u8,
    message_size: usize,
    digest: *mut u8,
) -> c_int {
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let digest = &mut *digest.cast::<[u8; 20]>();
    Blake2s160::digest(message, digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2s160_init(
    state: *mut StedyBlake2s160State,
    key: *const u8,
    key_size: usize,
) -> c_int {
    let key = if key_size == 0 {
        None
    } else if key.is_null() {
        (*state).opaque.wipe();
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(key, key_size))
    };
    match Blake2s160::new(key) {
        Ok(hasher) => {
            state.cast::<Blake2s160>().write(hasher);
            0
        }
        Err(error) => {
            (*state).opaque.wipe();
            error.code()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2s160_update(
    state: *mut StedyBlake2s160State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Blake2s160>();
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
pub unsafe extern "C" fn stedy_blake2s160_finalize(
    state: *mut StedyBlake2s160State,
    digest: *mut u8,
) -> c_int {
    let digest = &mut *digest.cast::<[u8; 20]>();
    (*state.cast::<Blake2s160>()).finalize_into(digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2s160_verify(
    state: *mut StedyBlake2s160State,
    code: *const u8,
) -> c_int {
    let code = &*code.cast::<[u8; 20]>();
    let result = (*state.cast::<Blake2s160>()).verify(code);
    Error::status(result)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2s224(
    message: *const u8,
    message_size: usize,
    digest: *mut u8,
) -> c_int {
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let digest = &mut *digest.cast::<[u8; 28]>();
    Blake2s224::digest(message, digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2s224_init(
    state: *mut StedyBlake2s224State,
    key: *const u8,
    key_size: usize,
) -> c_int {
    let key = if key_size == 0 {
        None
    } else if key.is_null() {
        (*state).opaque.wipe();
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(key, key_size))
    };
    match Blake2s224::new(key) {
        Ok(hasher) => {
            state.cast::<Blake2s224>().write(hasher);
            0
        }
        Err(error) => {
            (*state).opaque.wipe();
            error.code()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2s224_update(
    state: *mut StedyBlake2s224State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Blake2s224>();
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
pub unsafe extern "C" fn stedy_blake2s224_finalize(
    state: *mut StedyBlake2s224State,
    digest: *mut u8,
) -> c_int {
    let digest = &mut *digest.cast::<[u8; 28]>();
    (*state.cast::<Blake2s224>()).finalize_into(digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2s224_verify(
    state: *mut StedyBlake2s224State,
    code: *const u8,
) -> c_int {
    let code = &*code.cast::<[u8; 28]>();
    let result = (*state.cast::<Blake2s224>()).verify(code);
    Error::status(result)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2s256(
    message: *const u8,
    message_size: usize,
    digest: *mut u8,
) -> c_int {
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let digest = &mut *digest.cast::<[u8; 32]>();
    Blake2s256::digest(message, digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2s256_init(
    state: *mut StedyBlake2s256State,
    key: *const u8,
    key_size: usize,
) -> c_int {
    let key = if key_size == 0 {
        None
    } else if key.is_null() {
        (*state).opaque.wipe();
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(key, key_size))
    };
    match Blake2s256::new(key) {
        Ok(hasher) => {
            state.cast::<Blake2s256>().write(hasher);
            0
        }
        Err(error) => {
            (*state).opaque.wipe();
            error.code()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2s256_update(
    state: *mut StedyBlake2s256State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Blake2s256>();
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
pub unsafe extern "C" fn stedy_blake2s256_finalize(
    state: *mut StedyBlake2s256State,
    digest: *mut u8,
) -> c_int {
    let digest = &mut *digest.cast::<[u8; 32]>();
    (*state.cast::<Blake2s256>()).finalize_into(digest);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_blake2s256_verify(
    state: *mut StedyBlake2s256State,
    code: *const u8,
) -> c_int {
    let code = &*code.cast::<[u8; 32]>();
    let result = (*state.cast::<Blake2s256>()).verify(code);
    Error::status(result)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_shake128(
    message: *const u8,
    message_size: usize,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    Shake128::digest(message, output);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_shake128_init(state: *mut StedyShake128State) -> c_int {
    state.cast::<Shake128>().write(Shake128::new());
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_shake128_update(
    state: *mut StedyShake128State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Shake128>();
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
pub unsafe extern "C" fn stedy_shake128_finalize(
    state: *mut StedyShake128State,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    (*state.cast::<Shake128>()).finalize_into(output);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_shake128_finalize_xof(
    state: *mut StedyShake128State,
    reader: *mut StedyShake128ReaderState,
) -> c_int {
    reader
        .cast::<Shake128Reader>()
        .write((*state.cast::<Shake128>()).finalize_xof());
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_shake128_read(
    reader: *mut StedyShake128ReaderState,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let reader = &mut *reader.cast::<Shake128Reader>();
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    reader.read(output);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_shake256(
    message: *const u8,
    message_size: usize,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    Shake256::digest(message, output);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_shake256_init(state: *mut StedyShake256State) -> c_int {
    state.cast::<Shake256>().write(Shake256::new());
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_shake256_update(
    state: *mut StedyShake256State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Shake256>();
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
pub unsafe extern "C" fn stedy_shake256_finalize(
    state: *mut StedyShake256State,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    (*state.cast::<Shake256>()).finalize_into(output);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_shake256_finalize_xof(
    state: *mut StedyShake256State,
    reader: *mut StedyShake256ReaderState,
) -> c_int {
    reader
        .cast::<Shake256Reader>()
        .write((*state.cast::<Shake256>()).finalize_xof());
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_shake256_read(
    reader: *mut StedyShake256ReaderState,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let reader = &mut *reader.cast::<Shake256Reader>();
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    reader.read(output);
    0
}

#[cfg(feature = "hazmat")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha1(
    message: *const u8,
    message_size: usize,
    digest: *mut u8,
) -> c_int {
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let digest = &mut *digest.cast::<[u8; 20]>();
    Sha1::digest(message, digest);
    0
}

#[cfg(feature = "hazmat")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha1_init(state: *mut StedySha1State) -> c_int {
    state.cast::<Sha1>().write(Sha1::new());
    0
}

#[cfg(feature = "hazmat")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_sha1_update(
    state: *mut StedySha1State,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Sha1>();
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
pub unsafe extern "C" fn stedy_sha1_finalize(state: *mut StedySha1State, digest: *mut u8) -> c_int {
    let digest = &mut *digest.cast::<[u8; 20]>();
    (*state.cast::<Sha1>()).finalize_into(digest);
    0
}
