use {
    super::csprngs::StedyCsprng,
    crate::{
        Error,
        csprngs::ChaCha20Rng,
        key_exchange::{P256, P384, P521, X448, X25519},
    },
    core::ffi::c_int,
};

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_x25519_generate_key_pair(
    csprng: *mut StedyCsprng,
    private_key: *mut u8,
    public_key: *mut u8,
) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let private_key = &mut *private_key.cast::<[u8; 32]>();
    let public_key = &mut *public_key.cast::<[u8; 32]>();
    Error::status(X25519::generate_key_pair(csprng, private_key, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_x25519_public_key(
    private_key: *const u8,
    public_key: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 32]>();
    let public_key = &mut *public_key.cast::<[u8; 32]>();
    Error::status(X25519::public_key(private_key, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_x25519(
    private_key: *const u8,
    public_key: *const u8,
    shared_secret: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 32]>();
    let public_key = &*public_key.cast::<[u8; 32]>();
    let shared_secret = &mut *shared_secret.cast::<[u8; 32]>();
    Error::status(X25519::key_exchange(private_key, public_key, shared_secret))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_x448_generate_key_pair(
    csprng: *mut StedyCsprng,
    private_key: *mut u8,
    public_key: *mut u8,
) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let private_key = &mut *private_key.cast::<[u8; 56]>();
    let public_key = &mut *public_key.cast::<[u8; 56]>();
    Error::status(X448::generate_key_pair(csprng, private_key, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_x448_public_key(
    private_key: *const u8,
    public_key: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 56]>();
    let public_key = &mut *public_key.cast::<[u8; 56]>();
    Error::status(X448::public_key(private_key, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_x448(
    private_key: *const u8,
    public_key: *const u8,
    shared_secret: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 56]>();
    let public_key = &*public_key.cast::<[u8; 56]>();
    let shared_secret = &mut *shared_secret.cast::<[u8; 56]>();
    Error::status(X448::key_exchange(private_key, public_key, shared_secret))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdh_p256_generate_key_pair(
    csprng: *mut StedyCsprng,
    private_key: *mut u8,
    public_key: *mut u8,
) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let private_key = &mut *private_key.cast::<[u8; 32]>();
    let public_key = &mut *public_key.cast::<[u8; 33]>();
    Error::status(P256::generate_key_pair(csprng, private_key, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdh_p256_public_key(
    private_key: *const u8,
    public_key: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 32]>();
    let public_key = &mut *public_key.cast::<[u8; 33]>();
    Error::status(P256::public_key(private_key, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdh_p256(
    private_key: *const u8,
    public_key: *const u8,
    shared_secret: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 32]>();
    let public_key = &*public_key.cast::<[u8; 33]>();
    let shared_secret = &mut *shared_secret.cast::<[u8; 32]>();
    Error::status(P256::key_exchange(private_key, public_key, shared_secret))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdh_p256_compress_public_key(
    uncompressed: *const u8,
    public_key: *mut u8,
) -> c_int {
    let uncompressed = &*uncompressed.cast::<[u8; 65]>();
    let public_key = &mut *public_key.cast::<[u8; 33]>();
    Error::status(P256::compress_public_key(uncompressed, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdh_p256_decompress_public_key(
    public_key: *const u8,
    uncompressed: *mut u8,
) -> c_int {
    let public_key = &*public_key.cast::<[u8; 33]>();
    let uncompressed = &mut *uncompressed.cast::<[u8; 65]>();
    Error::status(P256::decompress_public_key(public_key, uncompressed))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdh_p384_generate_key_pair(
    csprng: *mut StedyCsprng,
    private_key: *mut u8,
    public_key: *mut u8,
) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let private_key = &mut *private_key.cast::<[u8; 48]>();
    let public_key = &mut *public_key.cast::<[u8; 49]>();
    Error::status(P384::generate_key_pair(csprng, private_key, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdh_p384_public_key(
    private_key: *const u8,
    public_key: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 48]>();
    let public_key = &mut *public_key.cast::<[u8; 49]>();
    Error::status(P384::public_key(private_key, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdh_p384(
    private_key: *const u8,
    public_key: *const u8,
    shared_secret: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 48]>();
    let public_key = &*public_key.cast::<[u8; 49]>();
    let shared_secret = &mut *shared_secret.cast::<[u8; 48]>();
    Error::status(P384::key_exchange(private_key, public_key, shared_secret))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdh_p384_compress_public_key(
    uncompressed: *const u8,
    public_key: *mut u8,
) -> c_int {
    let uncompressed = &*uncompressed.cast::<[u8; 97]>();
    let public_key = &mut *public_key.cast::<[u8; 49]>();
    Error::status(P384::compress_public_key(uncompressed, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdh_p384_decompress_public_key(
    public_key: *const u8,
    uncompressed: *mut u8,
) -> c_int {
    let public_key = &*public_key.cast::<[u8; 49]>();
    let uncompressed = &mut *uncompressed.cast::<[u8; 97]>();
    Error::status(P384::decompress_public_key(public_key, uncompressed))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdh_p521_generate_key_pair(
    csprng: *mut StedyCsprng,
    private_key: *mut u8,
    public_key: *mut u8,
) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let private_key = &mut *private_key.cast::<[u8; 66]>();
    let public_key = &mut *public_key.cast::<[u8; 67]>();
    Error::status(P521::generate_key_pair(csprng, private_key, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdh_p521_public_key(
    private_key: *const u8,
    public_key: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 66]>();
    let public_key = &mut *public_key.cast::<[u8; 67]>();
    Error::status(P521::public_key(private_key, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdh_p521(
    private_key: *const u8,
    public_key: *const u8,
    shared_secret: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 66]>();
    let public_key = &*public_key.cast::<[u8; 67]>();
    let shared_secret = &mut *shared_secret.cast::<[u8; 66]>();
    Error::status(P521::key_exchange(private_key, public_key, shared_secret))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdh_p521_compress_public_key(
    uncompressed: *const u8,
    public_key: *mut u8,
) -> c_int {
    let uncompressed = &*uncompressed.cast::<[u8; 133]>();
    let public_key = &mut *public_key.cast::<[u8; 67]>();
    Error::status(P521::compress_public_key(uncompressed, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdh_p521_decompress_public_key(
    public_key: *const u8,
    uncompressed: *mut u8,
) -> c_int {
    let public_key = &*public_key.cast::<[u8; 67]>();
    let uncompressed = &mut *uncompressed.cast::<[u8; 133]>();
    Error::status(P521::decompress_public_key(public_key, uncompressed))
}
