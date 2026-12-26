use {
    super::csprngs::StedyCsprng,
    crate::{
        Error,
        csprngs::ChaCha20Rng,
        memory::Wipe,
        signatures::{
            Ed448, Ed448ph, Ed25519, Ed25519ph, MlDsa44, MlDsa65, MlDsa87, P256, P384, P521,
        },
    },
    core::{ffi::c_int, slice},
};

const STEDY_ED25519PH_STATE_WORDS: usize = 26;

#[repr(C)]
pub struct StedyEd25519phState {
    opaque: [u64; STEDY_ED25519PH_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Ed25519ph>() <= size_of::<StedyEd25519phState>()
        && align_of::<Ed25519ph>() <= align_of::<StedyEd25519phState>()
);

const STEDY_ED448PH_STATE_WORDS: usize = 43;

#[repr(C)]
pub struct StedyEd448phState {
    opaque: [u64; STEDY_ED448PH_STATE_WORDS],
}

const _: () = assert!(
    size_of::<Ed448ph>() <= size_of::<StedyEd448phState>()
        && align_of::<Ed448ph>() <= align_of::<StedyEd448phState>()
);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ed25519_generate_key_pair(
    csprng: *mut StedyCsprng,
    private_key: *mut u8,
    public_key: *mut u8,
) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let private_key = &mut *private_key.cast::<[u8; 64]>();
    let public_key = &mut *public_key.cast::<[u8; 32]>();
    Error::status(Ed25519::generate_key_pair(csprng, private_key, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ed25519_key_pair(
    seed: *const u8,
    private_key: *mut u8,
    public_key: *mut u8,
) -> c_int {
    let seed = &*seed.cast::<[u8; 32]>();
    let private_key = &mut *private_key.cast::<[u8; 64]>();
    let public_key = &mut *public_key.cast::<[u8; 32]>();
    Ed25519::key_pair(seed, private_key, public_key);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ed25519_public_key(
    private_key: *const u8,
    public_key: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 64]>();
    let public_key = &mut *public_key.cast::<[u8; 32]>();
    Ed25519::public_key(private_key, public_key);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ed25519_sign(
    private_key: *const u8,
    message: *const u8,
    message_size: usize,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 64]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let signature = &mut *signature.cast::<[u8; 64]>();
    Ed25519::sign(private_key, message, signature);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ed25519_verify(
    public_key: *const u8,
    message: *const u8,
    message_size: usize,
    signature: *const u8,
) -> c_int {
    let public_key = &*public_key.cast::<[u8; 32]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let signature = &*signature.cast::<[u8; 64]>();
    Error::status(Ed25519::verify(public_key, message, signature))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ed25519ph_init(state: *mut StedyEd25519phState) -> c_int {
    state.cast::<Ed25519ph>().write(Ed25519ph::new());
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ed25519ph_update(
    state: *mut StedyEd25519phState,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Ed25519ph>();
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
pub unsafe extern "C" fn stedy_ed25519ph_sign(
    state: *mut StedyEd25519phState,
    private_key: *const u8,
    context: *const u8,
    context_size: usize,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 64]>();
    let context = if context_size == 0 {
        &[]
    } else if context.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(context, context_size)
    };
    let signature = &mut *signature.cast::<[u8; 64]>();
    let result = (*state.cast::<Ed25519ph>()).sign(private_key, context, signature);
    (*state).opaque.wipe();
    Error::status(result)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ed25519ph_verify(
    state: *mut StedyEd25519phState,
    public_key: *const u8,
    context: *const u8,
    context_size: usize,
    signature: *const u8,
) -> c_int {
    let public_key = &*public_key.cast::<[u8; 32]>();
    let context = if context_size == 0 {
        &[]
    } else if context.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(context, context_size)
    };
    let signature = &*signature.cast::<[u8; 64]>();
    let result = (*state.cast::<Ed25519ph>()).verify(public_key, context, signature);
    (*state).opaque.wipe();
    Error::status(result)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ed448_generate_key_pair(
    csprng: *mut StedyCsprng,
    private_key: *mut u8,
    public_key: *mut u8,
) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let private_key = &mut *private_key.cast::<[u8; 114]>();
    let public_key = &mut *public_key.cast::<[u8; 57]>();
    Error::status(Ed448::generate_key_pair(csprng, private_key, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ed448_key_pair(
    seed: *const u8,
    private_key: *mut u8,
    public_key: *mut u8,
) -> c_int {
    let seed = &*seed.cast::<[u8; 57]>();
    let private_key = &mut *private_key.cast::<[u8; 114]>();
    let public_key = &mut *public_key.cast::<[u8; 57]>();
    Ed448::key_pair(seed, private_key, public_key);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ed448_public_key(
    private_key: *const u8,
    public_key: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 114]>();
    let public_key = &mut *public_key.cast::<[u8; 57]>();
    Ed448::public_key(private_key, public_key);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ed448_sign(
    private_key: *const u8,
    message: *const u8,
    message_size: usize,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 114]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let signature = &mut *signature.cast::<[u8; 114]>();
    Ed448::sign(private_key, message, signature);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ed448_verify(
    public_key: *const u8,
    message: *const u8,
    message_size: usize,
    signature: *const u8,
) -> c_int {
    let public_key = &*public_key.cast::<[u8; 57]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let signature = &*signature.cast::<[u8; 114]>();
    Error::status(Ed448::verify(public_key, message, signature))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ed448ph_init(state: *mut StedyEd448phState) -> c_int {
    state.cast::<Ed448ph>().write(Ed448ph::new());
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ed448ph_update(
    state: *mut StedyEd448phState,
    message: *const u8,
    message_size: usize,
) -> c_int {
    let state = &mut *state.cast::<Ed448ph>();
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
pub unsafe extern "C" fn stedy_ed448ph_sign(
    state: *mut StedyEd448phState,
    private_key: *const u8,
    context: *const u8,
    context_size: usize,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 114]>();
    let context = if context_size == 0 {
        &[]
    } else if context.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(context, context_size)
    };
    let signature = &mut *signature.cast::<[u8; 114]>();
    let result = (*state.cast::<Ed448ph>()).sign(private_key, context, signature);
    (*state).opaque.wipe();
    Error::status(result)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ed448ph_verify(
    state: *mut StedyEd448phState,
    public_key: *const u8,
    context: *const u8,
    context_size: usize,
    signature: *const u8,
) -> c_int {
    let public_key = &*public_key.cast::<[u8; 57]>();
    let context = if context_size == 0 {
        &[]
    } else if context.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(context, context_size)
    };
    let signature = &*signature.cast::<[u8; 114]>();
    let result = (*state.cast::<Ed448ph>()).verify(public_key, context, signature);
    (*state).opaque.wipe();
    Error::status(result)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdsa_p256_generate_key_pair(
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
pub unsafe extern "C" fn stedy_ecdsa_p256_public_key(
    private_key: *const u8,
    public_key: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 32]>();
    let public_key = &mut *public_key.cast::<[u8; 33]>();
    Error::status(P256::public_key(private_key, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdsa_p256_sign(
    private_key: *const u8,
    message: *const u8,
    message_size: usize,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 32]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let signature = &mut *signature.cast::<[u8; 64]>();
    Error::status(P256::sign(private_key, message, signature))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdsa_p256_verify(
    public_key: *const u8,
    message: *const u8,
    message_size: usize,
    signature: *const u8,
) -> c_int {
    let public_key = &*public_key.cast::<[u8; 33]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let signature = &*signature.cast::<[u8; 64]>();
    Error::status(P256::verify(public_key, message, signature))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdsa_p256_compress_public_key(
    uncompressed: *const u8,
    public_key: *mut u8,
) -> c_int {
    let uncompressed = &*uncompressed.cast::<[u8; 65]>();
    let public_key = &mut *public_key.cast::<[u8; 33]>();
    Error::status(P256::compress_public_key(uncompressed, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdsa_p256_decompress_public_key(
    public_key: *const u8,
    uncompressed: *mut u8,
) -> c_int {
    let public_key = &*public_key.cast::<[u8; 33]>();
    let uncompressed = &mut *uncompressed.cast::<[u8; 65]>();
    Error::status(P256::decompress_public_key(public_key, uncompressed))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdsa_p384_generate_key_pair(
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
pub unsafe extern "C" fn stedy_ecdsa_p384_public_key(
    private_key: *const u8,
    public_key: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 48]>();
    let public_key = &mut *public_key.cast::<[u8; 49]>();
    Error::status(P384::public_key(private_key, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdsa_p384_sign(
    private_key: *const u8,
    message: *const u8,
    message_size: usize,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 48]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let signature = &mut *signature.cast::<[u8; 96]>();
    Error::status(P384::sign(private_key, message, signature))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdsa_p384_verify(
    public_key: *const u8,
    message: *const u8,
    message_size: usize,
    signature: *const u8,
) -> c_int {
    let public_key = &*public_key.cast::<[u8; 49]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let signature = &*signature.cast::<[u8; 96]>();
    Error::status(P384::verify(public_key, message, signature))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdsa_p384_compress_public_key(
    uncompressed: *const u8,
    public_key: *mut u8,
) -> c_int {
    let uncompressed = &*uncompressed.cast::<[u8; 97]>();
    let public_key = &mut *public_key.cast::<[u8; 49]>();
    Error::status(P384::compress_public_key(uncompressed, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdsa_p384_decompress_public_key(
    public_key: *const u8,
    uncompressed: *mut u8,
) -> c_int {
    let public_key = &*public_key.cast::<[u8; 49]>();
    let uncompressed = &mut *uncompressed.cast::<[u8; 97]>();
    Error::status(P384::decompress_public_key(public_key, uncompressed))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdsa_p521_generate_key_pair(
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
pub unsafe extern "C" fn stedy_ecdsa_p521_public_key(
    private_key: *const u8,
    public_key: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 66]>();
    let public_key = &mut *public_key.cast::<[u8; 67]>();
    Error::status(P521::public_key(private_key, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdsa_p521_sign(
    private_key: *const u8,
    message: *const u8,
    message_size: usize,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 66]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let signature = &mut *signature.cast::<[u8; 132]>();
    Error::status(P521::sign(private_key, message, signature))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdsa_p521_verify(
    public_key: *const u8,
    message: *const u8,
    message_size: usize,
    signature: *const u8,
) -> c_int {
    let public_key = &*public_key.cast::<[u8; 67]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let signature = &*signature.cast::<[u8; 132]>();
    Error::status(P521::verify(public_key, message, signature))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdsa_p521_compress_public_key(
    uncompressed: *const u8,
    public_key: *mut u8,
) -> c_int {
    let uncompressed = &*uncompressed.cast::<[u8; 133]>();
    let public_key = &mut *public_key.cast::<[u8; 67]>();
    Error::status(P521::compress_public_key(uncompressed, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ecdsa_p521_decompress_public_key(
    public_key: *const u8,
    uncompressed: *mut u8,
) -> c_int {
    let public_key = &*public_key.cast::<[u8; 67]>();
    let uncompressed = &mut *uncompressed.cast::<[u8; 133]>();
    Error::status(P521::decompress_public_key(public_key, uncompressed))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_44_generate_key_pair(
    csprng: *mut StedyCsprng,
    private_key: *mut u8,
    public_key: *mut u8,
) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let private_key = &mut *private_key.cast::<[u8; 2560]>();
    let public_key = &mut *public_key.cast::<[u8; 1312]>();
    Error::status(MlDsa44::generate_key_pair(csprng, private_key, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_44_key_pair(
    seed: *const u8,
    private_key: *mut u8,
    public_key: *mut u8,
) -> c_int {
    let seed = &*seed.cast::<[u8; 32]>();
    let private_key = &mut *private_key.cast::<[u8; 2560]>();
    let public_key = &mut *public_key.cast::<[u8; 1312]>();
    MlDsa44::key_pair(seed, private_key, public_key);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_44_public_key(
    private_key: *const u8,
    public_key: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 2560]>();
    let public_key = &mut *public_key.cast::<[u8; 1312]>();
    MlDsa44::public_key(private_key, public_key);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_44_sign(
    private_key: *const u8,
    message: *const u8,
    message_size: usize,
    csprng: *mut StedyCsprng,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 2560]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let signature = &mut *signature.cast::<[u8; 2420]>();
    Error::status(MlDsa44::sign(private_key, message, csprng, signature))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_44_sign_deterministic(
    private_key: *const u8,
    message: *const u8,
    message_size: usize,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 2560]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let signature = &mut *signature.cast::<[u8; 2420]>();
    MlDsa44::sign_deterministic(private_key, message, signature);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_44_sign_with_context(
    private_key: *const u8,
    message: *const u8,
    message_size: usize,
    context: *const u8,
    context_size: usize,
    csprng: *mut StedyCsprng,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 2560]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let context = if context_size == 0 {
        &[]
    } else if context.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(context, context_size)
    };
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let signature = &mut *signature.cast::<[u8; 2420]>();
    Error::status(MlDsa44::sign_with_context(
        private_key,
        message,
        context,
        csprng,
        signature,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_44_sign_deterministic_with_context(
    private_key: *const u8,
    message: *const u8,
    message_size: usize,
    context: *const u8,
    context_size: usize,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 2560]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let context = if context_size == 0 {
        &[]
    } else if context.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(context, context_size)
    };
    let signature = &mut *signature.cast::<[u8; 2420]>();
    Error::status(MlDsa44::sign_deterministic_with_context(
        private_key,
        message,
        context,
        signature,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_44_verify(
    public_key: *const u8,
    message: *const u8,
    message_size: usize,
    signature: *const u8,
) -> c_int {
    let public_key = &*public_key.cast::<[u8; 1312]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let signature = &*signature.cast::<[u8; 2420]>();
    Error::status(MlDsa44::verify(public_key, message, signature))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_44_verify_with_context(
    public_key: *const u8,
    message: *const u8,
    message_size: usize,
    context: *const u8,
    context_size: usize,
    signature: *const u8,
) -> c_int {
    let public_key = &*public_key.cast::<[u8; 1312]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let context = if context_size == 0 {
        &[]
    } else if context.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(context, context_size)
    };
    let signature = &*signature.cast::<[u8; 2420]>();
    Error::status(MlDsa44::verify_with_context(
        public_key, message, context, signature,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_65_generate_key_pair(
    csprng: *mut StedyCsprng,
    private_key: *mut u8,
    public_key: *mut u8,
) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let private_key = &mut *private_key.cast::<[u8; 4032]>();
    let public_key = &mut *public_key.cast::<[u8; 1952]>();
    Error::status(MlDsa65::generate_key_pair(csprng, private_key, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_65_key_pair(
    seed: *const u8,
    private_key: *mut u8,
    public_key: *mut u8,
) -> c_int {
    let seed = &*seed.cast::<[u8; 32]>();
    let private_key = &mut *private_key.cast::<[u8; 4032]>();
    let public_key = &mut *public_key.cast::<[u8; 1952]>();
    MlDsa65::key_pair(seed, private_key, public_key);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_65_public_key(
    private_key: *const u8,
    public_key: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 4032]>();
    let public_key = &mut *public_key.cast::<[u8; 1952]>();
    MlDsa65::public_key(private_key, public_key);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_65_sign(
    private_key: *const u8,
    message: *const u8,
    message_size: usize,
    csprng: *mut StedyCsprng,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 4032]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let signature = &mut *signature.cast::<[u8; 3309]>();
    Error::status(MlDsa65::sign(private_key, message, csprng, signature))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_65_sign_deterministic(
    private_key: *const u8,
    message: *const u8,
    message_size: usize,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 4032]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let signature = &mut *signature.cast::<[u8; 3309]>();
    MlDsa65::sign_deterministic(private_key, message, signature);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_65_sign_with_context(
    private_key: *const u8,
    message: *const u8,
    message_size: usize,
    context: *const u8,
    context_size: usize,
    csprng: *mut StedyCsprng,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 4032]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let context = if context_size == 0 {
        &[]
    } else if context.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(context, context_size)
    };
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let signature = &mut *signature.cast::<[u8; 3309]>();
    Error::status(MlDsa65::sign_with_context(
        private_key,
        message,
        context,
        csprng,
        signature,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_65_sign_deterministic_with_context(
    private_key: *const u8,
    message: *const u8,
    message_size: usize,
    context: *const u8,
    context_size: usize,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 4032]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let context = if context_size == 0 {
        &[]
    } else if context.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(context, context_size)
    };
    let signature = &mut *signature.cast::<[u8; 3309]>();
    Error::status(MlDsa65::sign_deterministic_with_context(
        private_key,
        message,
        context,
        signature,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_65_verify(
    public_key: *const u8,
    message: *const u8,
    message_size: usize,
    signature: *const u8,
) -> c_int {
    let public_key = &*public_key.cast::<[u8; 1952]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let signature = &*signature.cast::<[u8; 3309]>();
    Error::status(MlDsa65::verify(public_key, message, signature))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_65_verify_with_context(
    public_key: *const u8,
    message: *const u8,
    message_size: usize,
    context: *const u8,
    context_size: usize,
    signature: *const u8,
) -> c_int {
    let public_key = &*public_key.cast::<[u8; 1952]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let context = if context_size == 0 {
        &[]
    } else if context.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(context, context_size)
    };
    let signature = &*signature.cast::<[u8; 3309]>();
    Error::status(MlDsa65::verify_with_context(
        public_key, message, context, signature,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_87_generate_key_pair(
    csprng: *mut StedyCsprng,
    private_key: *mut u8,
    public_key: *mut u8,
) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let private_key = &mut *private_key.cast::<[u8; 4896]>();
    let public_key = &mut *public_key.cast::<[u8; 2592]>();
    Error::status(MlDsa87::generate_key_pair(csprng, private_key, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_87_key_pair(
    seed: *const u8,
    private_key: *mut u8,
    public_key: *mut u8,
) -> c_int {
    let seed = &*seed.cast::<[u8; 32]>();
    let private_key = &mut *private_key.cast::<[u8; 4896]>();
    let public_key = &mut *public_key.cast::<[u8; 2592]>();
    MlDsa87::key_pair(seed, private_key, public_key);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_87_public_key(
    private_key: *const u8,
    public_key: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 4896]>();
    let public_key = &mut *public_key.cast::<[u8; 2592]>();
    MlDsa87::public_key(private_key, public_key);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_87_sign(
    private_key: *const u8,
    message: *const u8,
    message_size: usize,
    csprng: *mut StedyCsprng,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 4896]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let signature = &mut *signature.cast::<[u8; 4627]>();
    Error::status(MlDsa87::sign(private_key, message, csprng, signature))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_87_sign_deterministic(
    private_key: *const u8,
    message: *const u8,
    message_size: usize,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 4896]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let signature = &mut *signature.cast::<[u8; 4627]>();
    MlDsa87::sign_deterministic(private_key, message, signature);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_87_sign_with_context(
    private_key: *const u8,
    message: *const u8,
    message_size: usize,
    context: *const u8,
    context_size: usize,
    csprng: *mut StedyCsprng,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 4896]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let context = if context_size == 0 {
        &[]
    } else if context.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(context, context_size)
    };
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let signature = &mut *signature.cast::<[u8; 4627]>();
    Error::status(MlDsa87::sign_with_context(
        private_key,
        message,
        context,
        csprng,
        signature,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_87_sign_deterministic_with_context(
    private_key: *const u8,
    message: *const u8,
    message_size: usize,
    context: *const u8,
    context_size: usize,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 4896]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let context = if context_size == 0 {
        &[]
    } else if context.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(context, context_size)
    };
    let signature = &mut *signature.cast::<[u8; 4627]>();
    Error::status(MlDsa87::sign_deterministic_with_context(
        private_key,
        message,
        context,
        signature,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_87_verify(
    public_key: *const u8,
    message: *const u8,
    message_size: usize,
    signature: *const u8,
) -> c_int {
    let public_key = &*public_key.cast::<[u8; 2592]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let signature = &*signature.cast::<[u8; 4627]>();
    Error::status(MlDsa87::verify(public_key, message, signature))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_87_verify_with_context(
    public_key: *const u8,
    message: *const u8,
    message_size: usize,
    context: *const u8,
    context_size: usize,
    signature: *const u8,
) -> c_int {
    let public_key = &*public_key.cast::<[u8; 2592]>();
    let message = if message_size == 0 {
        &[]
    } else if message.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(message, message_size)
    };
    let context = if context_size == 0 {
        &[]
    } else if context.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(context, context_size)
    };
    let signature = &*signature.cast::<[u8; 4627]>();
    Error::status(MlDsa87::verify_with_context(
        public_key, message, context, signature,
    ))
}

#[cfg(feature = "hazmat")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_44_sign_external_mu(
    private_key: *const u8,
    mu: *const u8,
    csprng: *mut StedyCsprng,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 2560]>();
    let mu = &*mu.cast::<[u8; 64]>();
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let signature = &mut *signature.cast::<[u8; 2420]>();
    Error::status(MlDsa44::sign_external_mu(
        private_key,
        mu,
        csprng,
        signature,
    ))
}

#[cfg(feature = "hazmat")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_44_sign_deterministic_external_mu(
    private_key: *const u8,
    mu: *const u8,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 2560]>();
    let mu = &*mu.cast::<[u8; 64]>();
    let signature = &mut *signature.cast::<[u8; 2420]>();
    MlDsa44::sign_deterministic_external_mu(private_key, mu, signature);
    0
}

#[cfg(feature = "hazmat")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_65_sign_external_mu(
    private_key: *const u8,
    mu: *const u8,
    csprng: *mut StedyCsprng,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 4032]>();
    let mu = &*mu.cast::<[u8; 64]>();
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let signature = &mut *signature.cast::<[u8; 3309]>();
    Error::status(MlDsa65::sign_external_mu(
        private_key,
        mu,
        csprng,
        signature,
    ))
}

#[cfg(feature = "hazmat")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_65_sign_deterministic_external_mu(
    private_key: *const u8,
    mu: *const u8,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 4032]>();
    let mu = &*mu.cast::<[u8; 64]>();
    let signature = &mut *signature.cast::<[u8; 3309]>();
    MlDsa65::sign_deterministic_external_mu(private_key, mu, signature);
    0
}

#[cfg(feature = "hazmat")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_87_sign_external_mu(
    private_key: *const u8,
    mu: *const u8,
    csprng: *mut StedyCsprng,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 4896]>();
    let mu = &*mu.cast::<[u8; 64]>();
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let signature = &mut *signature.cast::<[u8; 4627]>();
    Error::status(MlDsa87::sign_external_mu(
        private_key,
        mu,
        csprng,
        signature,
    ))
}

#[cfg(feature = "hazmat")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_dsa_87_sign_deterministic_external_mu(
    private_key: *const u8,
    mu: *const u8,
    signature: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 4896]>();
    let mu = &*mu.cast::<[u8; 64]>();
    let signature = &mut *signature.cast::<[u8; 4627]>();
    MlDsa87::sign_deterministic_external_mu(private_key, mu, signature);
    0
}
