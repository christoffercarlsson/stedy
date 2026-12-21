use {
    super::csprngs::StedyCsprng,
    crate::{
        Error,
        csprngs::ChaCha20Rng,
        kems::{MlKem512, MlKem768, MlKem1024, XWing},
    },
    core::ffi::c_int,
};

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_kem_512_generate_key_pair(
    csprng: *mut StedyCsprng,
    private_key: *mut u8,
    public_key: *mut u8,
) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let private_key = &mut *private_key.cast::<[u8; 1632]>();
    let public_key = &mut *public_key.cast::<[u8; 800]>();
    Error::status(MlKem512::generate_key_pair(csprng, private_key, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_kem_512_key_pair(
    seed: *const u8,
    private_key: *mut u8,
    public_key: *mut u8,
) -> c_int {
    let seed = &*seed.cast::<[u8; 64]>();
    let private_key = &mut *private_key.cast::<[u8; 1632]>();
    let public_key = &mut *public_key.cast::<[u8; 800]>();
    MlKem512::key_pair(seed, private_key, public_key);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_kem_512_public_key(
    private_key: *const u8,
    public_key: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 1632]>();
    let public_key = &mut *public_key.cast::<[u8; 800]>();
    MlKem512::public_key(private_key, public_key);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_kem_512_encapsulate(
    public_key: *const u8,
    csprng: *mut StedyCsprng,
    shared_secret: *mut u8,
    ciphertext: *mut u8,
) -> c_int {
    let public_key = &*public_key.cast::<[u8; 800]>();
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let shared_secret = &mut *shared_secret.cast::<[u8; 32]>();
    let ciphertext = &mut *ciphertext.cast::<[u8; 768]>();
    Error::status(MlKem512::encapsulate(
        public_key,
        csprng,
        shared_secret,
        ciphertext,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_kem_512_decapsulate(
    private_key: *const u8,
    ciphertext: *const u8,
    shared_secret: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 1632]>();
    let ciphertext = &*ciphertext.cast::<[u8; 768]>();
    let shared_secret = &mut *shared_secret.cast::<[u8; 32]>();
    Error::status(MlKem512::decapsulate(
        private_key,
        ciphertext,
        shared_secret,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_kem_768_generate_key_pair(
    csprng: *mut StedyCsprng,
    private_key: *mut u8,
    public_key: *mut u8,
) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let private_key = &mut *private_key.cast::<[u8; 2400]>();
    let public_key = &mut *public_key.cast::<[u8; 1184]>();
    Error::status(MlKem768::generate_key_pair(csprng, private_key, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_kem_768_key_pair(
    seed: *const u8,
    private_key: *mut u8,
    public_key: *mut u8,
) -> c_int {
    let seed = &*seed.cast::<[u8; 64]>();
    let private_key = &mut *private_key.cast::<[u8; 2400]>();
    let public_key = &mut *public_key.cast::<[u8; 1184]>();
    MlKem768::key_pair(seed, private_key, public_key);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_kem_768_public_key(
    private_key: *const u8,
    public_key: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 2400]>();
    let public_key = &mut *public_key.cast::<[u8; 1184]>();
    MlKem768::public_key(private_key, public_key);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_kem_768_encapsulate(
    public_key: *const u8,
    csprng: *mut StedyCsprng,
    shared_secret: *mut u8,
    ciphertext: *mut u8,
) -> c_int {
    let public_key = &*public_key.cast::<[u8; 1184]>();
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let shared_secret = &mut *shared_secret.cast::<[u8; 32]>();
    let ciphertext = &mut *ciphertext.cast::<[u8; 1088]>();
    Error::status(MlKem768::encapsulate(
        public_key,
        csprng,
        shared_secret,
        ciphertext,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_kem_768_decapsulate(
    private_key: *const u8,
    ciphertext: *const u8,
    shared_secret: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 2400]>();
    let ciphertext = &*ciphertext.cast::<[u8; 1088]>();
    let shared_secret = &mut *shared_secret.cast::<[u8; 32]>();
    Error::status(MlKem768::decapsulate(
        private_key,
        ciphertext,
        shared_secret,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_kem_1024_generate_key_pair(
    csprng: *mut StedyCsprng,
    private_key: *mut u8,
    public_key: *mut u8,
) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let private_key = &mut *private_key.cast::<[u8; 3168]>();
    let public_key = &mut *public_key.cast::<[u8; 1568]>();
    Error::status(MlKem1024::generate_key_pair(
        csprng,
        private_key,
        public_key,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_kem_1024_key_pair(
    seed: *const u8,
    private_key: *mut u8,
    public_key: *mut u8,
) -> c_int {
    let seed = &*seed.cast::<[u8; 64]>();
    let private_key = &mut *private_key.cast::<[u8; 3168]>();
    let public_key = &mut *public_key.cast::<[u8; 1568]>();
    MlKem1024::key_pair(seed, private_key, public_key);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_kem_1024_public_key(
    private_key: *const u8,
    public_key: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 3168]>();
    let public_key = &mut *public_key.cast::<[u8; 1568]>();
    MlKem1024::public_key(private_key, public_key);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_kem_1024_encapsulate(
    public_key: *const u8,
    csprng: *mut StedyCsprng,
    shared_secret: *mut u8,
    ciphertext: *mut u8,
) -> c_int {
    let public_key = &*public_key.cast::<[u8; 1568]>();
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let shared_secret = &mut *shared_secret.cast::<[u8; 32]>();
    let ciphertext = &mut *ciphertext.cast::<[u8; 1568]>();
    Error::status(MlKem1024::encapsulate(
        public_key,
        csprng,
        shared_secret,
        ciphertext,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_ml_kem_1024_decapsulate(
    private_key: *const u8,
    ciphertext: *const u8,
    shared_secret: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 3168]>();
    let ciphertext = &*ciphertext.cast::<[u8; 1568]>();
    let shared_secret = &mut *shared_secret.cast::<[u8; 32]>();
    Error::status(MlKem1024::decapsulate(
        private_key,
        ciphertext,
        shared_secret,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_x_wing_generate_key_pair(
    csprng: *mut StedyCsprng,
    private_key: *mut u8,
    public_key: *mut u8,
) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let private_key = &mut *private_key.cast::<[u8; 32]>();
    let public_key = &mut *public_key.cast::<[u8; 1216]>();
    Error::status(XWing::generate_key_pair(csprng, private_key, public_key))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_x_wing_key_pair(
    seed: *const u8,
    private_key: *mut u8,
    public_key: *mut u8,
) -> c_int {
    let seed = &*seed.cast::<[u8; 32]>();
    let private_key = &mut *private_key.cast::<[u8; 32]>();
    let public_key = &mut *public_key.cast::<[u8; 1216]>();
    XWing::key_pair(seed, private_key, public_key);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_x_wing_public_key(
    private_key: *const u8,
    public_key: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 32]>();
    let public_key = &mut *public_key.cast::<[u8; 1216]>();
    XWing::public_key(private_key, public_key);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_x_wing_encapsulate(
    public_key: *const u8,
    csprng: *mut StedyCsprng,
    shared_secret: *mut u8,
    ciphertext: *mut u8,
) -> c_int {
    let public_key = &*public_key.cast::<[u8; 1216]>();
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let shared_secret = &mut *shared_secret.cast::<[u8; 32]>();
    let ciphertext = &mut *ciphertext.cast::<[u8; 1120]>();
    Error::status(XWing::encapsulate(
        public_key,
        csprng,
        shared_secret,
        ciphertext,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_x_wing_decapsulate(
    private_key: *const u8,
    ciphertext: *const u8,
    shared_secret: *mut u8,
) -> c_int {
    let private_key = &*private_key.cast::<[u8; 32]>();
    let ciphertext = &*ciphertext.cast::<[u8; 1120]>();
    let shared_secret = &mut *shared_secret.cast::<[u8; 32]>();
    XWing::decapsulate(private_key, ciphertext, shared_secret);
    0
}
