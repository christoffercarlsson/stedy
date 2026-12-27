use {
    crate::{
        Error,
        hashes::{Sha3_224, Sha3_256, Sha3_384, Sha3_512, Sha256, Sha384, Sha512},
        kdfs::{Hkdf, Pbkdf2},
    },
    core::{ffi::c_int, slice},
};

#[cfg(feature = "hazmat")]
use crate::hashes::Sha1;

#[cfg(feature = "argon2")]
use crate::kdfs::{Argon2, Argon2Block, Argon2Params, Argon2Variant};

#[cfg(feature = "argon2")]
#[repr(C)]
pub struct StedyArgon2Params {
    variant: u32,
    memory: u32,
    passes: u32,
    lanes: u32,
    threads: u32,
}

#[cfg(feature = "argon2")]
impl StedyArgon2Params {
    fn params(&self) -> Result<Argon2Params, Error> {
        let variant = match self.variant {
            0 => Argon2Variant::Argon2d,
            1 => Argon2Variant::Argon2i,
            2 => Argon2Variant::Argon2id,
            _ => return Err(Error::Misuse),
        };
        Ok(Argon2Params::new(variant)
            .memory(self.memory)
            .passes(self.passes)
            .lanes(self.lanes)
            .threads(self.threads))
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hkdf_sha256(
    ikm: *const u8,
    ikm_size: usize,
    salt: *const u8,
    salt_size: usize,
    info: *const u8,
    info_size: usize,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let ikm = if ikm_size == 0 {
        &[]
    } else if ikm.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(ikm, ikm_size)
    };
    let salt = if salt_size == 0 {
        None
    } else if salt.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(salt, salt_size))
    };
    let info = if info_size == 0 {
        None
    } else if info.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(info, info_size))
    };
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    Error::status(Hkdf::<Sha256>::derive(ikm, salt, info, output))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hkdf_sha384(
    ikm: *const u8,
    ikm_size: usize,
    salt: *const u8,
    salt_size: usize,
    info: *const u8,
    info_size: usize,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let ikm = if ikm_size == 0 {
        &[]
    } else if ikm.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(ikm, ikm_size)
    };
    let salt = if salt_size == 0 {
        None
    } else if salt.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(salt, salt_size))
    };
    let info = if info_size == 0 {
        None
    } else if info.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(info, info_size))
    };
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    Error::status(Hkdf::<Sha384>::derive(ikm, salt, info, output))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hkdf_sha512(
    ikm: *const u8,
    ikm_size: usize,
    salt: *const u8,
    salt_size: usize,
    info: *const u8,
    info_size: usize,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let ikm = if ikm_size == 0 {
        &[]
    } else if ikm.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(ikm, ikm_size)
    };
    let salt = if salt_size == 0 {
        None
    } else if salt.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(salt, salt_size))
    };
    let info = if info_size == 0 {
        None
    } else if info.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(info, info_size))
    };
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    Error::status(Hkdf::<Sha512>::derive(ikm, salt, info, output))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hkdf_sha3_224(
    ikm: *const u8,
    ikm_size: usize,
    salt: *const u8,
    salt_size: usize,
    info: *const u8,
    info_size: usize,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let ikm = if ikm_size == 0 {
        &[]
    } else if ikm.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(ikm, ikm_size)
    };
    let salt = if salt_size == 0 {
        None
    } else if salt.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(salt, salt_size))
    };
    let info = if info_size == 0 {
        None
    } else if info.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(info, info_size))
    };
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    Error::status(Hkdf::<Sha3_224>::derive(ikm, salt, info, output))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hkdf_sha3_256(
    ikm: *const u8,
    ikm_size: usize,
    salt: *const u8,
    salt_size: usize,
    info: *const u8,
    info_size: usize,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let ikm = if ikm_size == 0 {
        &[]
    } else if ikm.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(ikm, ikm_size)
    };
    let salt = if salt_size == 0 {
        None
    } else if salt.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(salt, salt_size))
    };
    let info = if info_size == 0 {
        None
    } else if info.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(info, info_size))
    };
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    Error::status(Hkdf::<Sha3_256>::derive(ikm, salt, info, output))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hkdf_sha3_384(
    ikm: *const u8,
    ikm_size: usize,
    salt: *const u8,
    salt_size: usize,
    info: *const u8,
    info_size: usize,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let ikm = if ikm_size == 0 {
        &[]
    } else if ikm.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(ikm, ikm_size)
    };
    let salt = if salt_size == 0 {
        None
    } else if salt.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(salt, salt_size))
    };
    let info = if info_size == 0 {
        None
    } else if info.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(info, info_size))
    };
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    Error::status(Hkdf::<Sha3_384>::derive(ikm, salt, info, output))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hkdf_sha3_512(
    ikm: *const u8,
    ikm_size: usize,
    salt: *const u8,
    salt_size: usize,
    info: *const u8,
    info_size: usize,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let ikm = if ikm_size == 0 {
        &[]
    } else if ikm.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(ikm, ikm_size)
    };
    let salt = if salt_size == 0 {
        None
    } else if salt.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(salt, salt_size))
    };
    let info = if info_size == 0 {
        None
    } else if info.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(info, info_size))
    };
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    Error::status(Hkdf::<Sha3_512>::derive(ikm, salt, info, output))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_pbkdf2_sha256(
    password: *const u8,
    password_size: usize,
    salt: *const u8,
    salt_size: usize,
    iterations: u32,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let password = if password_size == 0 {
        &[]
    } else if password.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(password, password_size)
    };
    let salt = if salt_size == 0 {
        &[]
    } else if salt.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(salt, salt_size)
    };
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    Error::status(Pbkdf2::<Sha256>::derive(password, salt, iterations, output))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_pbkdf2_sha384(
    password: *const u8,
    password_size: usize,
    salt: *const u8,
    salt_size: usize,
    iterations: u32,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let password = if password_size == 0 {
        &[]
    } else if password.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(password, password_size)
    };
    let salt = if salt_size == 0 {
        &[]
    } else if salt.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(salt, salt_size)
    };
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    Error::status(Pbkdf2::<Sha384>::derive(password, salt, iterations, output))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_pbkdf2_sha512(
    password: *const u8,
    password_size: usize,
    salt: *const u8,
    salt_size: usize,
    iterations: u32,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let password = if password_size == 0 {
        &[]
    } else if password.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(password, password_size)
    };
    let salt = if salt_size == 0 {
        &[]
    } else if salt.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(salt, salt_size)
    };
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    Error::status(Pbkdf2::<Sha512>::derive(password, salt, iterations, output))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_pbkdf2_sha3_224(
    password: *const u8,
    password_size: usize,
    salt: *const u8,
    salt_size: usize,
    iterations: u32,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let password = if password_size == 0 {
        &[]
    } else if password.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(password, password_size)
    };
    let salt = if salt_size == 0 {
        &[]
    } else if salt.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(salt, salt_size)
    };
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    Error::status(Pbkdf2::<Sha3_224>::derive(
        password, salt, iterations, output,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_pbkdf2_sha3_256(
    password: *const u8,
    password_size: usize,
    salt: *const u8,
    salt_size: usize,
    iterations: u32,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let password = if password_size == 0 {
        &[]
    } else if password.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(password, password_size)
    };
    let salt = if salt_size == 0 {
        &[]
    } else if salt.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(salt, salt_size)
    };
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    Error::status(Pbkdf2::<Sha3_256>::derive(
        password, salt, iterations, output,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_pbkdf2_sha3_384(
    password: *const u8,
    password_size: usize,
    salt: *const u8,
    salt_size: usize,
    iterations: u32,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let password = if password_size == 0 {
        &[]
    } else if password.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(password, password_size)
    };
    let salt = if salt_size == 0 {
        &[]
    } else if salt.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(salt, salt_size)
    };
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    Error::status(Pbkdf2::<Sha3_384>::derive(
        password, salt, iterations, output,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_pbkdf2_sha3_512(
    password: *const u8,
    password_size: usize,
    salt: *const u8,
    salt_size: usize,
    iterations: u32,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let password = if password_size == 0 {
        &[]
    } else if password.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(password, password_size)
    };
    let salt = if salt_size == 0 {
        &[]
    } else if salt.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(salt, salt_size)
    };
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    Error::status(Pbkdf2::<Sha3_512>::derive(
        password, salt, iterations, output,
    ))
}

#[cfg(feature = "argon2")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_argon2_blocks(params: *const StedyArgon2Params) -> usize {
    (*params).params().map_or(0, |params| params.blocks())
}

#[cfg(feature = "argon2")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_argon2_with_memory(
    params: *const StedyArgon2Params,
    password: *const u8,
    password_size: usize,
    salt: *const u8,
    salt_size: usize,
    secret: *const u8,
    secret_size: usize,
    associated_data: *const u8,
    associated_data_size: usize,
    memory: *mut Argon2Block,
    memory_blocks: usize,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let Ok(params) = (*params).params() else {
        return Error::Misuse.code();
    };
    let password = if password_size == 0 {
        &[]
    } else if password.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(password, password_size)
    };
    let salt = if salt_size == 0 {
        &[]
    } else if salt.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(salt, salt_size)
    };
    let secret = if secret_size == 0 {
        None
    } else if secret.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(secret, secret_size))
    };
    let associated_data = if associated_data_size == 0 {
        None
    } else if associated_data.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(associated_data, associated_data_size))
    };
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    let memory = if memory_blocks == 0 {
        &mut []
    } else if memory.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(memory, memory_blocks)
    };
    Error::status(Argon2::derive_with_memory(
        params,
        password,
        salt,
        secret,
        associated_data,
        memory,
        output,
    ))
}

#[cfg(all(feature = "argon2", feature = "std"))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_argon2(
    params: *const StedyArgon2Params,
    password: *const u8,
    password_size: usize,
    salt: *const u8,
    salt_size: usize,
    secret: *const u8,
    secret_size: usize,
    associated_data: *const u8,
    associated_data_size: usize,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let Ok(params) = (*params).params() else {
        return Error::Misuse.code();
    };
    let password = if password_size == 0 {
        &[]
    } else if password.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(password, password_size)
    };
    let salt = if salt_size == 0 {
        &[]
    } else if salt.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(salt, salt_size)
    };
    let secret = if secret_size == 0 {
        None
    } else if secret.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(secret, secret_size))
    };
    let associated_data = if associated_data_size == 0 {
        None
    } else if associated_data.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(associated_data, associated_data_size))
    };
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    Error::status(Argon2::derive(
        params,
        password,
        salt,
        secret,
        associated_data,
        output,
    ))
}

#[cfg(feature = "hazmat")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_hkdf_sha1(
    ikm: *const u8,
    ikm_size: usize,
    salt: *const u8,
    salt_size: usize,
    info: *const u8,
    info_size: usize,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let ikm = if ikm_size == 0 {
        &[]
    } else if ikm.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(ikm, ikm_size)
    };
    let salt = if salt_size == 0 {
        None
    } else if salt.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(salt, salt_size))
    };
    let info = if info_size == 0 {
        None
    } else if info.is_null() {
        return Error::Misuse.code();
    } else {
        Some(slice::from_raw_parts(info, info_size))
    };
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    Error::status(Hkdf::<Sha1>::derive(ikm, salt, info, output))
}

#[cfg(feature = "hazmat")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_pbkdf2_sha1(
    password: *const u8,
    password_size: usize,
    salt: *const u8,
    salt_size: usize,
    iterations: u32,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let password = if password_size == 0 {
        &[]
    } else if password.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(password, password_size)
    };
    let salt = if salt_size == 0 {
        &[]
    } else if salt.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(salt, salt_size)
    };
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    Error::status(Pbkdf2::<Sha1>::derive(password, salt, iterations, output))
}
