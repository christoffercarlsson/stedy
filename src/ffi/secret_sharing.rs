use {
    super::csprngs::StedyCsprng,
    crate::{Error, csprngs::ChaCha20Rng, secret_sharing::Shamir},
    core::{ffi::c_int, slice},
};

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_shamir_split(
    csprng: *mut StedyCsprng,
    threshold: usize,
    count: usize,
    secret: *const u8,
    secret_size: usize,
    output: *mut u8,
    output_size: usize,
) -> c_int {
    let csprng = &mut *csprng.cast::<ChaCha20Rng>();
    let secret = if secret_size == 0 {
        &[]
    } else if secret.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(secret, secret_size)
    };
    let output = if output_size == 0 {
        &mut []
    } else if output.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(output, output_size)
    };
    Error::status(Shamir::split_into(csprng, threshold, count, secret, output).map(|_| ()))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stedy_shamir_combine(
    shares: *const *const u8,
    share_size: usize,
    threshold: usize,
    secret: *mut u8,
    secret_size: usize,
) -> c_int {
    let shares = if threshold == 0 {
        &[]
    } else if shares.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts(shares, threshold)
    };
    if share_size != 0 && shares.iter().any(|share| share.is_null()) {
        return Error::Misuse.code();
    }
    let share = |index: usize| {
        if share_size == 0 {
            &[]
        } else {
            slice::from_raw_parts(shares[index], share_size)
        }
    };
    let secret = if secret_size == 0 {
        &mut []
    } else if secret.is_null() {
        return Error::Misuse.code();
    } else {
        slice::from_raw_parts_mut(secret, secret_size)
    };
    Error::status(Shamir::combine_into(threshold, &share, secret).map(|_| ()))
}
