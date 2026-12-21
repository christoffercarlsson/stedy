#![allow(
    unsafe_code,
    unsafe_op_in_unsafe_fn,
    clippy::missing_safety_doc,
    clippy::too_many_arguments
)]

mod aeads;
#[cfg(feature = "hazmat")]
mod ciphers;
mod csprngs;
mod error;
mod hashes;
mod kdfs;
mod kems;
mod key_exchange;
mod macs;
mod memory;
#[cfg(feature = "secret_sharing")]
mod secret_sharing;
mod signatures;

#[cfg(all(stedy_ffi_panic_handler, not(feature = "std"), not(test)))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
