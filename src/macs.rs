#![doc = include_str!("../docs/macs/README.md")]

mod authenticator;
#[cfg(feature = "aes")]
mod ghash;
mod hmac;
mod poly1305;

#[cfg(feature = "aes")]
pub(crate) use ghash::GHash;

pub(crate) use {authenticator::Authenticator, poly1305::Poly1305};

pub use hmac::*;
