#![doc = include_str!("../docs/csprngs/README.md")]

#[cfg(feature = "aes")]
mod aes_ctr_rng;
mod chacha20_rng;
mod hmac_drbg;
mod stream_cipher_rng;
#[cfg(all(feature = "hazmat", any(test, stedy_wycheproof)))]
mod test_vector_rng;

pub(crate) use stream_cipher_rng::StreamCipherRng;

pub use {chacha20_rng::*, hmac_drbg::*};

#[cfg(feature = "aes")]
pub use aes_ctr_rng::*;

#[cfg(all(feature = "hazmat", any(test, stedy_wycheproof)))]
#[doc(hidden)]
pub use test_vector_rng::TestVectorRng;
