#![doc = include_str!("../docs/traits/README.md")]

use {
    crate::{Error, memory::Wiped},
    core::{
        array::TryFromSliceError,
        ops::{Index, IndexMut, RangeFrom},
    },
};

#[cfg(feature = "hazmat")]
pub use crate::{
    elliptic_curves::traits::FieldArithmetic,
    hashes::{hasher::Hasher, keccak::KeccakPermutation},
};

mod sealed {
    pub trait Sealed {}
}

pub(crate) use sealed::Sealed;

pub trait Aead: Sealed {
    const ID: u16;

    type Key: ByteArray;
    type Nonce: ByteArray;
    type Tag: ByteArray;

    fn new(key: &Self::Key) -> Self;

    fn encrypt(
        &self,
        nonce: &Self::Nonce,
        aad: Option<&[u8]>,
        message: &mut [u8],
        tag: &mut Self::Tag,
    ) -> Result<(), Error>;

    fn decrypt(
        &self,
        nonce: &Self::Nonce,
        aad: Option<&[u8]>,
        message: &mut [u8],
        tag: &Self::Tag,
    ) -> Result<(), Error>;

    fn generate_key(rng: &mut impl CryptoRng, key: &mut Self::Key) -> Result<(), Error>;

    fn increment_nonce(nonce: &mut Self::Nonce) -> Result<(), Error>;
}

pub trait ByteArray:
    Clone
    + Sized
    + AsRef<[u8]>
    + AsMut<[u8]>
    + Index<usize, Output = u8>
    + Index<RangeFrom<usize>, Output = [u8]>
    + IndexMut<usize, Output = u8>
    + IndexMut<RangeFrom<usize>, Output = [u8]>
    + Sealed
{
    const SIZE: usize;

    fn new() -> Self;

    #[must_use]
    fn from_slice(slice: &[u8]) -> Self {
        Self::try_from_slice(slice).expect("the given slice is exactly ByteArray::SIZE bytes")
    }

    fn try_from_slice(slice: &[u8]) -> Result<Self, TryFromSliceError>;
}

pub trait CryptoRng: Sealed {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error>;

    fn next_u32(&mut self) -> Result<u32, Error> {
        let mut bytes = Wiped::new([0u8; 4]);
        self.fill(bytes.as_mut())?;
        Ok(u32::from_le_bytes(*bytes))
    }

    fn next_u64(&mut self) -> Result<u64, Error> {
        let mut bytes = Wiped::new([0u8; 8]);
        self.fill(bytes.as_mut())?;
        Ok(u64::from_le_bytes(*bytes))
    }
}

pub trait HashFunction: Clone + Sealed {
    const ID: u16;

    type Output: ByteArray;

    fn new() -> Self;

    fn update(&mut self, message: &[u8]);

    fn finalize_into(&mut self, digest: &mut Self::Output);

    fn digest(message: &[u8], digest: &mut Self::Output);
}

pub trait Kdf: Sealed {
    const ID: u16;

    fn derive(
        ikm: &[u8],
        salt: Option<&[u8]>,
        info: Option<&[u8]>,
        output: &mut [u8],
    ) -> Result<(), Error>;
}

pub trait Kem: Sealed {
    const ID: u16;

    type Seed: ByteArray;
    type PrivateKey: ByteArray;
    type PublicKey: ByteArray;
    type Ciphertext: ByteArray;
    type SharedSecret: ByteArray;

    fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut Self::PrivateKey,
        public_key: &mut Self::PublicKey,
    ) -> Result<(), Error>;

    fn key_pair(
        seed: &Self::Seed,
        private_key: &mut Self::PrivateKey,
        public_key: &mut Self::PublicKey,
    );

    fn public_key(private_key: &Self::PrivateKey, public_key: &mut Self::PublicKey);

    fn encapsulate(
        public_key: &Self::PublicKey,
        rng: &mut impl CryptoRng,
        shared_secret: &mut Self::SharedSecret,
        ciphertext: &mut Self::Ciphertext,
    ) -> Result<(), Error>;

    fn decapsulate(
        private_key: &Self::PrivateKey,
        ciphertext: &Self::Ciphertext,
        shared_secret: &mut Self::SharedSecret,
    ) -> Result<(), Error>;
}

pub trait KeyExchange: Sealed {
    const ID: u16;

    type PrivateKey: ByteArray;
    type PublicKey: ByteArray;
    type SharedSecret: ByteArray;

    fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut Self::PrivateKey,
        public_key: &mut Self::PublicKey,
    ) -> Result<(), Error>;

    fn public_key(
        private_key: &Self::PrivateKey,
        public_key: &mut Self::PublicKey,
    ) -> Result<(), Error>;

    fn key_exchange(
        private_key: &Self::PrivateKey,
        public_key: &Self::PublicKey,
        shared_secret: &mut Self::SharedSecret,
    ) -> Result<(), Error>;
}

pub trait Mac: Clone + Sealed {
    const ID: u16;

    type Code: ByteArray;

    fn new(key: &[u8]) -> Self;

    fn update(&mut self, message: &[u8]);

    fn finalize_into(&mut self, code: &mut Self::Code);

    fn verify(&mut self, code: &Self::Code) -> Result<(), Error>;
}

pub trait SignatureScheme: Sealed {
    const ID: u16;

    type PrivateKey: ByteArray;
    type PublicKey: ByteArray;
    type Signature: ByteArray;

    fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut Self::PrivateKey,
        public_key: &mut Self::PublicKey,
    ) -> Result<(), Error>;

    fn public_key(
        private_key: &Self::PrivateKey,
        public_key: &mut Self::PublicKey,
    ) -> Result<(), Error>;

    fn sign(
        private_key: &Self::PrivateKey,
        message: &[u8],
        signature: &mut Self::Signature,
    ) -> Result<(), Error>;

    fn verify(
        public_key: &Self::PublicKey,
        message: &[u8],
        signature: &Self::Signature,
    ) -> Result<(), Error>;
}

impl<const N: usize> ByteArray for [u8; N] {
    const SIZE: usize = N;

    fn new() -> Self {
        [0u8; N]
    }

    fn try_from_slice(slice: &[u8]) -> Result<Self, TryFromSliceError> {
        Self::try_from(slice)
    }
}

impl<const N: usize> Sealed for [u8; N] {}
