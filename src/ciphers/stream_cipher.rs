use crate::{Error, traits::ByteArray};

pub trait StreamCipher {
    const KEY_SIZE: usize;
    const NONCE_SIZE: usize;

    type Key: ByteArray;
    type Nonce: ByteArray;

    fn new(key: &Self::Key, nonce: &Self::Nonce) -> Self;

    fn apply_keystream(&mut self, data: &mut [u8]) -> Result<(), Error>;
}

pub trait SeekableStreamCipher: StreamCipher {
    fn seek(&mut self, counter: u32);
}

pub trait SeedableStreamCipher: StreamCipher {
    const SEED_SIZE: usize;

    type Seed: ByteArray;

    fn seed(seed: &Self::Seed) -> Self;

    fn reseed(&mut self, seed: &Self::Seed);
}
