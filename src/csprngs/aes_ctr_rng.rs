use crate::{
    Error,
    ciphers::AesCtr,
    csprngs::StreamCipherRng,
    hashes::{Sha256, Sha384},
    traits::{CryptoRng, Sealed},
};

pub struct Aes128CtrRng(StreamCipherRng<AesCtr<16>, Sha256>);

impl Aes128CtrRng {
    pub fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        self.0.fill(bytes)
    }

    pub fn next_u32(&mut self) -> Result<u32, Error> {
        <Self as CryptoRng>::next_u32(self)
    }

    pub fn next_u64(&mut self) -> Result<u64, Error> {
        <Self as CryptoRng>::next_u64(self)
    }
}

impl From<&[u8; 64]> for Aes128CtrRng {
    fn from(seed: &[u8; 64]) -> Self {
        Self(StreamCipherRng::from(seed))
    }
}

impl Sealed for Aes128CtrRng {}

impl CryptoRng for Aes128CtrRng {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        self.0.fill(bytes)
    }
}

pub struct Aes256CtrRng(StreamCipherRng<AesCtr<32>, Sha384>);

impl Aes256CtrRng {
    pub fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        self.0.fill(bytes)
    }

    pub fn next_u32(&mut self) -> Result<u32, Error> {
        <Self as CryptoRng>::next_u32(self)
    }

    pub fn next_u64(&mut self) -> Result<u64, Error> {
        <Self as CryptoRng>::next_u64(self)
    }
}

impl From<&[u8; 96]> for Aes256CtrRng {
    fn from(seed: &[u8; 96]) -> Self {
        Self(StreamCipherRng::from(seed))
    }
}

impl Sealed for Aes256CtrRng {}

impl CryptoRng for Aes256CtrRng {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        self.0.fill(bytes)
    }
}

#[cfg(test)]
mod tests {
    use {super::*, hex_literal::hex};

    #[test]
    fn test_aes128ctr_rng() {
        let seed = [0u8; 64];
        let mut rng = Aes128CtrRng::from(&seed);
        let mut output = [0u8; 48];
        rng.fill(&mut output).unwrap();
        assert_eq!(
            output,
            hex!(
                "ac61a356f715673cb76811738ad419edb5899a3ea0bbf1c0ae4c8b68a8b3a766
                98dc4ba8170e79825890115cc9ae4452"
            )
        );
    }

    #[test]
    fn test_aes256ctr_rng() {
        let seed = [0u8; 96];
        let mut rng = Aes256CtrRng::from(&seed);
        let mut output = [0u8; 48];
        rng.fill(&mut output).unwrap();
        assert_eq!(
            output,
            hex!(
                "08fbf505b000f1ebf82d80c24b2233e8a65e1ebaa4d1ffe216fb589f5850c0c9
                8acfd0061592417e45be84a19f02b31e"
            )
        );
    }
}
