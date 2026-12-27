use crate::{
    Error,
    ciphers::ChaCha20,
    csprngs::StreamCipherRng,
    hashes::Blake2b384,
    traits::{CryptoRng, Sealed},
};

pub struct ChaCha20Rng(StreamCipherRng<ChaCha20, Blake2b384>);

impl ChaCha20Rng {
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

impl From<&[u8; 96]> for ChaCha20Rng {
    fn from(seed: &[u8; 96]) -> Self {
        Self(StreamCipherRng::from(seed))
    }
}

impl Sealed for ChaCha20Rng {}

impl CryptoRng for ChaCha20Rng {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        self.0.fill(bytes)
    }
}

#[cfg(test)]
mod tests {
    use {super::*, hex_literal::hex};

    #[test]
    fn test_fill() {
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        let mut output = [255u8; 32];
        rng.fill(&mut output).unwrap();
        assert_eq!(
            output,
            hex!("bd627e768285936bb3c3e8f569959c0b66eef6952a1b1c4aa9bbaf17afc33acc")
        );
    }

    #[test]
    fn test_next_u32_and_next_u64() {
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        assert_eq!(
            rng.next_u32().unwrap(),
            u32::from_le_bytes([189, 98, 126, 118])
        );
        assert_eq!(
            rng.next_u64().unwrap(),
            u64::from_le_bytes(hex!("c10725b83beb826b"))
        );
    }

    #[test]
    fn test_fill_multiple_blocks() {
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        let mut output = [0u8; 32];
        rng.fill(&mut output).unwrap();
        assert_eq!(
            output,
            hex!("bd627e768285936bb3c3e8f569959c0b66eef6952a1b1c4aa9bbaf17afc33acc")
        );
        let mut output = [0u8; 48];
        rng.fill(&mut output).unwrap();
        assert_eq!(
            output,
            hex!(
                "12968bb5be7dc6d2a65bdec536df7124d076874cb9aa28d585592680ebeefd13
                fab32544e5c30e1cc758e3bedee7f452"
            )
        );
        let mut output = [0u8; 16];
        rng.fill(&mut output).unwrap();
        assert_eq!(output, hex!("5d935ae56e23c330171488a1f5461ad3"));
    }
}
