use {
    crate::{
        Error,
        ciphers::ChaCha20,
        csprngs::StreamCipherRng,
        hashes::Blake2b384,
        traits::{CryptoRng, Sealed},
    },
    core::array::TryFromSliceError,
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

impl TryFrom<&[u8]> for ChaCha20Rng {
    type Error = TryFromSliceError;

    fn try_from(seed: &[u8]) -> Result<Self, Self::Error> {
        let parts = StreamCipherRng::<ChaCha20, Blake2b384>::split(seed)?;
        Ok(Self(StreamCipherRng::from_parts(parts)))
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
    use super::*;

    #[test]
    fn test_fill() {
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        let mut output = [255u8; 32];
        rng.fill(&mut output).unwrap();
        assert_eq!(
            output,
            [
                189, 98, 126, 118, 130, 133, 147, 107, 179, 195, 232, 245, 105, 149, 156, 11, 102,
                238, 246, 149, 42, 27, 28, 74, 169, 187, 175, 23, 175, 195, 58, 204
            ]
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
            u64::from_le_bytes([193, 7, 37, 184, 59, 235, 130, 107])
        );
    }

    #[test]
    fn test_fill_multiple_blocks() {
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        let mut output = [0u8; 32];
        rng.fill(&mut output).unwrap();
        assert_eq!(
            output,
            [
                189, 98, 126, 118, 130, 133, 147, 107, 179, 195, 232, 245, 105, 149, 156, 11, 102,
                238, 246, 149, 42, 27, 28, 74, 169, 187, 175, 23, 175, 195, 58, 204
            ]
        );
        let mut output = [0u8; 48];
        rng.fill(&mut output).unwrap();
        assert_eq!(
            output,
            [
                18, 150, 139, 181, 190, 125, 198, 210, 166, 91, 222, 197, 54, 223, 113, 36, 208,
                118, 135, 76, 185, 170, 40, 213, 133, 89, 38, 128, 235, 238, 253, 19, 250, 179, 37,
                68, 229, 195, 14, 28, 199, 88, 227, 190, 222, 231, 244, 82
            ]
        );
        let mut output = [0u8; 16];
        rng.fill(&mut output).unwrap();
        assert_eq!(
            output,
            [
                93, 147, 90, 229, 110, 35, 195, 48, 23, 20, 136, 161, 245, 70, 26, 211
            ]
        );
    }
}
