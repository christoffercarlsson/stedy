use crate::{
    Error,
    memory::wipe,
    traits::{CryptoRng, Sealed},
};

pub struct TestVectorRng<'a>(&'a [u8]);

impl TestVectorRng<'_> {
    pub fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        let Some((head, tail)) = self.0.split_at_checked(bytes.len()) else {
            wipe(bytes);
            return Err(Error::LimitExceeded);
        };
        bytes.copy_from_slice(head);
        self.0 = tail;
        Ok(())
    }
}

impl<'a> From<&'a [u8]> for TestVectorRng<'a> {
    fn from(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }
}

impl Sealed for TestVectorRng<'_> {}

impl CryptoRng for TestVectorRng<'_> {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        self.fill(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fill() {
        let seed = [1, 2, 3, 4, 5];
        let mut rng = TestVectorRng::from(seed.as_ref());
        let mut output = [0u8; 2];
        rng.fill(&mut output).unwrap();
        assert_eq!(output, [1, 2]);
        rng.fill(&mut output).unwrap();
        assert_eq!(output, [3, 4]);
        assert_eq!(rng.fill(&mut output), Err(Error::LimitExceeded));
        assert_eq!(output, [0, 0]);
        let mut output = [0u8; 1];
        rng.fill(&mut output).unwrap();
        assert_eq!(output, [5]);
        assert_eq!(rng.fill(&mut output), Err(Error::LimitExceeded));
    }
}
