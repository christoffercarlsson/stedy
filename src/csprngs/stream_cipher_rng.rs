use {
    crate::{
        Error,
        ciphers::SeekableStreamCipher,
        hashes::Hasher,
        memory::{Wiped, wipe},
        traits::ByteArray,
    },
    core::{array::TryFromSliceError, marker::PhantomData},
};

pub struct StreamCipherRng<C, H>
where
    C: SeekableStreamCipher,
    H: Hasher<Output = C::Seed>,
{
    cipher: C,
    produced: usize,
    _marker: PhantomData<H>,
}

impl<C, H> StreamCipherRng<C, H>
where
    C: SeekableStreamCipher,
    H: Hasher<Output = C::Seed>,
{
    pub fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        self.generate(bytes).inspect_err(|_| wipe(bytes))
    }

    fn generate(&mut self, mut bytes: &mut [u8]) -> Result<(), Error> {
        while !bytes.is_empty() {
            let take = bytes.len().min(Self::REKEY_INTERVAL - self.produced);
            let (head, tail) = bytes.split_at_mut(take);
            head.fill(0);
            self.cipher.apply_keystream(head)?;
            self.produced += take;
            if self.produced == Self::REKEY_INTERVAL {
                self.rekey()?;
            }
            bytes = tail;
        }
        Ok(())
    }
}

macro_rules! impl_from_seed {
    ($seed:literal, $output:literal) => {
        impl<C, H> From<&[u8; $seed]> for StreamCipherRng<C, H>
        where
            C: SeekableStreamCipher<Seed = [u8; $output]>,
            H: Hasher<Output = [u8; $output]>,
        {
            fn from(seed: &[u8; $seed]) -> Self {
                Self::from_parts([&seed[..]])
            }
        }
    };
}

impl_from_seed!(64, 32);
impl_from_seed!(96, 48);
impl_from_seed!(128, 64);

impl<C, H> TryFrom<&[u8]> for StreamCipherRng<C, H>
where
    C: SeekableStreamCipher,
    H: Hasher<Output = C::Seed>,
{
    type Error = TryFromSliceError;

    fn try_from(seed: &[u8]) -> Result<Self, Self::Error> {
        let (head, tail) = seed.split_at(seed.len().min(H::OUTPUT_SIZE));
        H::Output::try_from_slice(head)?;
        H::Output::try_from_slice(tail)?;
        Ok(Self::from_parts([head, tail]))
    }
}

impl<C, H> StreamCipherRng<C, H>
where
    C: SeekableStreamCipher,
    H: Hasher<Output = C::Seed>,
{
    const REKEY_INTERVAL: usize = 1 << 16;

    fn from_parts<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> Self {
        let mut hasher = H::new();
        for part in parts {
            hasher.update(part);
        }
        let mut seed = Wiped::new(C::Seed::new());
        hasher.finalize_into(&mut seed);
        Self {
            cipher: C::seed(&seed),
            produced: 0,
            _marker: PhantomData::<H>,
        }
    }

    fn rekey(&mut self) -> Result<(), Error> {
        let mut seed = Wiped::new(C::Seed::new());
        self.cipher.apply_keystream(seed.as_mut())?;
        self.cipher = C::seed(&seed);
        self.produced = 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{ciphers::ChaCha20, hashes::Blake2b384},
    };

    type Rng = StreamCipherRng<ChaCha20, Blake2b384>;

    #[test]
    fn test_stream_cipher_rng_wipes_output_on_exhaustion() {
        let mut rng = Rng::from(&[0u8; 96]);
        rng.cipher.seek(u32::MAX);
        let mut output = [0xffu8; 32];
        rng.fill(&mut output).unwrap();
        assert_ne!(output, [0u8; 32]);
        let mut output = [0xffu8; 65];
        assert_eq!(rng.fill(&mut output), Err(Error::LimitExceeded));
        assert_eq!(output, [0u8; 65]);
    }

    #[test]
    fn test_stream_cipher_rng_wipes_partial_output_on_rekey_failure() {
        let mut rng = Rng::from(&[0u8; 96]);
        rng.cipher.seek(u32::MAX);
        rng.produced = Rng::REKEY_INTERVAL - 32;
        let mut output = [0xffu8; 64];
        assert_eq!(rng.fill(&mut output), Err(Error::LimitExceeded));
        assert_eq!(output, [0u8; 64]);
    }
}
