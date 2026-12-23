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

    fn generate(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        for chunk in bytes.chunks_mut(Self::REKEY_INTERVAL) {
            chunk.fill(0);
            self.cipher.apply_keystream(chunk)?;
            self.rekey()?;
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
            _marker: PhantomData::<H>,
        }
    }

    fn rekey(&mut self) -> Result<(), Error> {
        let mut seed = Wiped::new(C::Seed::new());
        self.cipher.apply_keystream(seed.as_mut())?;
        self.cipher = C::seed(&seed);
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
    fn test_stream_cipher_rng_rekeys_after_every_request() {
        let mut split = Rng::from(&[7u8; 96]);
        let mut first = [0u8; 32];
        let mut second = [0u8; 32];
        split.fill(&mut first).unwrap();
        split.fill(&mut second).unwrap();
        let mut single = Rng::from(&[7u8; 96]);
        let mut both = [0u8; 64];
        single.fill(&mut both).unwrap();
        assert_eq!(first, both[..32]);
        assert_ne!(second, both[32..]);
    }

    #[test]
    fn test_stream_cipher_rng_state_cannot_reproduce_earlier_output() {
        let mut seed = [0u8; 48];
        Blake2b384::digest(&[7u8; 96], &mut seed);
        let counter = u32::from_le_bytes([seed[44], seed[45], seed[46], seed[47]]);
        let mut rng = Rng::from(&[7u8; 96]);
        let mut output = [0u8; 32];
        rng.fill(&mut output).unwrap();
        rng.cipher.seek(counter);
        let mut replay = [0u8; 32];
        rng.cipher.apply_keystream(&mut replay).unwrap();
        assert_ne!(replay, output);
    }

    #[test]
    #[allow(clippy::large_stack_arrays)]
    fn test_stream_cipher_rng_long_request_matches_split_at_interval() {
        let mut long = Rng::from(&[7u8; 96]);
        let mut expected = [0u8; Rng::REKEY_INTERVAL + 100];
        long.fill(&mut expected).unwrap();
        let mut split = Rng::from(&[7u8; 96]);
        let mut actual = [0u8; Rng::REKEY_INTERVAL + 100];
        let (head, tail) = actual.split_at_mut(Rng::REKEY_INTERVAL);
        split.fill(head).unwrap();
        split.fill(tail).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn test_stream_cipher_rng_empty_request_keeps_state() {
        let mut touched = Rng::from(&[7u8; 96]);
        touched.fill(&mut []).unwrap();
        let mut untouched = Rng::from(&[7u8; 96]);
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        touched.fill(&mut a).unwrap();
        untouched.fill(&mut b).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn test_stream_cipher_rng_wipes_output_on_exhaustion() {
        let mut rng = Rng::from(&[0u8; 96]);
        rng.cipher.seek(u32::MAX);
        let mut output = [0xffu8; 16];
        rng.fill(&mut output).unwrap();
        assert_ne!(output, [0u8; 16]);
        rng.cipher.seek(u32::MAX);
        let mut output = [0xffu8; 65];
        assert_eq!(rng.fill(&mut output), Err(Error::LimitExceeded));
        assert_eq!(output, [0u8; 65]);
    }

    #[test]
    fn test_stream_cipher_rng_wipes_output_on_rekey_failure() {
        let mut rng = Rng::from(&[0u8; 96]);
        rng.cipher.seek(u32::MAX);
        let mut output = [0xffu8; 32];
        assert_eq!(rng.fill(&mut output), Err(Error::LimitExceeded));
        assert_eq!(output, [0u8; 32]);
    }
}
