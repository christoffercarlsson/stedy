use {
    crate::{
        Error,
        hashes::Hasher,
        macs::Hmac,
        memory::wipe,
        traits::{ByteArray, CryptoRng, Sealed},
    },
    core::array::TryFromSliceError,
};

pub struct HmacDrbg<H>
where
    H: Hasher,
{
    k: H::Output,
    v: H::Output,
    reseed_counter: u64,
}

impl<H> Drop for HmacDrbg<H>
where
    H: Hasher,
{
    fn drop(&mut self) {
        wipe(self.k.as_mut());
        wipe(self.v.as_mut());
    }
}

impl<H> HmacDrbg<H>
where
    H: Hasher,
{
    #[must_use]
    pub fn instantiate(entropy: &[u8], nonce: &[u8]) -> Self {
        let mut k = H::Output::new();
        let mut v = H::Output::new();
        k.as_mut().fill(0);
        v.as_mut().fill(1);
        let mut instance = Self {
            k,
            v,
            reseed_counter: 1,
        };
        instance.update(entropy, nonce);
        instance
    }

    pub fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        if self.reseed_counter > Self::RESEED_INTERVAL {
            wipe(bytes);
            return Err(Error::LimitExceeded);
        }
        for chunk in bytes.chunks_mut(H::OUTPUT_SIZE) {
            let mut mac = Hmac::<H>::new(self.k.as_ref());
            mac.update(self.v.as_ref());
            mac.finalize_into(&mut self.v);
            chunk.copy_from_slice(&self.v.as_ref()[..chunk.len()]);
        }
        self.update(&[], &[]);
        self.reseed_counter += 1;
        Ok(())
    }

    pub fn next_u32(&mut self) -> Result<u32, Error> {
        <Self as CryptoRng>::next_u32(self)
    }

    pub fn next_u64(&mut self) -> Result<u64, Error> {
        <Self as CryptoRng>::next_u64(self)
    }
}

impl<H> Sealed for HmacDrbg<H> where H: Hasher {}

impl<H> CryptoRng for HmacDrbg<H>
where
    H: Hasher,
{
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        self.fill(bytes)
    }
}

impl<H, const N: usize> From<&[u8; N]> for HmacDrbg<H>
where
    H: Hasher<Output = [u8; N]>,
{
    fn from(seed: &[u8; N]) -> Self {
        Self::instantiate(seed, &[])
    }
}

impl<H> TryFrom<&[u8]> for HmacDrbg<H>
where
    H: Hasher,
{
    type Error = TryFromSliceError;

    fn try_from(seed: &[u8]) -> Result<Self, Self::Error> {
        Ok(Self::instantiate(
            H::Output::try_from_slice(seed)?.as_ref(),
            &[],
        ))
    }
}

impl<H> HmacDrbg<H>
where
    H: Hasher,
{
    const RESEED_INTERVAL: u64 = 1 << 48;

    fn update(&mut self, entropy: &[u8], nonce: &[u8]) {
        let mut mac = Hmac::<H>::new(self.k.as_ref());
        mac.update(self.v.as_ref());
        mac.update(&[0]);
        mac.update(entropy);
        mac.update(nonce);
        mac.finalize_into(&mut self.k);
        let mut mac = Hmac::<H>::new(self.k.as_ref());
        mac.update(self.v.as_ref());
        mac.finalize_into(&mut self.v);
        if entropy.is_empty() && nonce.is_empty() {
            return;
        }
        let mut mac = Hmac::<H>::new(self.k.as_ref());
        mac.update(self.v.as_ref());
        mac.update(&[1]);
        mac.update(entropy);
        mac.update(nonce);
        mac.finalize_into(&mut self.k);
        let mut mac = Hmac::<H>::new(self.k.as_ref());
        mac.update(self.v.as_ref());
        mac.finalize_into(&mut self.v);
    }
}

#[cfg(test)]
mod tests {
    use {super::*, crate::hashes::Sha256};

    #[test]
    fn test_hmac_drbg_wipes_output_at_reseed_limit() {
        let mut rng = HmacDrbg::<Sha256>::from(&[0u8; 32]);
        let mut output = [0xffu8; 48];
        rng.fill(&mut output).unwrap();
        assert_ne!(output, [0u8; 48]);
        rng.reseed_counter = HmacDrbg::<Sha256>::RESEED_INTERVAL + 1;
        let mut output = [0xffu8; 48];
        assert_eq!(rng.fill(&mut output), Err(Error::LimitExceeded));
        assert_eq!(output, [0u8; 48]);
    }
}
