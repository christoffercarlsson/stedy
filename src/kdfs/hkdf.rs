use crate::{
    Error,
    hashes::Hasher,
    macs::Hmac,
    memory::{Wipe, Wiped, wipe},
    traits::{ByteArray, HashFunction, Kdf, Sealed},
};

pub struct Hkdf<H>
where
    H: Hasher,
{
    prk: H::Output,
}

impl<H> Drop for Hkdf<H>
where
    H: Hasher,
{
    fn drop(&mut self) {
        self.prk.wipe();
    }
}

impl<H> Hkdf<H>
where
    H: Hasher,
{
    pub fn derive(
        ikm: &[u8],
        salt: Option<&[u8]>,
        info: Option<&[u8]>,
        output: &mut [u8],
    ) -> Result<(), Error> {
        if output.len() > 255 * H::OUTPUT_SIZE {
            wipe(output);
            return Err(Error::Misuse);
        }
        let hkdf = Self::extract(salt, ikm);
        hkdf.expand(info, output);
        Ok(())
    }
}

impl<H> Kdf for Hkdf<H>
where
    H: HashFunction + Hasher,
{
    const ID: u16 = 0x0200 | (H::ID & 0x00ff);

    fn derive(
        ikm: &[u8],
        salt: Option<&[u8]>,
        info: Option<&[u8]>,
        output: &mut [u8],
    ) -> Result<(), Error> {
        Self::derive(ikm, salt, info, output)
    }
}

impl<H> Hkdf<H>
where
    H: Hasher,
{
    fn extract(salt: Option<&[u8]>, ikm: &[u8]) -> Self {
        let mut mac = Hmac::<H>::new(salt.unwrap_or(H::Output::new().as_ref()));
        mac.update(ikm);
        let mut prk = Wiped::new(H::Output::new());
        mac.finalize_into(&mut prk);
        Self { prk: prk.clone() }
    }

    fn expand(&self, info: Option<&[u8]>, output: &mut [u8]) {
        let info = info.unwrap_or_default();
        let mut t = Wiped::new(H::Output::new());
        for (i, chunk) in output.chunks_mut(H::OUTPUT_SIZE).enumerate() {
            let mut mac = Hmac::<H>::new(self.prk.as_ref());
            if i > 0 {
                mac.update(t.as_ref());
            }
            mac.update(info);
            mac.update(&[(i + 1) as u8]);
            mac.finalize_into(&mut t);
            let slice = &t.as_ref()[..chunk.len()];
            chunk.copy_from_slice(slice);
        }
    }
}

impl<H> Sealed for Hkdf<H> where H: Hasher {}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::hashes::{Sha256, Sha512},
        hex_literal::hex,
    };

    // https://datatracker.ietf.org/doc/html/rfc5869#appendix-A.1

    #[test]
    fn test_hkdf_sha256() {
        let ikm = hex!("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let salt = hex!("000102030405060708090a0b0c");
        let info = hex!("f0f1f2f3f4f5f6f7f8f9");
        let mut okm = [0; 42];
        Hkdf::<Sha256>::derive(&ikm, Some(&salt), Some(&info), &mut okm).unwrap();
        assert_eq!(
            okm,
            hex!(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf
                34007208d5b887185865"
            )
        );
    }

    // https://datatracker.ietf.org/doc/html/rfc5869#appendix-A.3

    #[test]
    fn test_hkdf_sha256_no_salt() {
        let ikm = hex!("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let mut okm = [0; 42];
        Hkdf::<Sha256>::derive(&ikm, None, None, &mut okm).unwrap();
        assert_eq!(
            okm,
            hex!(
                "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d
                9d201395faa4b61a96c8"
            )
        );
    }

    #[test]
    fn test_hkdf_sha512() {
        let ikm = hex!("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let salt = hex!("000102030405060708090a0b0c");
        let info = hex!("f0f1f2f3f4f5f6f7f8f9");
        let mut okm = [0; 42];
        Hkdf::<Sha512>::derive(&ikm, Some(&salt), Some(&info), &mut okm).unwrap();
        assert_eq!(
            okm,
            hex!(
                "832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c14815793
                38da362cb8d9f925d7cb"
            )
        );
    }

    #[test]
    fn test_hkdf_sha512_no_salt() {
        let ikm = hex!("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let mut okm = [0; 42];
        Hkdf::<Sha512>::derive(&ikm, None, None, &mut okm).unwrap();
        assert_eq!(
            okm,
            hex!(
                "f5fa02b18298a72a8c23898a8703472c6eb179dc204c03425c970e3b164bf90f
                ff22d04836d0e2343bac"
            )
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_hkdf_size_too_large() {
        let ikm = [11u8; 22];
        let mut okm = [0u8; 255 * 32];
        Hkdf::<Sha256>::derive(&ikm, None, None, &mut okm).unwrap();
        let mut okm = [0xffu8; 255 * 32 + 1];
        assert_eq!(
            Hkdf::<Sha256>::derive(&ikm, None, None, &mut okm),
            Err(Error::Misuse)
        );
        assert_eq!(okm, [0u8; 255 * 32 + 1]);
    }
}
