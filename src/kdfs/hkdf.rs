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
    };

    #[test]
    fn test_hkdf_sha256() {
        let ikm = [
            11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11,
        ];
        let salt = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let info = [240, 241, 242, 243, 244, 245, 246, 247, 248, 249];
        let mut okm = [0; 42];
        Hkdf::<Sha256>::derive(&ikm, Some(&salt), Some(&info), &mut okm).unwrap();
        assert_eq!(
            okm,
            [
                60, 178, 95, 37, 250, 172, 213, 122, 144, 67, 79, 100, 208, 54, 47, 42, 45, 45, 10,
                144, 207, 26, 90, 76, 93, 176, 45, 86, 236, 196, 197, 191, 52, 0, 114, 8, 213, 184,
                135, 24, 88, 101,
            ]
        );
    }

    #[test]
    fn test_hkdf_sha256_no_salt() {
        let ikm = [
            11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11,
        ];
        let mut okm = [0; 42];
        Hkdf::<Sha256>::derive(&ikm, None, None, &mut okm).unwrap();
        assert_eq!(
            okm,
            [
                141, 164, 231, 117, 165, 99, 193, 143, 113, 95, 128, 42, 6, 60, 90, 49, 184, 161,
                31, 92, 94, 225, 135, 158, 195, 69, 78, 95, 60, 115, 141, 45, 157, 32, 19, 149,
                250, 164, 182, 26, 150, 200,
            ]
        );
    }

    #[test]
    fn test_hkdf_sha512() {
        let ikm = [
            11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11,
        ];
        let salt = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let info = [240, 241, 242, 243, 244, 245, 246, 247, 248, 249];
        let mut okm = [0; 42];
        Hkdf::<Sha512>::derive(&ikm, Some(&salt), Some(&info), &mut okm).unwrap();
        assert_eq!(
            okm,
            [
                131, 35, 144, 8, 108, 218, 113, 251, 71, 98, 91, 181, 206, 177, 104, 228, 200, 226,
                106, 26, 22, 237, 52, 217, 252, 127, 233, 44, 20, 129, 87, 147, 56, 218, 54, 44,
                184, 217, 249, 37, 215, 203,
            ]
        );
    }

    #[test]
    fn test_hkdf_sha512_no_salt() {
        let ikm = [
            11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11,
        ];
        let mut okm = [0; 42];
        Hkdf::<Sha512>::derive(&ikm, None, None, &mut okm).unwrap();
        assert_eq!(
            okm,
            [
                245, 250, 2, 177, 130, 152, 167, 42, 140, 35, 137, 138, 135, 3, 71, 44, 110, 177,
                121, 220, 32, 76, 3, 66, 92, 151, 14, 59, 22, 75, 249, 15, 255, 34, 208, 72, 54,
                208, 226, 52, 59, 172,
            ]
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
