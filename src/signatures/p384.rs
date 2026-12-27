use crate::{
    Error,
    elliptic_curves::{FieldP384, P384 as P384Curve, ScalarP384},
    hashes::Sha384,
    signatures::Ecdsa,
    traits::{CryptoRng, Sealed, SignatureScheme},
};
#[cfg(feature = "hazmat")]
use {
    crate::{
        elliptic_curves::{FieldArithmetic, FieldP384With},
        hashes::Hasher,
    },
    core::marker::PhantomData,
};

pub struct P384;

impl P384 {
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 48],
        public_key: &mut [u8; 49],
    ) -> Result<(), Error> {
        Ecdsa::<FieldP384, Sha384, ScalarP384, [u8; 96]>::generate_key_pair(
            rng,
            private_key,
            public_key,
        )?;
        Ok(())
    }

    pub fn public_key(private_key: &[u8; 48], public_key: &mut [u8; 49]) -> Result<(), Error> {
        Ecdsa::<FieldP384, Sha384, ScalarP384, [u8; 96]>::public_key(private_key, public_key)
    }

    pub fn sign(
        private_key: &[u8; 48],
        message: &[u8],
        signature: &mut [u8; 96],
    ) -> Result<(), Error> {
        Ecdsa::<FieldP384, Sha384, ScalarP384, [u8; 96]>::sign(private_key, message, signature)
    }

    pub fn verify(
        public_key: &[u8; 49],
        message: &[u8],
        signature: &[u8; 96],
    ) -> Result<(), Error> {
        Ecdsa::<FieldP384, Sha384, ScalarP384, [u8; 96]>::verify(public_key, message, signature)
    }

    pub fn compress_public_key(
        uncompressed: &[u8; 97],
        public_key: &mut [u8; 49],
    ) -> Result<(), Error> {
        *public_key = P384Curve::compress(uncompressed)?;
        Ok(())
    }

    pub fn decompress_public_key(
        public_key: &[u8; 49],
        uncompressed: &mut [u8; 97],
    ) -> Result<(), Error> {
        *uncompressed = P384Curve::decompress(public_key)?;
        Ok(())
    }
}

impl SignatureScheme for P384 {
    const ID: u16 = 0x0603;

    type PrivateKey = [u8; 48];
    type PublicKey = [u8; 49];
    type Signature = [u8; 96];

    fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut Self::PrivateKey,
        public_key: &mut Self::PublicKey,
    ) -> Result<(), Error> {
        Self::generate_key_pair(rng, private_key, public_key)
    }

    fn public_key(
        private_key: &Self::PrivateKey,
        public_key: &mut Self::PublicKey,
    ) -> Result<(), Error> {
        Self::public_key(private_key, public_key)
    }

    fn sign(
        private_key: &Self::PrivateKey,
        message: &[u8],
        signature: &mut Self::Signature,
    ) -> Result<(), Error> {
        Self::sign(private_key, message, signature)
    }

    fn verify(
        public_key: &Self::PublicKey,
        message: &[u8],
        signature: &Self::Signature,
    ) -> Result<(), Error> {
        Self::verify(public_key, message, signature)
    }
}

#[cfg(feature = "hazmat")]
pub struct P384With<A, H>(PhantomData<(A, H)>);

#[cfg(feature = "hazmat")]
impl<A, H> P384With<A, H>
where
    A: FieldArithmetic<Bytes = [u8; 48]>,
    H: Hasher,
{
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 48],
        public_key: &mut [u8; 49],
    ) -> Result<(), Error> {
        Ecdsa::<FieldP384With<A>, H, ScalarP384, [u8; 96]>::generate_key_pair(
            rng,
            private_key,
            public_key,
        )?;
        Ok(())
    }

    pub fn public_key(private_key: &[u8; 48], public_key: &mut [u8; 49]) -> Result<(), Error> {
        Ecdsa::<FieldP384With<A>, H, ScalarP384, [u8; 96]>::public_key(private_key, public_key)
    }

    pub fn sign(
        private_key: &[u8; 48],
        message: &[u8],
        signature: &mut [u8; 96],
    ) -> Result<(), Error> {
        Ecdsa::<FieldP384With<A>, H, ScalarP384, [u8; 96]>::sign(private_key, message, signature)
    }

    pub fn verify(
        public_key: &[u8; 49],
        message: &[u8],
        signature: &[u8; 96],
    ) -> Result<(), Error> {
        Ecdsa::<FieldP384With<A>, H, ScalarP384, [u8; 96]>::verify(public_key, message, signature)
    }
}

#[cfg(feature = "hazmat")]
impl<A> SignatureScheme for P384With<A, Sha384>
where
    A: FieldArithmetic<Bytes = [u8; 48]>,
{
    const ID: u16 = 0x0603;

    type PrivateKey = [u8; 48];
    type PublicKey = [u8; 49];
    type Signature = [u8; 96];

    fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut Self::PrivateKey,
        public_key: &mut Self::PublicKey,
    ) -> Result<(), Error> {
        Self::generate_key_pair(rng, private_key, public_key)
    }

    fn public_key(
        private_key: &Self::PrivateKey,
        public_key: &mut Self::PublicKey,
    ) -> Result<(), Error> {
        Self::public_key(private_key, public_key)
    }

    fn sign(
        private_key: &Self::PrivateKey,
        message: &[u8],
        signature: &mut Self::Signature,
    ) -> Result<(), Error> {
        Self::sign(private_key, message, signature)
    }

    fn verify(
        public_key: &Self::PublicKey,
        message: &[u8],
        signature: &Self::Signature,
    ) -> Result<(), Error> {
        Self::verify(public_key, message, signature)
    }
}

impl Sealed for P384 {}

#[cfg(feature = "hazmat")]
impl<A> Sealed for P384With<A, Sha384> where A: FieldArithmetic<Bytes = [u8; 48]> {}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{Error, csprngs::ChaCha20Rng},
    };

    const PRIVATE_KEY: [u8; 48] = [
        107, 157, 61, 173, 46, 27, 140, 28, 5, 177, 152, 117, 182, 101, 159, 77, 226, 60, 59, 102,
        123, 242, 151, 186, 154, 164, 119, 64, 120, 113, 55, 216, 150, 213, 114, 78, 76, 112, 168,
        37, 248, 114, 201, 234, 96, 210, 237, 245,
    ];
    const PUBLIC_KEY: [u8; 49] = [
        2, 236, 58, 78, 65, 91, 78, 25, 164, 86, 134, 24, 2, 159, 66, 127, 165, 218, 154, 139, 196,
        174, 146, 224, 46, 6, 170, 229, 40, 107, 48, 12, 100, 222, 248, 240, 234, 144, 85, 134, 96,
        100, 162, 84, 81, 84, 128, 188, 19,
    ];
    const SIGNATURE_SAMPLE: [u8; 96] = [
        148, 237, 187, 146, 165, 236, 184, 170, 212, 115, 110, 86, 198, 145, 145, 107, 63, 136, 20,
        6, 102, 206, 159, 167, 61, 100, 196, 234, 149, 173, 19, 60, 129, 166, 72, 21, 46, 68, 172,
        249, 110, 54, 221, 30, 128, 250, 190, 70, 153, 239, 74, 235, 21, 241, 120, 206, 161, 254,
        64, 219, 38, 3, 19, 143, 19, 14, 116, 10, 25, 98, 69, 38, 32, 59, 99, 81, 208, 163, 169,
        79, 163, 41, 193, 69, 120, 110, 103, 158, 123, 130, 199, 26, 56, 98, 138, 200,
    ];
    const SIGNATURE_TEST: [u8; 96] = [
        130, 3, 182, 61, 60, 133, 62, 141, 119, 34, 127, 179, 119, 188, 247, 183, 183, 114, 233,
        120, 146, 168, 15, 54, 171, 119, 93, 80, 157, 122, 95, 235, 5, 66, 167, 240, 129, 41, 152,
        218, 143, 29, 211, 202, 60, 240, 35, 219, 221, 208, 118, 4, 72, 212, 45, 138, 67, 175, 69,
        175, 131, 111, 206, 77, 232, 190, 6, 180, 133, 233, 182, 27, 130, 124, 47, 19, 23, 57, 35,
        224, 106, 115, 159, 4, 6, 73, 166, 103, 191, 59, 130, 130, 70, 186, 165, 165,
    ];

    const PUBLIC_KEY_UNCOMPRESSED: [u8; 97] = [
        4, 236, 58, 78, 65, 91, 78, 25, 164, 86, 134, 24, 2, 159, 66, 127, 165, 218, 154, 139, 196,
        174, 146, 224, 46, 6, 170, 229, 40, 107, 48, 12, 100, 222, 248, 240, 234, 144, 85, 134, 96,
        100, 162, 84, 81, 84, 128, 188, 19, 128, 21, 217, 183, 45, 125, 87, 36, 78, 168, 239, 154,
        192, 198, 33, 137, 103, 8, 165, 147, 103, 249, 223, 185, 245, 76, 168, 75, 63, 28, 157,
        177, 40, 139, 35, 28, 58, 224, 212, 254, 115, 68, 253, 37, 51, 38, 71, 32,
    ];

    #[test]
    fn test_ecdsa_p384_public_key() {
        let mut computed = [0u8; 49];
        P384::public_key(&PRIVATE_KEY, &mut computed).unwrap();
        assert_eq!(computed, PUBLIC_KEY);
        let mut computed = [0u8; 49];
        assert_eq!(
            P384::public_key(&[0u8; 48], &mut computed),
            Err(Error::InvalidKey)
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ecdsa_p384_sign() {
        let mut computed = [0u8; 96];
        P384::sign(&PRIVATE_KEY, b"sample", &mut computed).unwrap();
        assert_eq!(computed, SIGNATURE_SAMPLE);
        let mut computed = [0u8; 96];
        P384::sign(&PRIVATE_KEY, b"test", &mut computed).unwrap();
        assert_eq!(computed, SIGNATURE_TEST);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ecdsa_p384_verify() {
        P384::verify(&PUBLIC_KEY, b"sample", &SIGNATURE_SAMPLE).unwrap();
        P384::verify(&PUBLIC_KEY, b"test", &SIGNATURE_TEST).unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ecdsa_p384_round_trip() {
        let mut rng = ChaCha20Rng::from(&[7u8; 96]);
        let mut private_key = [0u8; 48];
        let mut public_key = [0u8; 49];
        P384::generate_key_pair(&mut rng, &mut private_key, &mut public_key).unwrap();
        let mut signature = [0u8; 96];
        P384::sign(&private_key, b"round trip message", &mut signature).unwrap();
        P384::verify(&public_key, b"round trip message", &signature).unwrap();
        assert_eq!(
            P384::verify(&public_key, b"another message", &signature),
            Err(Error::Verification)
        );
    }

    #[test]
    fn test_ecdsa_p384_compress_public_key() {
        let mut computed = [0u8; 49];
        P384::compress_public_key(&PUBLIC_KEY_UNCOMPRESSED, &mut computed).unwrap();
        assert_eq!(computed, PUBLIC_KEY);
        let mut uncompressed = PUBLIC_KEY_UNCOMPRESSED;
        uncompressed[96] ^= 1;
        assert_eq!(
            P384::compress_public_key(&uncompressed, &mut computed),
            Err(Error::InvalidKey)
        );
    }

    #[test]
    fn test_ecdsa_p384_decompress_public_key() {
        let mut computed = [0u8; 97];
        P384::decompress_public_key(&PUBLIC_KEY, &mut computed).unwrap();
        assert_eq!(computed, PUBLIC_KEY_UNCOMPRESSED);
        assert_eq!(
            P384::decompress_public_key(&[0u8; 49], &mut computed),
            Err(Error::InvalidKey)
        );
    }
}
