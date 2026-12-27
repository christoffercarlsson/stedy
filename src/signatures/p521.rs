use crate::{
    Error,
    elliptic_curves::{FieldP521, P521 as P521Curve, ScalarP521},
    hashes::Sha512,
    signatures::Ecdsa,
    traits::{CryptoRng, Sealed, SignatureScheme},
};
#[cfg(feature = "hazmat")]
use {
    crate::{
        elliptic_curves::{FieldArithmetic, FieldP521With},
        hashes::Hasher,
    },
    core::marker::PhantomData,
};

pub struct P521;

impl P521 {
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 66],
        public_key: &mut [u8; 67],
    ) -> Result<(), Error> {
        Ecdsa::<FieldP521, Sha512, ScalarP521, [u8; 132]>::generate_key_pair(
            rng,
            private_key,
            public_key,
        )?;
        Ok(())
    }

    pub fn public_key(private_key: &[u8; 66], public_key: &mut [u8; 67]) -> Result<(), Error> {
        Ecdsa::<FieldP521, Sha512, ScalarP521, [u8; 132]>::public_key(private_key, public_key)
    }

    pub fn sign(
        private_key: &[u8; 66],
        message: &[u8],
        signature: &mut [u8; 132],
    ) -> Result<(), Error> {
        Ecdsa::<FieldP521, Sha512, ScalarP521, [u8; 132]>::sign(private_key, message, signature)
    }

    pub fn verify(
        public_key: &[u8; 67],
        message: &[u8],
        signature: &[u8; 132],
    ) -> Result<(), Error> {
        Ecdsa::<FieldP521, Sha512, ScalarP521, [u8; 132]>::verify(public_key, message, signature)
    }

    pub fn compress_public_key(
        uncompressed: &[u8; 133],
        public_key: &mut [u8; 67],
    ) -> Result<(), Error> {
        *public_key = P521Curve::compress(uncompressed)?;
        Ok(())
    }

    pub fn decompress_public_key(
        public_key: &[u8; 67],
        uncompressed: &mut [u8; 133],
    ) -> Result<(), Error> {
        *uncompressed = P521Curve::decompress(public_key)?;
        Ok(())
    }
}

impl SignatureScheme for P521 {
    const ID: u16 = 0x0604;

    type PrivateKey = [u8; 66];
    type PublicKey = [u8; 67];
    type Signature = [u8; 132];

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
pub struct P521With<A, H>(PhantomData<(A, H)>);

#[cfg(feature = "hazmat")]
impl<A, H> P521With<A, H>
where
    A: FieldArithmetic<Bytes = [u8; 66]>,
    H: Hasher,
{
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 66],
        public_key: &mut [u8; 67],
    ) -> Result<(), Error> {
        Ecdsa::<FieldP521With<A>, H, ScalarP521, [u8; 132]>::generate_key_pair(
            rng,
            private_key,
            public_key,
        )?;
        Ok(())
    }

    pub fn public_key(private_key: &[u8; 66], public_key: &mut [u8; 67]) -> Result<(), Error> {
        Ecdsa::<FieldP521With<A>, H, ScalarP521, [u8; 132]>::public_key(private_key, public_key)
    }

    pub fn sign(
        private_key: &[u8; 66],
        message: &[u8],
        signature: &mut [u8; 132],
    ) -> Result<(), Error> {
        Ecdsa::<FieldP521With<A>, H, ScalarP521, [u8; 132]>::sign(private_key, message, signature)
    }

    pub fn verify(
        public_key: &[u8; 67],
        message: &[u8],
        signature: &[u8; 132],
    ) -> Result<(), Error> {
        Ecdsa::<FieldP521With<A>, H, ScalarP521, [u8; 132]>::verify(public_key, message, signature)
    }
}

#[cfg(feature = "hazmat")]
impl<A> SignatureScheme for P521With<A, Sha512>
where
    A: FieldArithmetic<Bytes = [u8; 66]>,
{
    const ID: u16 = 0x0604;

    type PrivateKey = [u8; 66];
    type PublicKey = [u8; 67];
    type Signature = [u8; 132];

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

impl Sealed for P521 {}

#[cfg(feature = "hazmat")]
impl<A> Sealed for P521With<A, Sha512> where A: FieldArithmetic<Bytes = [u8; 66]> {}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{Error, csprngs::ChaCha20Rng},
    };

    const PRIVATE_KEY: [u8; 66] = [
        0, 250, 208, 109, 170, 98, 186, 59, 37, 210, 251, 64, 19, 61, 167, 87, 32, 93, 230, 127,
        91, 176, 1, 143, 238, 140, 134, 225, 182, 140, 126, 117, 202, 168, 150, 235, 50, 241, 244,
        124, 112, 133, 88, 54, 166, 209, 111, 204, 20, 102, 246, 216, 251, 236, 103, 219, 137, 236,
        12, 8, 176, 233, 150, 184, 53, 56,
    ];
    const PUBLIC_KEY: [u8; 67] = [
        3, 1, 137, 69, 80, 208, 120, 89, 50, 224, 14, 170, 35, 182, 148, 242, 19, 248, 195, 18, 31,
        134, 220, 151, 160, 78, 90, 113, 103, 219, 78, 91, 205, 55, 17, 35, 212, 110, 69, 219, 107,
        93, 83, 112, 167, 242, 15, 182, 51, 21, 93, 56, 255, 161, 109, 43, 215, 97, 220, 172, 71,
        75, 154, 47, 80, 35, 164,
    ];
    const SIGNATURE_SAMPLE: [u8; 132] = [
        0, 195, 40, 250, 252, 189, 121, 221, 119, 133, 3, 112, 196, 99, 37, 217, 135, 203, 82, 85,
        105, 251, 99, 197, 211, 188, 83, 149, 14, 109, 76, 95, 23, 78, 37, 161, 238, 144, 23, 181,
        212, 80, 96, 106, 221, 21, 43, 83, 73, 49, 215, 212, 232, 69, 92, 201, 31, 155, 21, 191, 5,
        236, 54, 227, 119, 250, 0, 97, 124, 206, 124, 245, 6, 72, 6, 196, 103, 246, 120, 211, 180,
        8, 13, 111, 28, 197, 10, 242, 108, 162, 9, 65, 115, 8, 40, 27, 104, 175, 40, 38, 35, 234,
        166, 62, 91, 92, 7, 35, 216, 184, 195, 127, 240, 119, 123, 26, 32, 248, 204, 177, 220, 204,
        67, 153, 127, 30, 224, 228, 77, 164, 166, 122,
    ];
    const SIGNATURE_TEST: [u8; 132] = [
        1, 62, 153, 2, 10, 191, 92, 238, 117, 37, 209, 107, 105, 178, 41, 101, 42, 182, 189, 242,
        175, 252, 174, 243, 135, 115, 180, 183, 208, 135, 37, 241, 12, 219, 147, 72, 47, 220, 197,
        78, 220, 238, 145, 236, 164, 22, 107, 42, 124, 98, 101, 239, 12, 226, 189, 112, 81, 183,
        206, 249, 69, 186, 189, 71, 238, 109, 1, 251, 208, 1, 60, 103, 74, 167, 156, 179, 152, 73,
        82, 121, 22, 206, 48, 28, 102, 234, 124, 232, 184, 6, 130, 120, 106, 214, 15, 152, 247,
        231, 138, 25, 202, 105, 239, 245, 197, 116, 0, 227, 179, 160, 173, 102, 206, 9, 120, 33,
        77, 19, 186, 244, 233, 172, 96, 117, 47, 123, 21, 94, 45, 228, 220, 227,
    ];

    const PUBLIC_KEY_UNCOMPRESSED: [u8; 133] = [
        4, 1, 137, 69, 80, 208, 120, 89, 50, 224, 14, 170, 35, 182, 148, 242, 19, 248, 195, 18, 31,
        134, 220, 151, 160, 78, 90, 113, 103, 219, 78, 91, 205, 55, 17, 35, 212, 110, 69, 219, 107,
        93, 83, 112, 167, 242, 15, 182, 51, 21, 93, 56, 255, 161, 109, 43, 215, 97, 220, 172, 71,
        75, 154, 47, 80, 35, 164, 0, 73, 49, 1, 201, 98, 205, 77, 47, 221, 247, 130, 40, 94, 100,
        88, 65, 57, 194, 249, 27, 71, 248, 127, 248, 35, 84, 214, 99, 15, 116, 106, 40, 160, 219,
        37, 116, 27, 91, 52, 168, 40, 0, 139, 34, 172, 194, 63, 146, 79, 170, 251, 212, 211, 63,
        129, 234, 102, 149, 109, 254, 170, 43, 253, 252, 245,
    ];

    #[test]
    fn test_ecdsa_p521_public_key() {
        let mut computed = [0u8; 67];
        P521::public_key(&PRIVATE_KEY, &mut computed).unwrap();
        assert_eq!(computed, PUBLIC_KEY);
        let mut computed = [0u8; 67];
        assert_eq!(
            P521::public_key(&[0u8; 66], &mut computed),
            Err(Error::InvalidKey)
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ecdsa_p521_sign() {
        let mut computed = [0u8; 132];
        P521::sign(&PRIVATE_KEY, b"sample", &mut computed).unwrap();
        assert_eq!(computed, SIGNATURE_SAMPLE);
        let mut computed = [0u8; 132];
        P521::sign(&PRIVATE_KEY, b"test", &mut computed).unwrap();
        assert_eq!(computed, SIGNATURE_TEST);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ecdsa_p521_verify() {
        P521::verify(&PUBLIC_KEY, b"sample", &SIGNATURE_SAMPLE).unwrap();
        P521::verify(&PUBLIC_KEY, b"test", &SIGNATURE_TEST).unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ecdsa_p521_round_trip() {
        let mut rng = ChaCha20Rng::from(&[7u8; 96]);
        let mut private_key = [0u8; 66];
        let mut public_key = [0u8; 67];
        P521::generate_key_pair(&mut rng, &mut private_key, &mut public_key).unwrap();
        let mut signature = [0u8; 132];
        P521::sign(&private_key, b"round trip message", &mut signature).unwrap();
        P521::verify(&public_key, b"round trip message", &signature).unwrap();
        assert_eq!(
            P521::verify(&public_key, b"another message", &signature),
            Err(Error::Verification)
        );
    }

    #[test]
    fn test_ecdsa_p521_compress_public_key() {
        let mut computed = [0u8; 67];
        P521::compress_public_key(&PUBLIC_KEY_UNCOMPRESSED, &mut computed).unwrap();
        assert_eq!(computed, PUBLIC_KEY);
        let mut uncompressed = PUBLIC_KEY_UNCOMPRESSED;
        uncompressed[132] ^= 1;
        assert_eq!(
            P521::compress_public_key(&uncompressed, &mut computed),
            Err(Error::InvalidKey)
        );
    }

    #[test]
    fn test_ecdsa_p521_decompress_public_key() {
        let mut computed = [0u8; 133];
        P521::decompress_public_key(&PUBLIC_KEY, &mut computed).unwrap();
        assert_eq!(computed, PUBLIC_KEY_UNCOMPRESSED);
        assert_eq!(
            P521::decompress_public_key(&[0u8; 67], &mut computed),
            Err(Error::InvalidKey)
        );
    }
}
