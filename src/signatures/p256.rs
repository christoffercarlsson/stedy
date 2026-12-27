use crate::{
    Error,
    elliptic_curves::{FieldP256, P256 as P256Curve, ScalarP256},
    hashes::Sha256,
    signatures::Ecdsa,
    traits::{CryptoRng, Sealed, SignatureScheme},
};
#[cfg(feature = "hazmat")]
use {
    crate::{
        elliptic_curves::{FieldArithmetic, FieldP256With},
        hashes::Hasher,
    },
    core::marker::PhantomData,
};

pub struct P256;

impl P256 {
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 32],
        public_key: &mut [u8; 33],
    ) -> Result<(), Error> {
        Ecdsa::<FieldP256, Sha256, ScalarP256, [u8; 64]>::generate_key_pair(
            rng,
            private_key,
            public_key,
        )?;
        Ok(())
    }

    pub fn public_key(private_key: &[u8; 32], public_key: &mut [u8; 33]) -> Result<(), Error> {
        Ecdsa::<FieldP256, Sha256, ScalarP256, [u8; 64]>::public_key(private_key, public_key)
    }

    pub fn sign(
        private_key: &[u8; 32],
        message: &[u8],
        signature: &mut [u8; 64],
    ) -> Result<(), Error> {
        Ecdsa::<FieldP256, Sha256, ScalarP256, [u8; 64]>::sign(private_key, message, signature)
    }

    pub fn verify(
        public_key: &[u8; 33],
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), Error> {
        Ecdsa::<FieldP256, Sha256, ScalarP256, [u8; 64]>::verify(public_key, message, signature)
    }

    pub fn compress_public_key(
        uncompressed: &[u8; 65],
        public_key: &mut [u8; 33],
    ) -> Result<(), Error> {
        *public_key = P256Curve::compress(uncompressed)?;
        Ok(())
    }

    pub fn decompress_public_key(
        public_key: &[u8; 33],
        uncompressed: &mut [u8; 65],
    ) -> Result<(), Error> {
        *uncompressed = P256Curve::decompress(public_key)?;
        Ok(())
    }
}

impl SignatureScheme for P256 {
    const ID: u16 = 0x0602;

    type PrivateKey = [u8; 32];
    type PublicKey = [u8; 33];
    type Signature = [u8; 64];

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
pub struct P256With<A, H>(PhantomData<(A, H)>);

#[cfg(feature = "hazmat")]
impl<A, H> P256With<A, H>
where
    A: FieldArithmetic<Bytes = [u8; 32]>,
    H: Hasher,
{
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 32],
        public_key: &mut [u8; 33],
    ) -> Result<(), Error> {
        Ecdsa::<FieldP256With<A>, H, ScalarP256, [u8; 64]>::generate_key_pair(
            rng,
            private_key,
            public_key,
        )?;
        Ok(())
    }

    pub fn public_key(private_key: &[u8; 32], public_key: &mut [u8; 33]) -> Result<(), Error> {
        Ecdsa::<FieldP256With<A>, H, ScalarP256, [u8; 64]>::public_key(private_key, public_key)
    }

    pub fn sign(
        private_key: &[u8; 32],
        message: &[u8],
        signature: &mut [u8; 64],
    ) -> Result<(), Error> {
        Ecdsa::<FieldP256With<A>, H, ScalarP256, [u8; 64]>::sign(private_key, message, signature)
    }

    pub fn verify(
        public_key: &[u8; 33],
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), Error> {
        Ecdsa::<FieldP256With<A>, H, ScalarP256, [u8; 64]>::verify(public_key, message, signature)
    }
}

#[cfg(feature = "hazmat")]
impl<A> SignatureScheme for P256With<A, Sha256>
where
    A: FieldArithmetic<Bytes = [u8; 32]>,
{
    const ID: u16 = 0x0602;

    type PrivateKey = [u8; 32];
    type PublicKey = [u8; 33];
    type Signature = [u8; 64];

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

impl Sealed for P256 {}

#[cfg(feature = "hazmat")]
impl<A> Sealed for P256With<A, Sha256> where A: FieldArithmetic<Bytes = [u8; 32]> {}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{Error, csprngs::ChaCha20Rng},
    };

    const PRIVATE_KEY: [u8; 32] = [
        201, 175, 169, 216, 69, 186, 117, 22, 107, 92, 33, 87, 103, 177, 214, 147, 78, 80, 195,
        219, 54, 232, 155, 18, 123, 138, 98, 43, 18, 15, 103, 33,
    ];
    const PUBLIC_KEY: [u8; 33] = [
        3, 96, 254, 212, 186, 37, 90, 157, 49, 201, 97, 235, 116, 198, 53, 109, 104, 192, 73, 184,
        146, 59, 97, 250, 108, 230, 105, 98, 46, 96, 242, 159, 182,
    ];
    const SIGNATURE_SAMPLE: [u8; 64] = [
        239, 212, 139, 42, 172, 182, 168, 253, 17, 64, 221, 156, 212, 94, 129, 214, 157, 44, 135,
        123, 86, 170, 249, 145, 195, 77, 14, 168, 78, 175, 55, 22, 247, 203, 28, 148, 45, 101, 124,
        65, 212, 54, 199, 161, 182, 226, 159, 101, 243, 233, 0, 219, 185, 175, 244, 6, 77, 196,
        171, 47, 132, 58, 205, 168,
    ];
    const SIGNATURE_TEST: [u8; 64] = [
        241, 171, 176, 35, 81, 131, 81, 205, 113, 216, 129, 86, 123, 30, 166, 99, 237, 62, 252,
        246, 197, 19, 43, 53, 79, 40, 211, 176, 183, 211, 131, 103, 1, 159, 65, 19, 116, 42, 43,
        20, 189, 37, 146, 107, 73, 198, 73, 21, 95, 38, 126, 96, 211, 129, 75, 76, 12, 200, 66, 80,
        228, 111, 0, 131,
    ];

    const PUBLIC_KEY_UNCOMPRESSED: [u8; 65] = [
        4, 96, 254, 212, 186, 37, 90, 157, 49, 201, 97, 235, 116, 198, 53, 109, 104, 192, 73, 184,
        146, 59, 97, 250, 108, 230, 105, 98, 46, 96, 242, 159, 182, 121, 3, 254, 16, 8, 184, 188,
        153, 164, 26, 233, 233, 86, 40, 188, 100, 242, 241, 178, 12, 45, 126, 159, 81, 119, 163,
        194, 148, 212, 70, 34, 153,
    ];

    #[test]
    fn test_ecdsa_p256_public_key() {
        let mut computed = [0u8; 33];
        P256::public_key(&PRIVATE_KEY, &mut computed).unwrap();
        assert_eq!(computed, PUBLIC_KEY);
        let mut computed = [0u8; 33];
        assert_eq!(
            P256::public_key(&[0u8; 32], &mut computed),
            Err(Error::InvalidKey)
        );
    }

    #[test]
    fn test_ecdsa_p256_sign() {
        let mut computed = [0u8; 64];
        P256::sign(&PRIVATE_KEY, b"sample", &mut computed).unwrap();
        assert_eq!(computed, SIGNATURE_SAMPLE);
        let mut computed = [0u8; 64];
        P256::sign(&PRIVATE_KEY, b"test", &mut computed).unwrap();
        assert_eq!(computed, SIGNATURE_TEST);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ecdsa_p256_verify() {
        P256::verify(&PUBLIC_KEY, b"sample", &SIGNATURE_SAMPLE).unwrap();
        P256::verify(&PUBLIC_KEY, b"test", &SIGNATURE_TEST).unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ecdsa_p256_round_trip() {
        let mut rng = ChaCha20Rng::from(&[7u8; 96]);
        let mut private_key = [0u8; 32];
        let mut public_key = [0u8; 33];
        P256::generate_key_pair(&mut rng, &mut private_key, &mut public_key).unwrap();
        let mut signature = [0u8; 64];
        P256::sign(&private_key, b"round trip message", &mut signature).unwrap();
        P256::verify(&public_key, b"round trip message", &signature).unwrap();
        assert_eq!(
            P256::verify(&public_key, b"another message", &signature),
            Err(Error::Verification)
        );
    }

    #[test]
    fn test_ecdsa_p256_compress_public_key() {
        let mut computed = [0u8; 33];
        P256::compress_public_key(&PUBLIC_KEY_UNCOMPRESSED, &mut computed).unwrap();
        assert_eq!(computed, PUBLIC_KEY);
        let mut uncompressed = PUBLIC_KEY_UNCOMPRESSED;
        uncompressed[64] ^= 1;
        assert_eq!(
            P256::compress_public_key(&uncompressed, &mut computed),
            Err(Error::InvalidKey)
        );
    }

    #[test]
    fn test_ecdsa_p256_decompress_public_key() {
        let mut computed = [0u8; 65];
        P256::decompress_public_key(&PUBLIC_KEY, &mut computed).unwrap();
        assert_eq!(computed, PUBLIC_KEY_UNCOMPRESSED);
        assert_eq!(
            P256::decompress_public_key(&[0u8; 33], &mut computed),
            Err(Error::InvalidKey)
        );
    }
}
