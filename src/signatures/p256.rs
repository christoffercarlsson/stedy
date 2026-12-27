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
        hex_literal::hex,
    };

    const PRIVATE_KEY: [u8; 32] =
        hex!("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
    const PUBLIC_KEY: [u8; 33] = hex!(
        "0360fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29f
        b6"
    );
    const SIGNATURE_SAMPLE: [u8; 64] = hex!(
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716
        f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
    );
    const SIGNATURE_TEST: [u8; 64] = hex!(
        "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367
        019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083"
    );

    const PUBLIC_KEY_UNCOMPRESSED: [u8; 65] = hex!(
        "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29f
        b67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d44622
        99"
    );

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
