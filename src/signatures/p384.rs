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
        hex_literal::hex,
    };

    const PRIVATE_KEY: [u8; 48] = hex!(
        "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d8
        96d5724e4c70a825f872c9ea60d2edf5"
    );
    const PUBLIC_KEY: [u8; 49] = hex!(
        "02ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c
        64def8f0ea9055866064a254515480bc13"
    );
    const SIGNATURE_SAMPLE: [u8; 96] = hex!(
        "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c
        81a648152e44acf96e36dd1e80fabe4699ef4aeb15f178cea1fe40db2603138f
        130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8"
    );
    const SIGNATURE_TEST: [u8; 96] = hex!(
        "8203b63d3c853e8d77227fb377bcf7b7b772e97892a80f36ab775d509d7a5feb
        0542a7f0812998da8f1dd3ca3cf023dbddd0760448d42d8a43af45af836fce4d
        e8be06b485e9b61b827c2f13173923e06a739f040649a667bf3b828246baa5a5"
    );

    const PUBLIC_KEY_UNCOMPRESSED: [u8; 97] = hex!(
        "04ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c
        64def8f0ea9055866064a254515480bc138015d9b72d7d57244ea8ef9ac0c621
        896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd25332647
        20"
    );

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
