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
        hex_literal::hex,
    };

    const PRIVATE_KEY: [u8; 66] = hex!(
        "00fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75
        caa896eb32f1f47c70855836a6d16fcc1466f6d8fbec67db89ec0c08b0e996b8
        3538"
    );
    const PUBLIC_KEY: [u8; 67] = hex!(
        "0301894550d0785932e00eaa23b694f213f8c3121f86dc97a04e5a7167db4e5b
        cd371123d46e45db6b5d5370a7f20fb633155d38ffa16d2bd761dcac474b9a2f
        5023a4"
    );
    const SIGNATURE_SAMPLE: [u8; 132] = hex!(
        "00c328fafcbd79dd77850370c46325d987cb525569fb63c5d3bc53950e6d4c5f
        174e25a1ee9017b5d450606add152b534931d7d4e8455cc91f9b15bf05ec36e3
        77fa00617cce7cf5064806c467f678d3b4080d6f1cc50af26ca209417308281b
        68af282623eaa63e5b5c0723d8b8c37ff0777b1a20f8ccb1dccc43997f1ee0e4
        4da4a67a"
    );
    const SIGNATURE_TEST: [u8; 132] = hex!(
        "013e99020abf5cee7525d16b69b229652ab6bdf2affcaef38773b4b7d08725f1
        0cdb93482fdcc54edcee91eca4166b2a7c6265ef0ce2bd7051b7cef945babd47
        ee6d01fbd0013c674aa79cb39849527916ce301c66ea7ce8b80682786ad60f98
        f7e78a19ca69eff5c57400e3b3a0ad66ce0978214d13baf4e9ac60752f7b155e
        2de4dce3"
    );

    const PUBLIC_KEY_UNCOMPRESSED: [u8; 133] = hex!(
        "0401894550d0785932e00eaa23b694f213f8c3121f86dc97a04e5a7167db4e5b
        cd371123d46e45db6b5d5370a7f20fb633155d38ffa16d2bd761dcac474b9a2f
        5023a400493101c962cd4d2fddf782285e64584139c2f91b47f87ff82354d663
        0f746a28a0db25741b5b34a828008b22acc23f924faafbd4d33f81ea66956dfe
        aa2bfdfcf5"
    );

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
