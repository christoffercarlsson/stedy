use crate::{
    Error,
    elliptic_curves::P384 as P384Curve,
    key_exchange::Ecdh,
    traits::{CryptoRng, KeyExchange, Sealed},
};
#[cfg(feature = "hazmat")]
use {
    crate::{
        elliptic_curves::{FieldP384With, ScalarP384, Weierstrass},
        traits::FieldArithmetic,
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
        Ecdh::<P384Curve>::generate_key_pair(rng, private_key, public_key)?;
        Ok(())
    }

    pub fn public_key(private_key: &[u8; 48], public_key: &mut [u8; 49]) -> Result<(), Error> {
        Ecdh::<P384Curve>::public_key(private_key, public_key)
    }

    pub fn key_exchange(
        private_key: &[u8; 48],
        public_key: &[u8; 49],
        shared_secret: &mut [u8; 48],
    ) -> Result<(), Error> {
        Ecdh::<P384Curve>::key_exchange(private_key, public_key, shared_secret)?;
        Ok(())
    }
}

impl KeyExchange for P384 {
    const ID: u16 = 0x0403;

    type PrivateKey = [u8; 48];
    type PublicKey = [u8; 49];
    type SharedSecret = [u8; 48];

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

    fn key_exchange(
        private_key: &Self::PrivateKey,
        public_key: &Self::PublicKey,
        shared_secret: &mut Self::SharedSecret,
    ) -> Result<(), Error> {
        Self::key_exchange(private_key, public_key, shared_secret)
    }
}

#[cfg(feature = "hazmat")]
pub struct P384With<A>(PhantomData<A>);

#[cfg(feature = "hazmat")]
impl<A> P384With<A>
where
    A: FieldArithmetic<Bytes = [u8; 48]>,
{
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 48],
        public_key: &mut [u8; 49],
    ) -> Result<(), Error> {
        Ecdh::<Weierstrass<FieldP384With<A>, ScalarP384>>::generate_key_pair(
            rng,
            private_key,
            public_key,
        )?;
        Ok(())
    }

    pub fn public_key(private_key: &[u8; 48], public_key: &mut [u8; 49]) -> Result<(), Error> {
        Ecdh::<Weierstrass<FieldP384With<A>, ScalarP384>>::public_key(private_key, public_key)
    }

    pub fn key_exchange(
        private_key: &[u8; 48],
        public_key: &[u8; 49],
        shared_secret: &mut [u8; 48],
    ) -> Result<(), Error> {
        Ecdh::<Weierstrass<FieldP384With<A>, ScalarP384>>::key_exchange(
            private_key,
            public_key,
            shared_secret,
        )?;
        Ok(())
    }
}

#[cfg(feature = "hazmat")]
impl<A> KeyExchange for P384With<A>
where
    A: FieldArithmetic<Bytes = [u8; 48]>,
{
    const ID: u16 = 0x0403;

    type PrivateKey = [u8; 48];
    type PublicKey = [u8; 49];
    type SharedSecret = [u8; 48];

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

    fn key_exchange(
        private_key: &Self::PrivateKey,
        public_key: &Self::PublicKey,
        shared_secret: &mut Self::SharedSecret,
    ) -> Result<(), Error> {
        Self::key_exchange(private_key, public_key, shared_secret)
    }
}

impl Sealed for P384 {}

#[cfg(feature = "hazmat")]
impl<A> Sealed for P384With<A> where A: FieldArithmetic<Bytes = [u8; 48]> {}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{Error, csprngs::ChaCha20Rng},
        hex_literal::hex,
    };

    const ALICE_PRIVATE_KEY: [u8; 48] = [
        1, 8, 15, 22, 29, 36, 43, 50, 57, 64, 71, 78, 85, 92, 99, 106, 113, 120, 127, 134, 141,
        148, 155, 162, 169, 176, 183, 190, 197, 204, 211, 218, 225, 232, 239, 246, 253, 4, 11, 18,
        25, 32, 39, 46, 53, 60, 67, 74,
    ];
    const ALICE_PUBLIC_KEY: [u8; 49] = [
        3, 159, 27, 107, 100, 55, 209, 91, 83, 176, 4, 135, 37, 237, 250, 170, 253, 212, 9, 79, 52,
        174, 216, 1, 47, 200, 212, 16, 13, 78, 177, 183, 216, 176, 69, 138, 231, 98, 118, 23, 255,
        54, 230, 4, 180, 45, 132, 78, 154,
    ];
    const BOB_PRIVATE_KEY: [u8; 48] = [
        5, 18, 31, 44, 57, 70, 83, 96, 109, 122, 135, 148, 161, 174, 187, 200, 213, 226, 239, 252,
        9, 22, 35, 48, 61, 74, 87, 100, 113, 126, 139, 152, 165, 178, 191, 204, 217, 230, 243, 0,
        13, 26, 39, 52, 65, 78, 91, 104,
    ];
    const BOB_PUBLIC_KEY: [u8; 49] = [
        3, 59, 199, 196, 169, 116, 224, 239, 124, 81, 149, 179, 149, 241, 36, 68, 45, 78, 86, 172,
        139, 77, 146, 132, 76, 252, 185, 201, 72, 34, 59, 50, 26, 171, 166, 170, 186, 207, 52, 150,
        76, 212, 102, 232, 56, 104, 89, 167, 0,
    ];
    const SHARED_SECRET: [u8; 48] = [
        178, 223, 51, 152, 60, 207, 188, 90, 145, 250, 105, 101, 203, 251, 37, 219, 97, 116, 111,
        41, 81, 1, 160, 108, 158, 147, 225, 231, 172, 24, 48, 77, 206, 222, 224, 250, 182, 217,
        114, 7, 150, 130, 34, 157, 58, 210, 170, 74,
    ];

    #[test]
    fn test_ecdh_p384_public_key() {
        let mut computed = [0u8; 49];
        P384::public_key(&ALICE_PRIVATE_KEY, &mut computed).unwrap();
        assert_eq!(computed, ALICE_PUBLIC_KEY);
        let mut computed = [0u8; 49];
        P384::public_key(&BOB_PRIVATE_KEY, &mut computed).unwrap();
        assert_eq!(computed, BOB_PUBLIC_KEY);
    }

    #[test]
    fn test_ecdh_p384_key_exchange() {
        let mut alice = [0u8; 48];
        P384::key_exchange(&ALICE_PRIVATE_KEY, &BOB_PUBLIC_KEY, &mut alice).unwrap();
        let mut bob = [0u8; 48];
        P384::key_exchange(&BOB_PRIVATE_KEY, &ALICE_PUBLIC_KEY, &mut bob).unwrap();
        assert_eq!(alice.as_ref(), &SHARED_SECRET);
        assert_eq!(bob.as_ref(), &SHARED_SECRET);
    }

    #[test]
    fn test_ecdh_p384_generate_key_pair() {
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        let mut private_key = [0u8; 48];
        let mut public_key = [0u8; 49];
        P384::generate_key_pair(&mut rng, &mut private_key, &mut public_key).unwrap();
        let mut computed = [0u8; 49];
        P384::public_key(&private_key, &mut computed).unwrap();
        assert_eq!(computed, public_key);
    }

    #[test]
    fn test_ecdh_p384_rejects_zero_private_key() {
        let mut computed = [0u8; 49];
        assert_eq!(
            P384::public_key(&[0u8; 48], &mut computed),
            Err(Error::InvalidKey)
        );
    }

    #[test]
    fn test_ecdh_p384_rejects_non_canonical_public_key() {
        let mut computed = [0u8; 48];
        assert_eq!(
            P384::key_exchange(
                &ALICE_PRIVATE_KEY,
                &hex!(
                    "02fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff000000000000000100000001"
                ),
                &mut computed
            ),
            Err(Error::InvalidKey)
        );
    }
}
