use crate::{
    Error,
    elliptic_curves::P256 as P256Curve,
    key_exchange::Ecdh,
    traits::{CryptoRng, KeyExchange, Sealed},
};
#[cfg(feature = "hazmat")]
use {
    crate::{
        elliptic_curves::{FieldP256With, ScalarP256, Weierstrass},
        traits::FieldArithmetic,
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
        Ecdh::<P256Curve>::generate_key_pair(rng, private_key, public_key)?;
        Ok(())
    }

    pub fn public_key(private_key: &[u8; 32], public_key: &mut [u8; 33]) -> Result<(), Error> {
        Ecdh::<P256Curve>::public_key(private_key, public_key)
    }

    pub fn key_exchange(
        private_key: &[u8; 32],
        public_key: &[u8; 33],
        shared_secret: &mut [u8; 32],
    ) -> Result<(), Error> {
        Ecdh::<P256Curve>::key_exchange(private_key, public_key, shared_secret)?;
        Ok(())
    }
}

impl KeyExchange for P256 {
    const ID: u16 = 0x0402;

    type PrivateKey = [u8; 32];
    type PublicKey = [u8; 33];
    type SharedSecret = [u8; 32];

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
pub struct P256With<A>(PhantomData<A>);

#[cfg(feature = "hazmat")]
impl<A> P256With<A>
where
    A: FieldArithmetic<Bytes = [u8; 32]>,
{
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 32],
        public_key: &mut [u8; 33],
    ) -> Result<(), Error> {
        Ecdh::<Weierstrass<FieldP256With<A>, ScalarP256>>::generate_key_pair(
            rng,
            private_key,
            public_key,
        )?;
        Ok(())
    }

    pub fn public_key(private_key: &[u8; 32], public_key: &mut [u8; 33]) -> Result<(), Error> {
        Ecdh::<Weierstrass<FieldP256With<A>, ScalarP256>>::public_key(private_key, public_key)
    }

    pub fn key_exchange(
        private_key: &[u8; 32],
        public_key: &[u8; 33],
        shared_secret: &mut [u8; 32],
    ) -> Result<(), Error> {
        Ecdh::<Weierstrass<FieldP256With<A>, ScalarP256>>::key_exchange(
            private_key,
            public_key,
            shared_secret,
        )?;
        Ok(())
    }
}

#[cfg(feature = "hazmat")]
impl<A> KeyExchange for P256With<A>
where
    A: FieldArithmetic<Bytes = [u8; 32]>,
{
    const ID: u16 = 0x0402;

    type PrivateKey = [u8; 32];
    type PublicKey = [u8; 33];
    type SharedSecret = [u8; 32];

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

impl Sealed for P256 {}

#[cfg(feature = "hazmat")]
impl<A> Sealed for P256With<A> where A: FieldArithmetic<Bytes = [u8; 32]> {}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{Error, csprngs::ChaCha20Rng},
        hex_literal::hex,
    };

    const ALICE_PRIVATE_KEY: [u8; 32] = [
        1, 8, 15, 22, 29, 36, 43, 50, 57, 64, 71, 78, 85, 92, 99, 106, 113, 120, 127, 134, 141,
        148, 155, 162, 169, 176, 183, 190, 197, 204, 211, 218,
    ];
    const ALICE_PUBLIC_KEY: [u8; 33] = [
        2, 235, 114, 223, 141, 151, 113, 101, 222, 128, 73, 149, 50, 162, 104, 83, 12, 214, 7, 119,
        93, 22, 14, 187, 88, 136, 50, 255, 81, 134, 151, 101, 97,
    ];
    const BOB_PRIVATE_KEY: [u8; 32] = [
        5, 18, 31, 44, 57, 70, 83, 96, 109, 122, 135, 148, 161, 174, 187, 200, 213, 226, 239, 252,
        9, 22, 35, 48, 61, 74, 87, 100, 113, 126, 139, 152,
    ];
    const BOB_PUBLIC_KEY: [u8; 33] = [
        2, 43, 63, 184, 25, 80, 184, 115, 27, 22, 252, 116, 136, 38, 89, 32, 81, 14, 136, 57, 81,
        40, 1, 55, 65, 241, 129, 217, 2, 124, 83, 221, 41,
    ];
    const SHARED_SECRET: [u8; 32] = [
        228, 122, 107, 150, 107, 142, 228, 107, 239, 63, 42, 58, 52, 184, 116, 232, 210, 108, 120,
        6, 150, 12, 239, 78, 38, 20, 118, 28, 80, 242, 37, 238,
    ];

    #[test]
    fn test_ecdh_p256_public_key() {
        let mut computed = [0u8; 33];
        P256::public_key(&ALICE_PRIVATE_KEY, &mut computed).unwrap();
        assert_eq!(computed, ALICE_PUBLIC_KEY);
        let mut computed = [0u8; 33];
        P256::public_key(&BOB_PRIVATE_KEY, &mut computed).unwrap();
        assert_eq!(computed, BOB_PUBLIC_KEY);
    }

    #[test]
    fn test_ecdh_p256_key_exchange() {
        let mut alice = [0u8; 32];
        P256::key_exchange(&ALICE_PRIVATE_KEY, &BOB_PUBLIC_KEY, &mut alice).unwrap();
        let mut bob = [0u8; 32];
        P256::key_exchange(&BOB_PRIVATE_KEY, &ALICE_PUBLIC_KEY, &mut bob).unwrap();
        assert_eq!(alice.as_ref(), &SHARED_SECRET);
        assert_eq!(bob.as_ref(), &SHARED_SECRET);
    }

    #[test]
    fn test_ecdh_p256_generate_key_pair() {
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        let mut private_key = [0u8; 32];
        let mut public_key = [0u8; 33];
        P256::generate_key_pair(&mut rng, &mut private_key, &mut public_key).unwrap();
        let mut computed = [0u8; 33];
        P256::public_key(&private_key, &mut computed).unwrap();
        assert_eq!(computed, public_key);
    }

    #[test]
    fn test_ecdh_p256_rejects_zero_private_key() {
        let mut computed = [0u8; 33];
        assert_eq!(
            P256::public_key(&[0u8; 32], &mut computed),
            Err(Error::InvalidKey)
        );
    }

    #[test]
    fn test_ecdh_p256_rejects_non_canonical_public_key() {
        let mut computed = [0u8; 32];
        assert_eq!(
            P256::key_exchange(
                &ALICE_PRIVATE_KEY,
                &hex!("02ffffffff00000001000000000000000000000001000000000000000000000004"),
                &mut computed
            ),
            Err(Error::InvalidKey)
        );
    }
}
