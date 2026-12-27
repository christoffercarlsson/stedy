use crate::{
    Error,
    elliptic_curves::P384 as P384Curve,
    key_exchange::Ecdh,
    traits::{CryptoRng, KeyExchange, Sealed},
};
#[cfg(feature = "hazmat")]
use {
    crate::elliptic_curves::{FieldArithmetic, FieldP384With, ScalarP384, Weierstrass},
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

    const ALICE_PRIVATE_KEY: [u8; 48] = hex!(
        "01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3da
        e1e8eff6fd040b121920272e353c434a"
    );
    const ALICE_PUBLIC_KEY: [u8; 49] = hex!(
        "039f1b6b6437d15b53b0048725edfaaafdd4094f34aed8012fc8d4100d4eb1b7
        d8b0458ae7627617ff36e604b42d844e9a"
    );
    const BOB_PRIVATE_KEY: [u8; 48] = hex!(
        "05121f2c394653606d7a8794a1aebbc8d5e2effc091623303d4a5764717e8b98
        a5b2bfccd9e6f3000d1a2734414e5b68"
    );
    const BOB_PUBLIC_KEY: [u8; 49] = hex!(
        "033bc7c4a974e0ef7c5195b395f124442d4e56ac8b4d92844cfcb9c948223b32
        1aaba6aabacf34964cd466e8386859a700"
    );
    const SHARED_SECRET: [u8; 48] = hex!(
        "b2df33983ccfbc5a91fa6965cbfb25db61746f295101a06c9e93e1e7ac18304d
        cedee0fab6d972079682229d3ad2aa4a"
    );

    const BASE_POINT: [u8; 49] = hex!(
        "03aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"
    );
    const BASE_POINT_UNCOMPRESSED: [u8; 97] = hex!(
        "04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"
    );
    const ALICE_PUBLIC_KEY_UNCOMPRESSED: [u8; 97] = hex!(
        "049f1b6b6437d15b53b0048725edfaaafdd4094f34aed8012fc8d4100d4eb1b7d8b0458ae7627617ff36e604b42d844e9a5a4cdbb3c78382fdee8ef78ec10acad4a60b835a3eff5c90366017fcdc6dcdcfb3b04aa101e3e0735af2845e9e70a96d"
    );
    const BOB_PUBLIC_KEY_UNCOMPRESSED: [u8; 97] = hex!(
        "043bc7c4a974e0ef7c5195b395f124442d4e56ac8b4d92844cfcb9c948223b321aaba6aabacf34964cd466e8386859a70080d0720aa73e9fa16b2dc962227231a771fd8040a74058e27270f6ca933a1e2607f4a723fb8860d227689602c96a27bd"
    );

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ecdh_p384_public_key() {
        let mut computed = [0u8; 49];
        P384::public_key(&ALICE_PRIVATE_KEY, &mut computed).unwrap();
        assert_eq!(computed, ALICE_PUBLIC_KEY);
        let mut computed = [0u8; 49];
        P384::public_key(&BOB_PRIVATE_KEY, &mut computed).unwrap();
        assert_eq!(computed, BOB_PUBLIC_KEY);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ecdh_p384_key_exchange() {
        let mut alice = [0u8; 48];
        P384::key_exchange(&ALICE_PRIVATE_KEY, &BOB_PUBLIC_KEY, &mut alice).unwrap();
        let mut bob = [0u8; 48];
        P384::key_exchange(&BOB_PRIVATE_KEY, &ALICE_PUBLIC_KEY, &mut bob).unwrap();
        assert_eq!(alice, SHARED_SECRET);
        assert_eq!(bob, SHARED_SECRET);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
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

    #[test]
    fn test_ecdh_p384_compress_public_key() {
        let mut computed = [0u8; 49];
        P384::compress_public_key(&BASE_POINT_UNCOMPRESSED, &mut computed).unwrap();
        assert_eq!(computed, BASE_POINT);
        let mut computed = [0u8; 49];
        P384::compress_public_key(&ALICE_PUBLIC_KEY_UNCOMPRESSED, &mut computed).unwrap();
        assert_eq!(computed, ALICE_PUBLIC_KEY);
        let mut computed = [0u8; 49];
        P384::compress_public_key(&BOB_PUBLIC_KEY_UNCOMPRESSED, &mut computed).unwrap();
        assert_eq!(computed, BOB_PUBLIC_KEY);
    }

    #[test]
    fn test_ecdh_p384_decompress_public_key() {
        let mut computed = [0u8; 97];
        P384::decompress_public_key(&BASE_POINT, &mut computed).unwrap();
        assert_eq!(computed, BASE_POINT_UNCOMPRESSED);
        let mut computed = [0u8; 97];
        P384::decompress_public_key(&ALICE_PUBLIC_KEY, &mut computed).unwrap();
        assert_eq!(computed, ALICE_PUBLIC_KEY_UNCOMPRESSED);
        let mut computed = [0u8; 97];
        P384::decompress_public_key(&BOB_PUBLIC_KEY, &mut computed).unwrap();
        assert_eq!(computed, BOB_PUBLIC_KEY_UNCOMPRESSED);
    }

    #[test]
    fn test_ecdh_p384_rejects_uncompressed_point_not_on_curve() {
        let mut uncompressed = [0u8; 97];
        uncompressed[0] = 4;
        uncompressed[96] = 1;
        let mut computed = [0u8; 49];
        assert_eq!(
            P384::compress_public_key(&uncompressed, &mut computed),
            Err(Error::InvalidKey)
        );
        let mut uncompressed = BASE_POINT_UNCOMPRESSED;
        uncompressed[96] ^= 1;
        assert_eq!(
            P384::compress_public_key(&uncompressed, &mut computed),
            Err(Error::InvalidKey)
        );
        let mut uncompressed = BASE_POINT_UNCOMPRESSED;
        uncompressed[48] ^= 1;
        assert_eq!(
            P384::compress_public_key(&uncompressed, &mut computed),
            Err(Error::InvalidKey)
        );
        assert_eq!(
            P384::compress_public_key(&[0u8; 97], &mut computed),
            Err(Error::InvalidKey)
        );
    }

    #[test]
    fn test_ecdh_p384_rejects_uncompressed_invalid_prefix() {
        for prefix in hex!("00010203050607ff") {
            let mut uncompressed = BASE_POINT_UNCOMPRESSED;
            uncompressed[0] = prefix;
            let mut computed = [0u8; 49];
            assert_eq!(
                P384::compress_public_key(&uncompressed, &mut computed),
                Err(Error::InvalidKey)
            );
        }
    }

    #[test]
    fn test_ecdh_p384_rejects_uncompressed_non_canonical_coordinate() {
        let mut computed = [0u8; 49];
        P384::compress_public_key(
            &hex!(
                "04000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000c306610fb0ae5a159cf45c06069f22a6c5eb3641c602d42dea2c4b4f75550793406d80d2b91ad54f9048bd487af1ade1"
            ),
            &mut computed,
        )
        .unwrap();
        assert_eq!(
            P384::compress_public_key(
                &hex!(
                    "04fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffc306610fb0ae5a159cf45c06069f22a6c5eb3641c602d42dea2c4b4f75550793406d80d2b91ad54f9048bd487af1ade1"
                ),
                &mut computed
            ),
            Err(Error::InvalidKey)
        );
        P384::compress_public_key(
            &hex!(
                "042261b2bf605c22f2f3aef6338719b2c486388ad5240719a5257315969ef01ba27f0a104c89704773a81fdabee6ab5c78000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001"
            ),
            &mut computed,
        )
        .unwrap();
        assert_eq!(
            P384::compress_public_key(
                &hex!(
                    "042261b2bf605c22f2f3aef6338719b2c486388ad5240719a5257315969ef01ba27f0a104c89704773a81fdabee6ab5c78fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff000000000000000100000000"
                ),
                &mut computed
            ),
            Err(Error::InvalidKey)
        );
    }

    #[test]
    fn test_ecdh_p384_rejects_invalid_compressed_public_key() {
        let mut computed = [0u8; 97];
        assert_eq!(
            P384::decompress_public_key(
                &hex!(
                    "02fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff000000000000000100000001"
                ),
                &mut computed
            ),
            Err(Error::InvalidKey)
        );
        let mut public_key = BASE_POINT;
        public_key[0] = 4;
        assert_eq!(
            P384::decompress_public_key(&public_key, &mut computed),
            Err(Error::InvalidKey)
        );
        assert_eq!(
            P384::decompress_public_key(&[0u8; 49], &mut computed),
            Err(Error::InvalidKey)
        );
    }
}
