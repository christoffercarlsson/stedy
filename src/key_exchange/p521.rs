use crate::{
    Error,
    elliptic_curves::P521 as P521Curve,
    key_exchange::Ecdh,
    traits::{CryptoRng, KeyExchange, Sealed},
};
#[cfg(feature = "hazmat")]
use {
    crate::elliptic_curves::{FieldArithmetic, FieldP521With, ScalarP521, Weierstrass},
    core::marker::PhantomData,
};

pub struct P521;

impl P521 {
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 66],
        public_key: &mut [u8; 67],
    ) -> Result<(), Error> {
        Ecdh::<P521Curve>::generate_key_pair(rng, private_key, public_key)?;
        Ok(())
    }

    pub fn public_key(private_key: &[u8; 66], public_key: &mut [u8; 67]) -> Result<(), Error> {
        Ecdh::<P521Curve>::public_key(private_key, public_key)
    }

    pub fn key_exchange(
        private_key: &[u8; 66],
        public_key: &[u8; 67],
        shared_secret: &mut [u8; 66],
    ) -> Result<(), Error> {
        Ecdh::<P521Curve>::key_exchange(private_key, public_key, shared_secret)?;
        Ok(())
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

impl KeyExchange for P521 {
    const ID: u16 = 0x0404;

    type PrivateKey = [u8; 66];
    type PublicKey = [u8; 67];
    type SharedSecret = [u8; 66];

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
pub struct P521With<A>(PhantomData<A>);

#[cfg(feature = "hazmat")]
impl<A> P521With<A>
where
    A: FieldArithmetic<Bytes = [u8; 66]>,
{
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 66],
        public_key: &mut [u8; 67],
    ) -> Result<(), Error> {
        Ecdh::<Weierstrass<FieldP521With<A>, ScalarP521>>::generate_key_pair(
            rng,
            private_key,
            public_key,
        )?;
        Ok(())
    }

    pub fn public_key(private_key: &[u8; 66], public_key: &mut [u8; 67]) -> Result<(), Error> {
        Ecdh::<Weierstrass<FieldP521With<A>, ScalarP521>>::public_key(private_key, public_key)
    }

    pub fn key_exchange(
        private_key: &[u8; 66],
        public_key: &[u8; 67],
        shared_secret: &mut [u8; 66],
    ) -> Result<(), Error> {
        Ecdh::<Weierstrass<FieldP521With<A>, ScalarP521>>::key_exchange(
            private_key,
            public_key,
            shared_secret,
        )?;
        Ok(())
    }
}

#[cfg(feature = "hazmat")]
impl<A> KeyExchange for P521With<A>
where
    A: FieldArithmetic<Bytes = [u8; 66]>,
{
    const ID: u16 = 0x0404;

    type PrivateKey = [u8; 66];
    type PublicKey = [u8; 67];
    type SharedSecret = [u8; 66];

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

impl Sealed for P521 {}

#[cfg(feature = "hazmat")]
impl<A> Sealed for P521With<A> where A: FieldArithmetic<Bytes = [u8; 66]> {}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{Error, csprngs::ChaCha20Rng},
        hex_literal::hex,
    };

    const ALICE_PRIVATE_KEY: [u8; 66] = hex!(
        "01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3da
        e1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3ba
        c1c8"
    );
    const ALICE_PUBLIC_KEY: [u8; 67] = hex!(
        "0301a336ec34e4abf6d778d3645a07c623a5091d1975461ddbe3d748eb5dee8b
        0d56e2fce456dec8c17e04dd1f4938b13a02b098205763c487697d6efd2f2acf
        6438e0"
    );
    const BOB_PRIVATE_KEY: [u8; 66] = hex!(
        "01121f2c394653606d7a8794a1aebbc8d5e2effc091623303d4a5764717e8b98
        a5be1cbfcadf74a0e043279c3ebc6d5529e218311645b0984e8d8024a2e108c7
        7d40"
    );
    const BOB_PUBLIC_KEY: [u8; 67] = hex!(
        "020062e95dac9da30f257a11a051773d14d2aabff2dbcb98cba604a596a1d81f
        99123e0f648d542f20f62742e513c78f1a3e4e87bea7c6f04c7dd23147549167
        3e6fde"
    );
    const SHARED_SECRET: [u8; 66] = hex!(
        "00d890ccfee4a6eb079cb9d5580343c3e1ba84ae5a7e5adef186cee5ad7d711c
        307ca3d67e91ebbdf06c25bb239896c2833b73150bca396cdc4f487a6f9e7ee3
        bcc8"
    );

    const BASE_POINT: [u8; 67] = hex!(
        "0200c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66"
    );
    const BASE_POINT_UNCOMPRESSED: [u8; 133] = hex!(
        "0400c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650"
    );
    const ALICE_PUBLIC_KEY_UNCOMPRESSED: [u8; 133] = hex!(
        "0401a336ec34e4abf6d778d3645a07c623a5091d1975461ddbe3d748eb5dee8b0d56e2fce456dec8c17e04dd1f4938b13a02b098205763c487697d6efd2f2acf6438e001de976028e204cec94f537e87b47cb1c174ee0a16d4c9879e01666a65e6cfd875d539f2c177dc449e000ec354c90856edd347348b810770b6a792c7b616d47fd6fb"
    );
    const BOB_PUBLIC_KEY_UNCOMPRESSED: [u8; 133] = hex!(
        "040062e95dac9da30f257a11a051773d14d2aabff2dbcb98cba604a596a1d81f99123e0f648d542f20f62742e513c78f1a3e4e87bea7c6f04c7dd231475491673e6fde00cdc2f7d5adc2cac69f26f10a4bf8378a32a515a603a76225fd4b0f32c6db415af2b068bf519daf5bae3695b21910920025e6e1ba3b4c59a937a8365e66a3c08076"
    );

    #[test]
    fn test_ecdh_p521_public_key() {
        let mut computed = [0u8; 67];
        P521::public_key(&ALICE_PRIVATE_KEY, &mut computed).unwrap();
        assert_eq!(computed, ALICE_PUBLIC_KEY);
        let mut computed = [0u8; 67];
        P521::public_key(&BOB_PRIVATE_KEY, &mut computed).unwrap();
        assert_eq!(computed, BOB_PUBLIC_KEY);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ecdh_p521_key_exchange() {
        let mut alice = [0u8; 66];
        P521::key_exchange(&ALICE_PRIVATE_KEY, &BOB_PUBLIC_KEY, &mut alice).unwrap();
        let mut bob = [0u8; 66];
        P521::key_exchange(&BOB_PRIVATE_KEY, &ALICE_PUBLIC_KEY, &mut bob).unwrap();
        assert_eq!(alice, SHARED_SECRET);
        assert_eq!(bob, SHARED_SECRET);
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ecdh_p521_generate_key_pair() {
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        let mut private_key = [0u8; 66];
        let mut public_key = [0u8; 67];
        P521::generate_key_pair(&mut rng, &mut private_key, &mut public_key).unwrap();
        let mut computed = [0u8; 67];
        P521::public_key(&private_key, &mut computed).unwrap();
        assert_eq!(computed, public_key);
    }

    #[test]
    fn test_ecdh_p521_rejects_zero_private_key() {
        let mut computed = [0u8; 67];
        assert_eq!(
            P521::public_key(&[0u8; 66], &mut computed),
            Err(Error::InvalidKey)
        );
    }

    #[test]
    fn test_ecdh_p521_rejects_non_canonical_public_key() {
        let mut computed = [0u8; 66];
        assert_eq!(
            P521::key_exchange(
                &ALICE_PRIVATE_KEY,
                &hex!(
                    "02020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
                ),
                &mut computed
            ),
            Err(Error::InvalidKey)
        );
    }

    #[test]
    fn test_ecdh_p521_compress_public_key() {
        let mut computed = [0u8; 67];
        P521::compress_public_key(&BASE_POINT_UNCOMPRESSED, &mut computed).unwrap();
        assert_eq!(computed, BASE_POINT);
        let mut computed = [0u8; 67];
        P521::compress_public_key(&ALICE_PUBLIC_KEY_UNCOMPRESSED, &mut computed).unwrap();
        assert_eq!(computed, ALICE_PUBLIC_KEY);
        let mut computed = [0u8; 67];
        P521::compress_public_key(&BOB_PUBLIC_KEY_UNCOMPRESSED, &mut computed).unwrap();
        assert_eq!(computed, BOB_PUBLIC_KEY);
    }

    #[test]
    fn test_ecdh_p521_decompress_public_key() {
        let mut computed = [0u8; 133];
        P521::decompress_public_key(&BASE_POINT, &mut computed).unwrap();
        assert_eq!(computed, BASE_POINT_UNCOMPRESSED);
        let mut computed = [0u8; 133];
        P521::decompress_public_key(&ALICE_PUBLIC_KEY, &mut computed).unwrap();
        assert_eq!(computed, ALICE_PUBLIC_KEY_UNCOMPRESSED);
        let mut computed = [0u8; 133];
        P521::decompress_public_key(&BOB_PUBLIC_KEY, &mut computed).unwrap();
        assert_eq!(computed, BOB_PUBLIC_KEY_UNCOMPRESSED);
    }

    #[test]
    fn test_ecdh_p521_rejects_uncompressed_point_not_on_curve() {
        let mut uncompressed = [0u8; 133];
        uncompressed[0] = 4;
        uncompressed[132] = 1;
        let mut computed = [0u8; 67];
        assert_eq!(
            P521::compress_public_key(&uncompressed, &mut computed),
            Err(Error::InvalidKey)
        );
        let mut uncompressed = BASE_POINT_UNCOMPRESSED;
        uncompressed[132] ^= 1;
        assert_eq!(
            P521::compress_public_key(&uncompressed, &mut computed),
            Err(Error::InvalidKey)
        );
        let mut uncompressed = BASE_POINT_UNCOMPRESSED;
        uncompressed[66] ^= 1;
        assert_eq!(
            P521::compress_public_key(&uncompressed, &mut computed),
            Err(Error::InvalidKey)
        );
        assert_eq!(
            P521::compress_public_key(&[0u8; 133], &mut computed),
            Err(Error::InvalidKey)
        );
    }

    #[test]
    fn test_ecdh_p521_rejects_uncompressed_invalid_prefix() {
        for prefix in hex!("00010203050607ff") {
            let mut uncompressed = BASE_POINT_UNCOMPRESSED;
            uncompressed[0] = prefix;
            let mut computed = [0u8; 67];
            assert_eq!(
                P521::compress_public_key(&uncompressed, &mut computed),
                Err(Error::InvalidKey)
            );
        }
    }

    #[test]
    fn test_ecdh_p521_rejects_uncompressed_non_canonical_coordinate() {
        let mut computed = [0u8; 67];
        P521::compress_public_key(
            &hex!(
                "04000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000012df13601594a883ef2d935e44bb90bf4d6619b74e52af7552f97769011c0719eb439cfab2a88d40fe59a2bed1f43557169a2d0a2ccd280c607b92bbf51ffe0b078"
            ),
            &mut computed,
        )
        .unwrap();
        assert_eq!(
            P521::compress_public_key(
                &hex!(
                    "0401ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff012df13601594a883ef2d935e44bb90bf4d6619b74e52af7552f97769011c0719eb439cfab2a88d40fe59a2bed1f43557169a2d0a2ccd280c607b92bbf51ffe0b078"
                ),
                &mut computed
            ),
            Err(Error::InvalidKey)
        );
        P521::compress_public_key(
            &hex!(
                "0400d9cb7a32dab342f863edb340f3ea61ddf833e755ce66bb1a918a42714ba05bcdf4ff10994f616a9d80cd0b48b326e3a8a2a8f5634d824875b6e71fb7cddd7b5018000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001"
            ),
            &mut computed,
        )
        .unwrap();
        assert_eq!(
            P521::compress_public_key(
                &hex!(
                    "0400d9cb7a32dab342f863edb340f3ea61ddf833e755ce66bb1a918a42714ba05bcdf4ff10994f616a9d80cd0b48b326e3a8a2a8f5634d824875b6e71fb7cddd7b5018020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
                ),
                &mut computed
            ),
            Err(Error::InvalidKey)
        );
    }

    #[test]
    fn test_ecdh_p521_rejects_invalid_compressed_public_key() {
        let mut computed = [0u8; 133];
        assert_eq!(
            P521::decompress_public_key(
                &hex!(
                    "02020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
                ),
                &mut computed
            ),
            Err(Error::InvalidKey)
        );
        let mut public_key = BASE_POINT;
        public_key[0] = 4;
        assert_eq!(
            P521::decompress_public_key(&public_key, &mut computed),
            Err(Error::InvalidKey)
        );
        assert_eq!(
            P521::decompress_public_key(&[0u8; 67], &mut computed),
            Err(Error::InvalidKey)
        );
    }
}
