use crate::{
    Error,
    elliptic_curves::{Field448, Scalar448},
    hashes::Shake256Digest,
    signatures::{Eddsa, HashEddsa},
    traits::{CryptoRng, Sealed, SignatureScheme},
};
#[cfg(feature = "hazmat")]
use {
    crate::{
        elliptic_curves::{Field448With, FieldArithmetic},
        hashes::Hasher,
    },
    core::marker::PhantomData,
};

pub struct Ed448;

impl Ed448 {
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 114],
        public_key: &mut [u8; 57],
    ) -> Result<(), Error> {
        Eddsa::<Scalar448, Field448, Shake256Digest<114>, [u8; 114]>::generate_key_pair(
            rng,
            private_key,
            public_key,
        )?;
        Ok(())
    }

    pub fn key_pair(seed: &[u8; 57], private_key: &mut [u8; 114], public_key: &mut [u8; 57]) {
        Eddsa::<Scalar448, Field448, Shake256Digest<114>, [u8; 114]>::key_pair(
            seed,
            private_key,
            public_key,
        );
    }

    pub fn public_key(private_key: &[u8; 114], public_key: &mut [u8; 57]) {
        Eddsa::<Scalar448, Field448, Shake256Digest<114>, [u8; 114]>::public_key(
            private_key,
            public_key,
        );
    }

    pub fn sign(private_key: &[u8; 114], message: &[u8], signature: &mut [u8; 114]) {
        Eddsa::<Scalar448, Field448, Shake256Digest<114>, [u8; 114]>::sign(
            private_key,
            message,
            signature,
        );
    }

    pub fn verify(
        public_key: &[u8; 57],
        message: &[u8],
        signature: &[u8; 114],
    ) -> Result<(), Error> {
        Eddsa::<Scalar448, Field448, Shake256Digest<114>, [u8; 114]>::verify(
            public_key, message, signature,
        )
    }
}

impl SignatureScheme for Ed448 {
    const ID: u16 = 0x0608;

    type PrivateKey = [u8; 114];
    type PublicKey = [u8; 57];
    type Signature = [u8; 114];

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
        Self::public_key(private_key, public_key);
        Ok(())
    }

    fn sign(
        private_key: &Self::PrivateKey,
        message: &[u8],
        signature: &mut Self::Signature,
    ) -> Result<(), Error> {
        Self::sign(private_key, message, signature);
        Ok(())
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
pub struct Ed448With<A, H>(PhantomData<(A, H)>);

#[cfg(feature = "hazmat")]
impl<A, H> Ed448With<A, H>
where
    A: FieldArithmetic<Bytes = [u8; 56]>,
    H: Hasher<Output = [u8; 114]>,
{
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 114],
        public_key: &mut [u8; 57],
    ) -> Result<(), Error> {
        Eddsa::<Scalar448, Field448With<A>, H, [u8; 114]>::generate_key_pair(
            rng,
            private_key,
            public_key,
        )?;
        Ok(())
    }

    pub fn key_pair(seed: &[u8; 57], private_key: &mut [u8; 114], public_key: &mut [u8; 57]) {
        Eddsa::<Scalar448, Field448With<A>, H, [u8; 114]>::key_pair(seed, private_key, public_key);
    }

    pub fn public_key(private_key: &[u8; 114], public_key: &mut [u8; 57]) {
        Eddsa::<Scalar448, Field448With<A>, H, [u8; 114]>::public_key(private_key, public_key);
    }

    pub fn sign(private_key: &[u8; 114], message: &[u8], signature: &mut [u8; 114]) {
        Eddsa::<Scalar448, Field448With<A>, H, [u8; 114]>::sign(private_key, message, signature);
    }

    pub fn verify(
        public_key: &[u8; 57],
        message: &[u8],
        signature: &[u8; 114],
    ) -> Result<(), Error> {
        Eddsa::<Scalar448, Field448With<A>, H, [u8; 114]>::verify(public_key, message, signature)
    }
}

#[cfg(feature = "hazmat")]
impl<A> SignatureScheme for Ed448With<A, Shake256Digest<114>>
where
    A: FieldArithmetic<Bytes = [u8; 56]>,
{
    const ID: u16 = 0x0608;

    type PrivateKey = [u8; 114];
    type PublicKey = [u8; 57];
    type Signature = [u8; 114];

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
        Self::public_key(private_key, public_key);
        Ok(())
    }

    fn sign(
        private_key: &Self::PrivateKey,
        message: &[u8],
        signature: &mut Self::Signature,
    ) -> Result<(), Error> {
        Self::sign(private_key, message, signature);
        Ok(())
    }

    fn verify(
        public_key: &Self::PublicKey,
        message: &[u8],
        signature: &Self::Signature,
    ) -> Result<(), Error> {
        Self::verify(public_key, message, signature)
    }
}

pub struct Ed448ph(
    HashEddsa<Scalar448, Field448, Shake256Digest<114>, [u8; 114], Shake256Digest<64>>,
);

impl Ed448ph {
    #[must_use]
    pub fn new() -> Self {
        Self(HashEddsa::new())
    }

    pub fn update(&mut self, message: &[u8]) {
        self.0.update(message);
    }

    pub fn sign(
        &mut self,
        private_key: &[u8; 114],
        context: &[u8],
        signature: &mut [u8; 114],
    ) -> Result<(), Error> {
        self.0.sign(private_key, context, signature)
    }

    pub fn verify(
        &mut self,
        public_key: &[u8; 57],
        context: &[u8],
        signature: &[u8; 114],
    ) -> Result<(), Error> {
        self.0.verify(public_key, context, signature)
    }
}

impl Default for Ed448ph {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "hazmat")]
pub struct Ed448phWith<A, H, P>(HashEddsa<Scalar448, Field448With<A>, H, [u8; 114], P>)
where
    A: FieldArithmetic<Bytes = [u8; 56]>,
    H: Hasher<Output = [u8; 114]>,
    P: Hasher<Output = [u8; 64]>;

#[cfg(feature = "hazmat")]
impl<A, H, P> Ed448phWith<A, H, P>
where
    A: FieldArithmetic<Bytes = [u8; 56]>,
    H: Hasher<Output = [u8; 114]>,
    P: Hasher<Output = [u8; 64]>,
{
    #[must_use]
    pub fn new() -> Self {
        Self(HashEddsa::new())
    }

    pub fn update(&mut self, message: &[u8]) {
        self.0.update(message);
    }

    pub fn sign(
        &mut self,
        private_key: &[u8; 114],
        context: &[u8],
        signature: &mut [u8; 114],
    ) -> Result<(), Error> {
        self.0.sign(private_key, context, signature)
    }

    pub fn verify(
        &mut self,
        public_key: &[u8; 57],
        context: &[u8],
        signature: &[u8; 114],
    ) -> Result<(), Error> {
        self.0.verify(public_key, context, signature)
    }
}

#[cfg(feature = "hazmat")]
impl<A, H, P> Default for Ed448phWith<A, H, P>
where
    A: FieldArithmetic<Bytes = [u8; 56]>,
    H: Hasher<Output = [u8; 114]>,
    P: Hasher<Output = [u8; 64]>,
{
    fn default() -> Self {
        Self::new()
    }
}

impl Sealed for Ed448 {}

#[cfg(feature = "hazmat")]
impl<A> Sealed for Ed448With<A, Shake256Digest<114>> where A: FieldArithmetic<Bytes = [u8; 56]> {}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{Error, csprngs::ChaCha20Rng},
        hex_literal::hex,
    };

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ed448_generate_key_pair() {
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        let mut private_key = [0u8; 114];
        let mut public_key = [0u8; 57];
        Ed448::generate_key_pair(&mut rng, &mut private_key, &mut public_key).unwrap();
        assert_eq!(&private_key.as_ref()[57..], &public_key);
        let mut computed = [0u8; 57];
        Ed448::public_key(&private_key, &mut computed);
        assert_eq!(computed, public_key);
        let mut signature = [0u8; 114];
        Ed448::sign(&private_key, b"message", &mut signature);
        Ed448::verify(&public_key, b"message", &signature).unwrap();
    }

    // https://datatracker.ietf.org/doc/html/rfc8032#section-7.4

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ed448_tc1() {
        let seed = hex!(
            "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b"
        );
        let public_key_ref = hex!(
            "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180"
        );
        let message = [];
        let signature_ref = hex!(
            "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600"
        );
        let mut private_key = [0u8; 114];
        let mut public_key = [0u8; 57];
        Ed448::key_pair(&seed, &mut private_key, &mut public_key);
        assert_eq!(public_key, public_key_ref);
        let mut computed = [0u8; 57];
        Ed448::public_key(&private_key, &mut computed);
        assert_eq!(computed, public_key_ref);
        let mut signature = [0u8; 114];
        Ed448::sign(&private_key, &message, &mut signature);
        assert_eq!(signature, signature_ref);
        Ed448::verify(&public_key, &message, &signature).unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ed448_tc2() {
        let seed = hex!(
            "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e"
        );
        let public_key_ref = hex!(
            "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480"
        );
        let message = hex!("03");
        let signature_ref = hex!(
            "26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f4352541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cbcee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0ff3348ab21aa4adafd1d234441cf807c03a00"
        );
        let mut private_key = [0u8; 114];
        let mut public_key = [0u8; 57];
        Ed448::key_pair(&seed, &mut private_key, &mut public_key);
        assert_eq!(public_key, public_key_ref);
        let mut computed = [0u8; 57];
        Ed448::public_key(&private_key, &mut computed);
        assert_eq!(computed, public_key_ref);
        let mut signature = [0u8; 114];
        Ed448::sign(&private_key, &message, &mut signature);
        assert_eq!(signature, signature_ref);
        Ed448::verify(&public_key, &message, &signature).unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ed448_tc3() {
        let seed = hex!(
            "cd23d24f714274e744343237b93290f511f6425f98e64459ff203e8985083ffdf60500553abc0e05cd02184bdb89c4ccd67e187951267eb328"
        );
        let public_key_ref = hex!(
            "dcea9e78f35a1bf3499a831b10b86c90aac01cd84b67a0109b55a36e9328b1e365fce161d71ce7131a543ea4cb5f7e9f1d8b00696447001400"
        );
        let message = hex!("0c3e544074ec63b0265e0c");
        let signature_ref = hex!(
            "1f0a8888ce25e8d458a21130879b840a9089d999aaba039eaf3e3afa090a09d389dba82c4ff2ae8ac5cdfb7c55e94d5d961a29fe0109941e00b8dbdeea6d3b051068df7254c0cdc129cbe62db2dc957dbb47b51fd3f213fb8698f064774250a5028961c9bf8ffd973fe5d5c206492b140e00"
        );
        let mut private_key = [0u8; 114];
        let mut public_key = [0u8; 57];
        Ed448::key_pair(&seed, &mut private_key, &mut public_key);
        assert_eq!(public_key, public_key_ref);
        let mut computed = [0u8; 57];
        Ed448::public_key(&private_key, &mut computed);
        assert_eq!(computed, public_key_ref);
        let mut signature = [0u8; 114];
        Ed448::sign(&private_key, &message, &mut signature);
        assert_eq!(signature, signature_ref);
        Ed448::verify(&public_key, &message, &signature).unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ed448_tc4() {
        let seed = hex!(
            "258cdd4ada32ed9c9ff54e63756ae582fb8fab2ac721f2c8e676a72768513d939f63dddb55609133f29adf86ec9929dccb52c1c5fd2ff7e21b"
        );
        let public_key_ref = hex!(
            "3ba16da0c6f2cc1f30187740756f5e798d6bc5fc015d7c63cc9510ee3fd44adc24d8e968b6e46e6f94d19b945361726bd75e149ef09817f580"
        );
        let message = hex!("64a65f3cdedcdd66811e2915");
        let signature_ref = hex!(
            "7eeeab7c4e50fb799b418ee5e3197ff6bf15d43a14c34389b59dd1a7b1b85b4ae90438aca634bea45e3a2695f1270f07fdcdf7c62b8efeaf00b45c2c96ba457eb1a8bf075a3db28e5c24f6b923ed4ad747c3c9e03c7079efb87cb110d3a99861e72003cbae6d6b8b827e4e6c143064ff3c00"
        );
        let mut private_key = [0u8; 114];
        let mut public_key = [0u8; 57];
        Ed448::key_pair(&seed, &mut private_key, &mut public_key);
        assert_eq!(public_key, public_key_ref);
        let mut computed = [0u8; 57];
        Ed448::public_key(&private_key, &mut computed);
        assert_eq!(computed, public_key_ref);
        let mut signature = [0u8; 114];
        Ed448::sign(&private_key, &message, &mut signature);
        assert_eq!(signature, signature_ref);
        Ed448::verify(&public_key, &message, &signature).unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ed448_tc5() {
        let seed = hex!(
            "7ef4e84544236752fbb56b8f31a23a10e42814f5f55ca037cdcc11c64c9a3b2949c1bb60700314611732a6c2fea98eebc0266a11a93970100e"
        );
        let public_key_ref = hex!(
            "b3da079b0aa493a5772029f0467baebee5a8112d9d3a22532361da294f7bb3815c5dc59e176b4d9f381ca0938e13c6c07b174be65dfa578e80"
        );
        let message = hex!("64a65f3cdedcdd66811e2915e7");
        let signature_ref = hex!(
            "6a12066f55331b6c22acd5d5bfc5d71228fbda80ae8dec26bdd306743c5027cb4890810c162c027468675ecf645a83176c0d7323a2ccde2d80efe5a1268e8aca1d6fbc194d3f77c44986eb4ab4177919ad8bec33eb47bbb5fc6e28196fd1caf56b4e7e0ba5519234d047155ac727a1053100"
        );
        let mut private_key = [0u8; 114];
        let mut public_key = [0u8; 57];
        Ed448::key_pair(&seed, &mut private_key, &mut public_key);
        assert_eq!(public_key, public_key_ref);
        let mut computed = [0u8; 57];
        Ed448::public_key(&private_key, &mut computed);
        assert_eq!(computed, public_key_ref);
        let mut signature = [0u8; 114];
        Ed448::sign(&private_key, &message, &mut signature);
        assert_eq!(signature, signature_ref);
        Ed448::verify(&public_key, &message, &signature).unwrap();
    }

    // https://datatracker.ietf.org/doc/html/rfc8032#section-7.5

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ed448ph_tc1() {
        let seed = hex!(
            "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42ef7822e0d5104127dc05d6dbefde69e3ab2cec7c867c6e2c49"
        );
        let mut private_key = [0u8; 114];
        let mut public_key = [0u8; 57];
        Ed448::key_pair(&seed, &mut private_key, &mut public_key);
        assert_eq!(
            public_key,
            hex!(
                "259b71c19f83ef77a7abd26524cbdb3161b590a48f7d17de3ee0ba9c52beb743c09428a131d6b1b57303d90d8132c276d5ed3d5d01c0f53880"
            )
        );
        let expected = hex!(
            "822f6901f7480f3d5f562c592994d9693602875614483256505600bbc281ae381f54d6bce2ea911574932f52a4e6cadd78769375ec3ffd1b801a0d9b3f4030cd433964b6457ea39476511214f97469b57dd32dbc560a9a94d00bff07620464a3ad203df7dc7ce360c3cd3696d9d9fab90f00"
        );
        let mut signer = Ed448ph::new();
        signer.update(b"abc");
        let mut signature = [0u8; 114];
        signer.sign(&private_key, &[], &mut signature).unwrap();
        assert_eq!(signature, expected);
        let mut verifier = Ed448ph::new();
        verifier.update(b"a");
        verifier.update(b"bc");
        verifier.verify(&public_key, &[], &signature).unwrap();
        let mut verifier = Ed448ph::new();
        verifier.update(b"abc");
        assert_eq!(
            verifier.verify(&public_key, b"foo", &signature),
            Err(Error::Verification)
        );
        assert_eq!(
            Ed448::verify(&public_key, b"abc", &signature),
            Err(Error::Verification)
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ed448ph_tc2() {
        let seed = hex!(
            "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42ef7822e0d5104127dc05d6dbefde69e3ab2cec7c867c6e2c49"
        );
        let mut private_key = [0u8; 114];
        let mut public_key = [0u8; 57];
        Ed448::key_pair(&seed, &mut private_key, &mut public_key);
        let context = hex!("666f6f");
        let expected = hex!(
            "c32299d46ec8ff02b54540982814dce9a05812f81962b649d528095916a2aa481065b1580423ef927ecf0af5888f90da0f6a9a85ad5dc3f280d91224ba9911a3653d00e484e2ce232521481c8658df304bb7745a73514cdb9bf3e15784ab71284f8d0704a608c54a6b62d97beb511d132100"
        );
        let mut signer = Ed448ph::new();
        signer.update(b"ab");
        signer.update(b"c");
        let mut signature = [0u8; 114];
        signer.sign(&private_key, &context, &mut signature).unwrap();
        assert_eq!(signature, expected);
        let mut verifier = Ed448ph::new();
        verifier.update(b"abc");
        verifier.verify(&public_key, &context, &signature).unwrap();
        let mut verifier = Ed448ph::new();
        verifier.update(b"abc");
        assert_eq!(
            verifier.verify(&public_key, &[], &signature),
            Err(Error::Verification)
        );
        let mut computed = [0u8; 114];
        assert_eq!(
            Ed448ph::new().sign(&private_key, &[0u8; 256], &mut computed),
            Err(Error::Misuse)
        );
    }
}
