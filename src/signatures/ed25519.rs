use crate::{
    Error,
    elliptic_curves::{Field25519, Scalar25519},
    hashes::Sha512,
    signatures::{Eddsa, HashEddsa},
    traits::{CryptoRng, Sealed, SignatureScheme},
};
#[cfg(feature = "hazmat")]
use {
    crate::{
        elliptic_curves::{Field25519With, FieldArithmetic},
        hashes::Hasher,
    },
    core::marker::PhantomData,
};

pub struct Ed25519;

impl Ed25519 {
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 64],
        public_key: &mut [u8; 32],
    ) -> Result<(), Error> {
        Eddsa::<Scalar25519, Field25519, Sha512, [u8; 64]>::generate_key_pair(
            rng,
            private_key,
            public_key,
        )?;
        Ok(())
    }

    pub fn key_pair(seed: &[u8; 32], private_key: &mut [u8; 64], public_key: &mut [u8; 32]) {
        Eddsa::<Scalar25519, Field25519, Sha512, [u8; 64]>::key_pair(seed, private_key, public_key);
    }

    pub fn public_key(private_key: &[u8; 64], public_key: &mut [u8; 32]) {
        Eddsa::<Scalar25519, Field25519, Sha512, [u8; 64]>::public_key(private_key, public_key);
    }

    pub fn sign(private_key: &[u8; 64], message: &[u8], signature: &mut [u8; 64]) {
        Eddsa::<Scalar25519, Field25519, Sha512, [u8; 64]>::sign(private_key, message, signature);
    }

    pub fn verify(
        public_key: &[u8; 32],
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), Error> {
        Eddsa::<Scalar25519, Field25519, Sha512, [u8; 64]>::verify(public_key, message, signature)
    }
}

impl SignatureScheme for Ed25519 {
    const ID: u16 = 0x0601;

    type PrivateKey = [u8; 64];
    type PublicKey = [u8; 32];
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
pub struct Ed25519With<A, H>(PhantomData<(A, H)>);

#[cfg(feature = "hazmat")]
impl<A, H> Ed25519With<A, H>
where
    A: FieldArithmetic<Bytes = [u8; 32]>,
    H: Hasher<Output = [u8; 64]>,
{
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 64],
        public_key: &mut [u8; 32],
    ) -> Result<(), Error> {
        Eddsa::<Scalar25519, Field25519With<A>, H, [u8; 64]>::generate_key_pair(
            rng,
            private_key,
            public_key,
        )?;
        Ok(())
    }

    pub fn key_pair(seed: &[u8; 32], private_key: &mut [u8; 64], public_key: &mut [u8; 32]) {
        Eddsa::<Scalar25519, Field25519With<A>, H, [u8; 64]>::key_pair(
            seed,
            private_key,
            public_key,
        );
    }

    pub fn public_key(private_key: &[u8; 64], public_key: &mut [u8; 32]) {
        Eddsa::<Scalar25519, Field25519With<A>, H, [u8; 64]>::public_key(private_key, public_key);
    }

    pub fn sign(private_key: &[u8; 64], message: &[u8], signature: &mut [u8; 64]) {
        Eddsa::<Scalar25519, Field25519With<A>, H, [u8; 64]>::sign(private_key, message, signature);
    }

    pub fn verify(
        public_key: &[u8; 32],
        message: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), Error> {
        Eddsa::<Scalar25519, Field25519With<A>, H, [u8; 64]>::verify(public_key, message, signature)
    }
}

#[cfg(feature = "hazmat")]
impl<A> SignatureScheme for Ed25519With<A, Sha512>
where
    A: FieldArithmetic<Bytes = [u8; 32]>,
{
    const ID: u16 = 0x0601;

    type PrivateKey = [u8; 64];
    type PublicKey = [u8; 32];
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

pub struct Ed25519ph(HashEddsa<Scalar25519, Field25519, Sha512, [u8; 64], Sha512>);

impl Ed25519ph {
    #[must_use]
    pub fn new() -> Self {
        Self(HashEddsa::new())
    }

    pub fn update(&mut self, message: &[u8]) {
        self.0.update(message);
    }

    pub fn sign(
        &mut self,
        private_key: &[u8; 64],
        context: &[u8],
        signature: &mut [u8; 64],
    ) -> Result<(), Error> {
        self.0.sign(private_key, context, signature)
    }

    pub fn verify(
        &mut self,
        public_key: &[u8; 32],
        context: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), Error> {
        self.0.verify(public_key, context, signature)
    }
}

impl Default for Ed25519ph {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "hazmat")]
pub struct Ed25519phWith<A, H, P>(HashEddsa<Scalar25519, Field25519With<A>, H, [u8; 64], P>)
where
    A: FieldArithmetic<Bytes = [u8; 32]>,
    H: Hasher<Output = [u8; 64]>,
    P: Hasher<Output = [u8; 64]>;

#[cfg(feature = "hazmat")]
impl<A, H, P> Ed25519phWith<A, H, P>
where
    A: FieldArithmetic<Bytes = [u8; 32]>,
    H: Hasher<Output = [u8; 64]>,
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
        private_key: &[u8; 64],
        context: &[u8],
        signature: &mut [u8; 64],
    ) -> Result<(), Error> {
        self.0.sign(private_key, context, signature)
    }

    pub fn verify(
        &mut self,
        public_key: &[u8; 32],
        context: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), Error> {
        self.0.verify(public_key, context, signature)
    }
}

#[cfg(feature = "hazmat")]
impl<A, H, P> Default for Ed25519phWith<A, H, P>
where
    A: FieldArithmetic<Bytes = [u8; 32]>,
    H: Hasher<Output = [u8; 64]>,
    P: Hasher<Output = [u8; 64]>,
{
    fn default() -> Self {
        Self::new()
    }
}

impl Sealed for Ed25519 {}

#[cfg(feature = "hazmat")]
impl<A> Sealed for Ed25519With<A, Sha512> where A: FieldArithmetic<Bytes = [u8; 32]> {}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{Error, csprngs::ChaCha20Rng},
        hex_literal::hex,
    };

    #[test]
    fn test_ed25519_generate_key_pair() {
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        let mut private_key = [0u8; 64];
        let mut public_key = [0u8; 32];
        Ed25519::generate_key_pair(&mut rng, &mut private_key, &mut public_key).unwrap();
        assert_eq!(
            &private_key.as_ref()[..32],
            &[
                189, 98, 126, 118, 130, 133, 147, 107, 179, 195, 232, 245, 105, 149, 156, 11, 102,
                238, 246, 149, 42, 27, 28, 74, 169, 187, 175, 23, 175, 195, 58, 204
            ]
        );
        assert_eq!(&private_key.as_ref()[32..], &public_key);
        assert_eq!(
            public_key,
            [
                37, 198, 137, 66, 34, 61, 206, 212, 186, 147, 185, 57, 197, 10, 163, 190, 60, 13,
                197, 37, 80, 198, 219, 145, 132, 79, 238, 73, 4, 232, 83, 163
            ]
        );
    }

    // https://datatracker.ietf.org/doc/html/rfc8032#section-7.1

    #[test]
    fn test_ed25519_tc1() {
        let seed = hex!("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let public_key_ref =
            hex!("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let message = [];
        let signature_ref = hex!(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        let mut private_key = [0u8; 64];
        let mut public_key = [0u8; 32];
        Ed25519::key_pair(&seed, &mut private_key, &mut public_key);
        assert_eq!(public_key, public_key_ref);
        let mut computed = [0u8; 32];
        Ed25519::public_key(&private_key, &mut computed);
        assert_eq!(computed, public_key_ref);
        let mut signature = [0u8; 64];
        Ed25519::sign(&private_key, &message, &mut signature);
        assert_eq!(signature, signature_ref);
        Ed25519::verify(&public_key, &message, &signature).unwrap();
    }

    #[test]
    fn test_ed25519_tc2() {
        let seed = hex!("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        let public_key_ref =
            hex!("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        let message = hex!("72");
        let signature_ref = hex!(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        );
        let mut private_key = [0u8; 64];
        let mut public_key = [0u8; 32];
        Ed25519::key_pair(&seed, &mut private_key, &mut public_key);
        assert_eq!(public_key, public_key_ref);
        let mut computed = [0u8; 32];
        Ed25519::public_key(&private_key, &mut computed);
        assert_eq!(computed, public_key_ref);
        let mut signature = [0u8; 64];
        Ed25519::sign(&private_key, &message, &mut signature);
        assert_eq!(signature, signature_ref);
        Ed25519::verify(&public_key, &message, &signature).unwrap();
    }

    #[test]
    fn test_ed25519_tc3() {
        let seed = hex!("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
        let public_key_ref =
            hex!("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
        let message = hex!("af82");
        let signature_ref = hex!(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        );
        let mut private_key = [0u8; 64];
        let mut public_key = [0u8; 32];
        Ed25519::key_pair(&seed, &mut private_key, &mut public_key);
        assert_eq!(public_key, public_key_ref);
        let mut computed = [0u8; 32];
        Ed25519::public_key(&private_key, &mut computed);
        assert_eq!(computed, public_key_ref);
        let mut signature = [0u8; 64];
        Ed25519::sign(&private_key, &message, &mut signature);
        assert_eq!(signature, signature_ref);
        Ed25519::verify(&public_key, &message, &signature).unwrap();
    }

    #[test]
    fn test_ed25519_tc4() {
        let seed = hex!("f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5");
        let public_key_ref =
            hex!("278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e");
        let message = hex!(
            "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98fa6e264bf09efe12ee50f8f54e9f77b1e355f6c50544e23fb1433ddf73be84d879de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc1a858efcb8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4feba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbefefd75499da96bd68a8a97b928a8bbc103b6621fcde2beca1231d206be6cd9ec7aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed185ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2d17ba70eb6248e594e1a2297acbbb39d502f1a8c6eb6f1ce22b3de1a1f40cc24554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f27088d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc2732e69485bbc9c90bfbd62481d9089beccf80cfe2df16a2cf65bd92dd597b0707e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128bab27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51addd3b75a2b1ae0784504df543af8969be3ea7082ff7fc9888c144da2af58429ec96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb751fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c42f58c30c04aafdb038dda0847dd988dcda6f3bfd15c4b4c4525004aa06eeff8ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34dff7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08d78ff4ef5d63653a65040cf9bfd4aca7984a74d37145986780fc0b16ac451649de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e488acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a32ef5b52a1ecc820e308aa342721aac0943bf6686b64b2579376504ccc493d97e6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5fb93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b50d334ba77c225bc307ba537152f3f1610e4eafe595f6d9d90d11faa933a15ef1369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380db2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c0618983f8741c5ef68d3a101e8a3b8cac60c905c15fc910840b94c00a0b9d0"
        );
        let signature_ref = hex!(
            "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03"
        );
        let mut private_key = [0u8; 64];
        let mut public_key = [0u8; 32];
        Ed25519::key_pair(&seed, &mut private_key, &mut public_key);
        assert_eq!(public_key, public_key_ref);
        let mut computed = [0u8; 32];
        Ed25519::public_key(&private_key, &mut computed);
        assert_eq!(computed, public_key_ref);
        let mut signature = [0u8; 64];
        Ed25519::sign(&private_key, &message, &mut signature);
        assert_eq!(signature, signature_ref);
        Ed25519::verify(&public_key, &message, &signature).unwrap();
    }

    #[test]
    fn test_ed25519_tc5() {
        let seed = hex!("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42");
        let public_key_ref =
            hex!("ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf");
        let message = hex!(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        let signature_ref = hex!(
            "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704"
        );
        let mut private_key = [0u8; 64];
        let mut public_key = [0u8; 32];
        Ed25519::key_pair(&seed, &mut private_key, &mut public_key);
        assert_eq!(public_key, public_key_ref);
        let mut computed = [0u8; 32];
        Ed25519::public_key(&private_key, &mut computed);
        assert_eq!(computed, public_key_ref);
        let mut signature = [0u8; 64];
        Ed25519::sign(&private_key, &message, &mut signature);
        assert_eq!(signature, signature_ref);
        Ed25519::verify(&public_key, &message, &signature).unwrap();
    }

    // https://datatracker.ietf.org/doc/html/rfc8032#section-7.3

    #[test]
    fn test_ed25519ph() {
        let seed = hex!("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42");
        let mut private_key = [0u8; 64];
        let mut public_key = [0u8; 32];
        Ed25519::key_pair(&seed, &mut private_key, &mut public_key);
        assert_eq!(
            public_key,
            hex!("ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf")
        );
        let expected = hex!(
            "98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae4131f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a26083406"
        );
        let mut signer = Ed25519ph::new();
        signer.update(b"abc");
        let mut signature = [0u8; 64];
        signer.sign(&private_key, &[], &mut signature).unwrap();
        assert_eq!(signature, expected);
        let mut signer = Ed25519ph::new();
        signer.update(b"a");
        signer.update(b"bc");
        let mut computed = [0u8; 64];
        signer.sign(&private_key, &[], &mut computed).unwrap();
        assert_eq!(computed, expected);
        let mut verifier = Ed25519ph::new();
        verifier.update(b"ab");
        verifier.update(b"c");
        verifier.verify(&public_key, &[], &signature).unwrap();
        let mut verifier = Ed25519ph::new();
        verifier.update(b"abc");
        assert_eq!(
            verifier.verify(&public_key, b"foo", &signature),
            Err(Error::Verification)
        );
        let mut verifier = Ed25519ph::new();
        verifier.update(b"abd");
        assert_eq!(
            verifier.verify(&public_key, &[], &signature),
            Err(Error::Verification)
        );
        assert_eq!(
            Ed25519::verify(&public_key, b"abc", &signature),
            Err(Error::Verification)
        );
        let mut signer = Ed25519ph::new();
        signer.update(b"abc");
        let mut signature = [0u8; 64];
        signer.sign(&private_key, b"foo", &mut signature).unwrap();
        let mut verifier = Ed25519ph::new();
        verifier.update(b"abc");
        verifier.verify(&public_key, b"foo", &signature).unwrap();
        let mut computed = [0u8; 64];
        assert_eq!(
            Ed25519ph::new().sign(&private_key, &[0u8; 256], &mut computed),
            Err(Error::Misuse)
        );
        assert_eq!(
            Ed25519ph::new().verify(&public_key, &[0u8; 256], &signature),
            Err(Error::Misuse)
        );
    }
}
