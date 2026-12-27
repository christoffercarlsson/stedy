#[cfg(feature = "hazmat")]
use crate::hashes::{KeccakPermutation, Shake128With, Shake256With};
use {
    crate::{
        Error,
        ct::{Choice, Choices},
        hashes::{Shake128, Shake256, Xof},
        memory::{Wiped, ct_eq, wipe},
        traits::{ByteArray, CryptoRng, Sealed, SignatureScheme},
    },
    core::marker::PhantomData,
};

pub struct MlDsa44;

impl MlDsa44 {
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 2560],
        public_key: &mut [u8; 1312],
    ) -> Result<(), Error> {
        MlDsa44Core::generate_key_pair(rng, private_key, public_key)?;
        Ok(())
    }

    pub fn key_pair(seed: &[u8; 32], private_key: &mut [u8; 2560], public_key: &mut [u8; 1312]) {
        MlDsa44Core::key_pair(seed, private_key, public_key);
    }

    pub fn public_key(private_key: &[u8; 2560], public_key: &mut [u8; 1312]) {
        MlDsa44Core::public_key(private_key, public_key);
    }

    pub fn sign(
        private_key: &[u8; 2560],
        message: &[u8],
        rng: &mut impl CryptoRng,
        signature: &mut [u8; 2420],
    ) -> Result<(), Error> {
        MlDsa44Core::sign(private_key, message, rng, signature)
    }

    pub fn sign_deterministic(
        private_key: &[u8; 2560],
        message: &[u8],
        signature: &mut [u8; 2420],
    ) {
        MlDsa44Core::sign_deterministic(private_key, message, signature);
    }

    pub fn sign_with_context(
        private_key: &[u8; 2560],
        message: &[u8],
        context: &[u8],
        rng: &mut impl CryptoRng,
        signature: &mut [u8; 2420],
    ) -> Result<(), Error> {
        MlDsa44Core::sign_with_context(private_key, message, context, rng, signature)
    }

    pub fn sign_deterministic_with_context(
        private_key: &[u8; 2560],
        message: &[u8],
        context: &[u8],
        signature: &mut [u8; 2420],
    ) -> Result<(), Error> {
        MlDsa44Core::sign_deterministic_with_context(private_key, message, context, signature)
    }

    #[cfg(feature = "hazmat")]
    pub fn sign_external_mu(
        private_key: &[u8; 2560],
        mu: &[u8; 64],
        rng: &mut impl CryptoRng,
        signature: &mut [u8; 2420],
    ) -> Result<(), Error> {
        MlDsa44Core::sign_external_mu(private_key, mu, rng, signature)
    }

    #[cfg(feature = "hazmat")]
    pub fn sign_deterministic_external_mu(
        private_key: &[u8; 2560],
        mu: &[u8; 64],
        signature: &mut [u8; 2420],
    ) {
        MlDsa44Core::sign_deterministic_external_mu(private_key, mu, signature);
    }

    pub fn verify(
        public_key: &[u8; 1312],
        message: &[u8],
        signature: &[u8; 2420],
    ) -> Result<(), Error> {
        MlDsa44Core::verify(public_key, message, signature)
    }

    pub fn verify_with_context(
        public_key: &[u8; 1312],
        message: &[u8],
        context: &[u8],
        signature: &[u8; 2420],
    ) -> Result<(), Error> {
        MlDsa44Core::verify_with_context(public_key, message, context, signature)
    }
}

impl SignatureScheme for MlDsa44 {
    const ID: u16 = 0x0605;

    type PrivateKey = [u8; 2560];
    type PublicKey = [u8; 1312];
    type Signature = [u8; 2420];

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
        Self::sign_deterministic(private_key, message, signature);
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

pub struct MlDsa65;

impl MlDsa65 {
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 4032],
        public_key: &mut [u8; 1952],
    ) -> Result<(), Error> {
        MlDsa65Core::generate_key_pair(rng, private_key, public_key)?;
        Ok(())
    }

    pub fn key_pair(seed: &[u8; 32], private_key: &mut [u8; 4032], public_key: &mut [u8; 1952]) {
        MlDsa65Core::key_pair(seed, private_key, public_key);
    }

    pub fn public_key(private_key: &[u8; 4032], public_key: &mut [u8; 1952]) {
        MlDsa65Core::public_key(private_key, public_key);
    }

    pub fn sign(
        private_key: &[u8; 4032],
        message: &[u8],
        rng: &mut impl CryptoRng,
        signature: &mut [u8; 3309],
    ) -> Result<(), Error> {
        MlDsa65Core::sign(private_key, message, rng, signature)
    }

    pub fn sign_deterministic(
        private_key: &[u8; 4032],
        message: &[u8],
        signature: &mut [u8; 3309],
    ) {
        MlDsa65Core::sign_deterministic(private_key, message, signature);
    }

    pub fn sign_with_context(
        private_key: &[u8; 4032],
        message: &[u8],
        context: &[u8],
        rng: &mut impl CryptoRng,
        signature: &mut [u8; 3309],
    ) -> Result<(), Error> {
        MlDsa65Core::sign_with_context(private_key, message, context, rng, signature)
    }

    pub fn sign_deterministic_with_context(
        private_key: &[u8; 4032],
        message: &[u8],
        context: &[u8],
        signature: &mut [u8; 3309],
    ) -> Result<(), Error> {
        MlDsa65Core::sign_deterministic_with_context(private_key, message, context, signature)
    }

    #[cfg(feature = "hazmat")]
    pub fn sign_external_mu(
        private_key: &[u8; 4032],
        mu: &[u8; 64],
        rng: &mut impl CryptoRng,
        signature: &mut [u8; 3309],
    ) -> Result<(), Error> {
        MlDsa65Core::sign_external_mu(private_key, mu, rng, signature)
    }

    #[cfg(feature = "hazmat")]
    pub fn sign_deterministic_external_mu(
        private_key: &[u8; 4032],
        mu: &[u8; 64],
        signature: &mut [u8; 3309],
    ) {
        MlDsa65Core::sign_deterministic_external_mu(private_key, mu, signature);
    }

    pub fn verify(
        public_key: &[u8; 1952],
        message: &[u8],
        signature: &[u8; 3309],
    ) -> Result<(), Error> {
        MlDsa65Core::verify(public_key, message, signature)
    }

    pub fn verify_with_context(
        public_key: &[u8; 1952],
        message: &[u8],
        context: &[u8],
        signature: &[u8; 3309],
    ) -> Result<(), Error> {
        MlDsa65Core::verify_with_context(public_key, message, context, signature)
    }
}

impl SignatureScheme for MlDsa65 {
    const ID: u16 = 0x0606;

    type PrivateKey = [u8; 4032];
    type PublicKey = [u8; 1952];
    type Signature = [u8; 3309];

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
        Self::sign_deterministic(private_key, message, signature);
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

pub struct MlDsa87;

impl MlDsa87 {
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 4896],
        public_key: &mut [u8; 2592],
    ) -> Result<(), Error> {
        MlDsa87Core::generate_key_pair(rng, private_key, public_key)?;
        Ok(())
    }

    pub fn key_pair(seed: &[u8; 32], private_key: &mut [u8; 4896], public_key: &mut [u8; 2592]) {
        MlDsa87Core::key_pair(seed, private_key, public_key);
    }

    pub fn public_key(private_key: &[u8; 4896], public_key: &mut [u8; 2592]) {
        MlDsa87Core::public_key(private_key, public_key);
    }

    pub fn sign(
        private_key: &[u8; 4896],
        message: &[u8],
        rng: &mut impl CryptoRng,
        signature: &mut [u8; 4627],
    ) -> Result<(), Error> {
        MlDsa87Core::sign(private_key, message, rng, signature)
    }

    pub fn sign_deterministic(
        private_key: &[u8; 4896],
        message: &[u8],
        signature: &mut [u8; 4627],
    ) {
        MlDsa87Core::sign_deterministic(private_key, message, signature);
    }

    pub fn sign_with_context(
        private_key: &[u8; 4896],
        message: &[u8],
        context: &[u8],
        rng: &mut impl CryptoRng,
        signature: &mut [u8; 4627],
    ) -> Result<(), Error> {
        MlDsa87Core::sign_with_context(private_key, message, context, rng, signature)
    }

    pub fn sign_deterministic_with_context(
        private_key: &[u8; 4896],
        message: &[u8],
        context: &[u8],
        signature: &mut [u8; 4627],
    ) -> Result<(), Error> {
        MlDsa87Core::sign_deterministic_with_context(private_key, message, context, signature)
    }

    #[cfg(feature = "hazmat")]
    pub fn sign_external_mu(
        private_key: &[u8; 4896],
        mu: &[u8; 64],
        rng: &mut impl CryptoRng,
        signature: &mut [u8; 4627],
    ) -> Result<(), Error> {
        MlDsa87Core::sign_external_mu(private_key, mu, rng, signature)
    }

    #[cfg(feature = "hazmat")]
    pub fn sign_deterministic_external_mu(
        private_key: &[u8; 4896],
        mu: &[u8; 64],
        signature: &mut [u8; 4627],
    ) {
        MlDsa87Core::sign_deterministic_external_mu(private_key, mu, signature);
    }

    pub fn verify(
        public_key: &[u8; 2592],
        message: &[u8],
        signature: &[u8; 4627],
    ) -> Result<(), Error> {
        MlDsa87Core::verify(public_key, message, signature)
    }

    pub fn verify_with_context(
        public_key: &[u8; 2592],
        message: &[u8],
        context: &[u8],
        signature: &[u8; 4627],
    ) -> Result<(), Error> {
        MlDsa87Core::verify_with_context(public_key, message, context, signature)
    }
}

impl SignatureScheme for MlDsa87 {
    const ID: u16 = 0x0607;

    type PrivateKey = [u8; 4896];
    type PublicKey = [u8; 2592];
    type Signature = [u8; 4627];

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
        Self::sign_deterministic(private_key, message, signature);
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
pub struct MlDsa44With<P>(PhantomData<P>);

#[cfg(feature = "hazmat")]
impl<P> MlDsa44With<P>
where
    P: KeccakPermutation,
{
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 2560],
        public_key: &mut [u8; 1312],
    ) -> Result<(), Error> {
        MlDsa44WithCore::<P>::generate_key_pair(rng, private_key, public_key)?;
        Ok(())
    }

    pub fn key_pair(seed: &[u8; 32], private_key: &mut [u8; 2560], public_key: &mut [u8; 1312]) {
        MlDsa44WithCore::<P>::key_pair(seed, private_key, public_key);
    }

    pub fn public_key(private_key: &[u8; 2560], public_key: &mut [u8; 1312]) {
        MlDsa44WithCore::<P>::public_key(private_key, public_key);
    }

    pub fn sign(
        private_key: &[u8; 2560],
        message: &[u8],
        rng: &mut impl CryptoRng,
        signature: &mut [u8; 2420],
    ) -> Result<(), Error> {
        MlDsa44WithCore::<P>::sign(private_key, message, rng, signature)
    }

    pub fn sign_deterministic(
        private_key: &[u8; 2560],
        message: &[u8],
        signature: &mut [u8; 2420],
    ) {
        MlDsa44WithCore::<P>::sign_deterministic(private_key, message, signature);
    }

    pub fn sign_with_context(
        private_key: &[u8; 2560],
        message: &[u8],
        context: &[u8],
        rng: &mut impl CryptoRng,
        signature: &mut [u8; 2420],
    ) -> Result<(), Error> {
        MlDsa44WithCore::<P>::sign_with_context(private_key, message, context, rng, signature)
    }

    pub fn sign_deterministic_with_context(
        private_key: &[u8; 2560],
        message: &[u8],
        context: &[u8],
        signature: &mut [u8; 2420],
    ) -> Result<(), Error> {
        MlDsa44WithCore::<P>::sign_deterministic_with_context(
            private_key,
            message,
            context,
            signature,
        )
    }

    #[cfg(feature = "hazmat")]
    pub fn sign_external_mu(
        private_key: &[u8; 2560],
        mu: &[u8; 64],
        rng: &mut impl CryptoRng,
        signature: &mut [u8; 2420],
    ) -> Result<(), Error> {
        MlDsa44WithCore::<P>::sign_external_mu(private_key, mu, rng, signature)
    }

    #[cfg(feature = "hazmat")]
    pub fn sign_deterministic_external_mu(
        private_key: &[u8; 2560],
        mu: &[u8; 64],
        signature: &mut [u8; 2420],
    ) {
        MlDsa44WithCore::<P>::sign_deterministic_external_mu(private_key, mu, signature);
    }

    pub fn verify(
        public_key: &[u8; 1312],
        message: &[u8],
        signature: &[u8; 2420],
    ) -> Result<(), Error> {
        MlDsa44WithCore::<P>::verify(public_key, message, signature)
    }

    pub fn verify_with_context(
        public_key: &[u8; 1312],
        message: &[u8],
        context: &[u8],
        signature: &[u8; 2420],
    ) -> Result<(), Error> {
        MlDsa44WithCore::<P>::verify_with_context(public_key, message, context, signature)
    }
}

#[cfg(feature = "hazmat")]
impl<P> SignatureScheme for MlDsa44With<P>
where
    P: KeccakPermutation,
{
    const ID: u16 = 0x0605;

    type PrivateKey = [u8; 2560];
    type PublicKey = [u8; 1312];
    type Signature = [u8; 2420];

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
        Self::sign_deterministic(private_key, message, signature);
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
pub struct MlDsa65With<P>(PhantomData<P>);

#[cfg(feature = "hazmat")]
impl<P> MlDsa65With<P>
where
    P: KeccakPermutation,
{
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 4032],
        public_key: &mut [u8; 1952],
    ) -> Result<(), Error> {
        MlDsa65WithCore::<P>::generate_key_pair(rng, private_key, public_key)?;
        Ok(())
    }

    pub fn key_pair(seed: &[u8; 32], private_key: &mut [u8; 4032], public_key: &mut [u8; 1952]) {
        MlDsa65WithCore::<P>::key_pair(seed, private_key, public_key);
    }

    pub fn public_key(private_key: &[u8; 4032], public_key: &mut [u8; 1952]) {
        MlDsa65WithCore::<P>::public_key(private_key, public_key);
    }

    pub fn sign(
        private_key: &[u8; 4032],
        message: &[u8],
        rng: &mut impl CryptoRng,
        signature: &mut [u8; 3309],
    ) -> Result<(), Error> {
        MlDsa65WithCore::<P>::sign(private_key, message, rng, signature)
    }

    pub fn sign_deterministic(
        private_key: &[u8; 4032],
        message: &[u8],
        signature: &mut [u8; 3309],
    ) {
        MlDsa65WithCore::<P>::sign_deterministic(private_key, message, signature);
    }

    pub fn sign_with_context(
        private_key: &[u8; 4032],
        message: &[u8],
        context: &[u8],
        rng: &mut impl CryptoRng,
        signature: &mut [u8; 3309],
    ) -> Result<(), Error> {
        MlDsa65WithCore::<P>::sign_with_context(private_key, message, context, rng, signature)
    }

    pub fn sign_deterministic_with_context(
        private_key: &[u8; 4032],
        message: &[u8],
        context: &[u8],
        signature: &mut [u8; 3309],
    ) -> Result<(), Error> {
        MlDsa65WithCore::<P>::sign_deterministic_with_context(
            private_key,
            message,
            context,
            signature,
        )
    }

    #[cfg(feature = "hazmat")]
    pub fn sign_external_mu(
        private_key: &[u8; 4032],
        mu: &[u8; 64],
        rng: &mut impl CryptoRng,
        signature: &mut [u8; 3309],
    ) -> Result<(), Error> {
        MlDsa65WithCore::<P>::sign_external_mu(private_key, mu, rng, signature)
    }

    #[cfg(feature = "hazmat")]
    pub fn sign_deterministic_external_mu(
        private_key: &[u8; 4032],
        mu: &[u8; 64],
        signature: &mut [u8; 3309],
    ) {
        MlDsa65WithCore::<P>::sign_deterministic_external_mu(private_key, mu, signature);
    }

    pub fn verify(
        public_key: &[u8; 1952],
        message: &[u8],
        signature: &[u8; 3309],
    ) -> Result<(), Error> {
        MlDsa65WithCore::<P>::verify(public_key, message, signature)
    }

    pub fn verify_with_context(
        public_key: &[u8; 1952],
        message: &[u8],
        context: &[u8],
        signature: &[u8; 3309],
    ) -> Result<(), Error> {
        MlDsa65WithCore::<P>::verify_with_context(public_key, message, context, signature)
    }
}

#[cfg(feature = "hazmat")]
impl<P> SignatureScheme for MlDsa65With<P>
where
    P: KeccakPermutation,
{
    const ID: u16 = 0x0606;

    type PrivateKey = [u8; 4032];
    type PublicKey = [u8; 1952];
    type Signature = [u8; 3309];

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
        Self::sign_deterministic(private_key, message, signature);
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
pub struct MlDsa87With<P>(PhantomData<P>);

#[cfg(feature = "hazmat")]
impl<P> MlDsa87With<P>
where
    P: KeccakPermutation,
{
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 4896],
        public_key: &mut [u8; 2592],
    ) -> Result<(), Error> {
        MlDsa87WithCore::<P>::generate_key_pair(rng, private_key, public_key)?;
        Ok(())
    }

    pub fn key_pair(seed: &[u8; 32], private_key: &mut [u8; 4896], public_key: &mut [u8; 2592]) {
        MlDsa87WithCore::<P>::key_pair(seed, private_key, public_key);
    }

    pub fn public_key(private_key: &[u8; 4896], public_key: &mut [u8; 2592]) {
        MlDsa87WithCore::<P>::public_key(private_key, public_key);
    }

    pub fn sign(
        private_key: &[u8; 4896],
        message: &[u8],
        rng: &mut impl CryptoRng,
        signature: &mut [u8; 4627],
    ) -> Result<(), Error> {
        MlDsa87WithCore::<P>::sign(private_key, message, rng, signature)
    }

    pub fn sign_deterministic(
        private_key: &[u8; 4896],
        message: &[u8],
        signature: &mut [u8; 4627],
    ) {
        MlDsa87WithCore::<P>::sign_deterministic(private_key, message, signature);
    }

    pub fn sign_with_context(
        private_key: &[u8; 4896],
        message: &[u8],
        context: &[u8],
        rng: &mut impl CryptoRng,
        signature: &mut [u8; 4627],
    ) -> Result<(), Error> {
        MlDsa87WithCore::<P>::sign_with_context(private_key, message, context, rng, signature)
    }

    pub fn sign_deterministic_with_context(
        private_key: &[u8; 4896],
        message: &[u8],
        context: &[u8],
        signature: &mut [u8; 4627],
    ) -> Result<(), Error> {
        MlDsa87WithCore::<P>::sign_deterministic_with_context(
            private_key,
            message,
            context,
            signature,
        )
    }

    #[cfg(feature = "hazmat")]
    pub fn sign_external_mu(
        private_key: &[u8; 4896],
        mu: &[u8; 64],
        rng: &mut impl CryptoRng,
        signature: &mut [u8; 4627],
    ) -> Result<(), Error> {
        MlDsa87WithCore::<P>::sign_external_mu(private_key, mu, rng, signature)
    }

    #[cfg(feature = "hazmat")]
    pub fn sign_deterministic_external_mu(
        private_key: &[u8; 4896],
        mu: &[u8; 64],
        signature: &mut [u8; 4627],
    ) {
        MlDsa87WithCore::<P>::sign_deterministic_external_mu(private_key, mu, signature);
    }

    pub fn verify(
        public_key: &[u8; 2592],
        message: &[u8],
        signature: &[u8; 4627],
    ) -> Result<(), Error> {
        MlDsa87WithCore::<P>::verify(public_key, message, signature)
    }

    pub fn verify_with_context(
        public_key: &[u8; 2592],
        message: &[u8],
        context: &[u8],
        signature: &[u8; 4627],
    ) -> Result<(), Error> {
        MlDsa87WithCore::<P>::verify_with_context(public_key, message, context, signature)
    }
}

#[cfg(feature = "hazmat")]
impl<P> SignatureScheme for MlDsa87With<P>
where
    P: KeccakPermutation,
{
    const ID: u16 = 0x0607;

    type PrivateKey = [u8; 4896];
    type PublicKey = [u8; 2592];
    type Signature = [u8; 4627];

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
        Self::sign_deterministic(private_key, message, signature);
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

pub trait MlDsaParams<const K: usize, const L: usize> {
    const TAU: usize;
    const LAMBDA: usize;
    const GAMMA1: i32;
    const GAMMA2: i32;
    const ETA: i32;
    const BETA: i32;
    const OMEGA: usize;

    type Seed: ByteArray;
    type PrivateKey: ByteArray;
    type PublicKey: ByteArray;
    type Signature: ByteArray;
}

struct MlDsa44Params;
struct MlDsa65Params;
struct MlDsa87Params;

impl MlDsaParams<4, 4> for MlDsa44Params {
    const TAU: usize = 39;
    const LAMBDA: usize = 128;
    const GAMMA1: i32 = 1 << 17;
    const GAMMA2: i32 = (8380417 - 1) / 88;
    const ETA: i32 = 2;
    const BETA: i32 = 78;
    const OMEGA: usize = 80;

    type Seed = [u8; 32];
    type PrivateKey = [u8; 2560];
    type PublicKey = [u8; 1312];
    type Signature = [u8; 2420];
}

impl MlDsaParams<6, 5> for MlDsa65Params {
    const TAU: usize = 49;
    const LAMBDA: usize = 192;
    const GAMMA1: i32 = 1 << 19;
    const GAMMA2: i32 = (8380417 - 1) / 32;
    const ETA: i32 = 4;
    const BETA: i32 = 196;
    const OMEGA: usize = 55;

    type Seed = [u8; 32];
    type PrivateKey = [u8; 4032];
    type PublicKey = [u8; 1952];
    type Signature = [u8; 3309];
}

impl MlDsaParams<8, 7> for MlDsa87Params {
    const TAU: usize = 60;
    const LAMBDA: usize = 256;
    const GAMMA1: i32 = 1 << 19;
    const GAMMA2: i32 = (8380417 - 1) / 32;
    const ETA: i32 = 2;
    const BETA: i32 = 120;
    const OMEGA: usize = 75;

    type Seed = [u8; 32];
    type PrivateKey = [u8; 4896];
    type PublicKey = [u8; 2592];
    type Signature = [u8; 4627];
}

type MlDsa44Core = MlDsa<4, 4, MlDsa44Params, MlDsaNtt, Shake256, Shake128>;

type MlDsa65Core = MlDsa<6, 5, MlDsa65Params, MlDsaNtt, Shake256, Shake128>;

type MlDsa87Core = MlDsa<8, 7, MlDsa87Params, MlDsaNtt, Shake256, Shake128>;

#[cfg(feature = "hazmat")]
type MlDsa44WithCore<P> = MlDsa<4, 4, MlDsa44Params, MlDsaNtt, Shake256With<P>, Shake128With<P>>;

#[cfg(feature = "hazmat")]
type MlDsa65WithCore<P> = MlDsa<6, 5, MlDsa65Params, MlDsaNtt, Shake256With<P>, Shake128With<P>>;

#[cfg(feature = "hazmat")]
type MlDsa87WithCore<P> = MlDsa<8, 7, MlDsa87Params, MlDsaNtt, Shake256With<P>, Shake128With<P>>;

pub trait MlDsaArithmetic {
    fn reduce_poly(w: &mut [i32; 256]) {
        MlDsaNtt::reduce_poly(w);
    }

    fn ntt(w: &mut [i32; 256]);

    fn inverse_ntt(w: &mut [i32; 256]);

    fn multiply_ntt(a: &[i32; 256], b: &[i32; 256], w: &mut [i32; 256]);

    fn multiply_accumulate_ntt<const L: usize>(
        row: &[[i32; 256]; L],
        v: &[[i32; 256]; L],
        w: &mut [i32; 256],
    ) {
        let mut product = Wiped::new([0i32; 256]);
        *w = [0; 256];
        for (a, b) in row.iter().zip(v) {
            Self::multiply_ntt(a, b, &mut product);
            for (w, &product) in w.iter_mut().zip(product.iter()) {
                *w += product;
            }
        }
        Self::reduce_poly(w);
    }
}

pub struct MlDsaNtt;

impl MlDsaArithmetic for MlDsaNtt {
    fn reduce_poly(w: &mut [i32; 256]) {
        let negative = Choices::nonzero(|i| {
            w[i] = Self::reduce(w[i]);
            w[i] >> 31
        });
        negative.assign_with(w, |a| a + Self::Q);
    }

    // Algorithm 41
    fn ntt(w: &mut [i32; 256]) {
        Self::ntt_layer::<128>(w, &Self::ZETAS[1..2]);
        Self::ntt_layer::<64>(w, &Self::ZETAS[2..4]);
        Self::ntt_layer::<32>(w, &Self::ZETAS[4..8]);
        Self::ntt_layer::<16>(w, &Self::ZETAS[8..16]);
        Self::ntt_layer::<8>(w, &Self::ZETAS[16..32]);
        Self::ntt_layer::<4>(w, &Self::ZETAS[32..64]);
        Self::ntt_layer::<2>(w, &Self::ZETAS[64..128]);
        Self::ntt_layer::<1>(w, &Self::ZETAS[128..256]);
        Self::reduce_poly(w);
    }

    // Algorithm 42
    fn inverse_ntt(w: &mut [i32; 256]) {
        Self::inverse_ntt_layer::<1>(w, &Self::ZETAS[128..256]);
        Self::inverse_ntt_layer::<2>(w, &Self::ZETAS[64..128]);
        Self::inverse_ntt_layer::<4>(w, &Self::ZETAS[32..64]);
        Self::inverse_ntt_layer::<8>(w, &Self::ZETAS[16..32]);
        Self::inverse_ntt_layer::<16>(w, &Self::ZETAS[8..16]);
        Self::inverse_ntt_layer::<32>(w, &Self::ZETAS[4..8]);
        Self::inverse_ntt_layer::<64>(w, &Self::ZETAS[2..4]);
        Self::inverse_ntt_layer::<128>(w, &Self::ZETAS[1..2]);
        for a in w.iter_mut() {
            *a = Self::montgomery_multiply_twisted(
                Self::INVERSE_NTT_SCALE,
                Self::INVERSE_NTT_SCALE_TWISTED,
                *a,
            );
        }
        Self::reduce_poly(w);
    }

    // Algorithm 45
    fn multiply_ntt(a: &[i32; 256], b: &[i32; 256], w: &mut [i32; 256]) {
        for ((w, &a), &b) in w.iter_mut().zip(a).zip(b) {
            *w = Self::montgomery_multiply(Self::montgomery_multiply(a, b), Self::R2);
        }
        Self::reduce_poly(w);
    }

    fn multiply_accumulate_ntt<const L: usize>(
        row: &[[i32; 256]; L],
        v: &[[i32; 256]; L],
        w: &mut [i32; 256],
    ) {
        for (j, w) in w.iter_mut().enumerate() {
            let mut sum = 0i64;
            for (a, b) in row.iter().zip(v) {
                sum += i64::from(a[j]) * i64::from(b[j]);
            }
            *w = Self::montgomery_multiply(Self::montgomery_reduce(sum), Self::R2);
        }
        Self::reduce_poly(w);
    }
}

impl MlDsaNtt {
    const Q: i32 = 8380417;
    const R2: i32 = Self::montgomery_form(Self::montgomery_form(1));
    const QINV: i32 = 58728449;
    const INVERSE_NTT_SCALE: i32 = Self::montgomery_form(8347681);
    const INVERSE_NTT_SCALE_TWISTED: i32 = Self::INVERSE_NTT_SCALE.wrapping_mul(Self::QINV);
    const ZETAS: [[i32; 2]; 256] = {
        let mut zetas = [[0i32; 2]; 256];
        let mut m = 0;
        while m < 256 {
            let zeta = Self::zeta_power(Self::bit_rev8(m));
            zetas[m] = [zeta, zeta.wrapping_mul(Self::QINV)];
            m += 1;
        }
        zetas
    };

    fn ntt_layer<const LEN: usize>(w: &mut [i32; 256], zetas: &[[i32; 2]]) {
        let (halves, _) = w.as_chunks_mut::<LEN>();
        let (blocks, _) = halves.as_chunks_mut::<2>();
        for ([lower, upper], &[zeta, zeta_twisted]) in blocks.iter_mut().zip(zetas) {
            for (a, b) in lower.iter_mut().zip(upper.iter_mut()) {
                let t = Self::montgomery_multiply_twisted(zeta, zeta_twisted, *b);
                *b = *a - t;
                *a += t;
            }
        }
    }

    fn inverse_ntt_layer<const LEN: usize>(w: &mut [i32; 256], zetas: &[[i32; 2]]) {
        let (halves, _) = w.as_chunks_mut::<LEN>();
        let (blocks, _) = halves.as_chunks_mut::<2>();
        for ([lower, upper], &[zeta, zeta_twisted]) in blocks.iter_mut().zip(zetas.iter().rev()) {
            for (a, b) in lower.iter_mut().zip(upper.iter_mut()) {
                let t = *a;
                *a = t + *b;
                *b = Self::montgomery_multiply_twisted(-zeta, zeta_twisted.wrapping_neg(), t - *b);
            }
        }
    }

    // Algorithm 43
    const fn bit_rev8(m: usize) -> usize {
        (m as u8).reverse_bits() as usize
    }

    // Algorithm 49
    const fn montgomery_reduce(a: i64) -> i32 {
        let t = (a as i32).wrapping_mul(Self::QINV);
        ((a - t as i64 * Self::Q as i64) >> 32) as i32
    }

    const fn montgomery_multiply(a: i32, b: i32) -> i32 {
        Self::montgomery_reduce(a as i64 * b as i64)
    }

    fn montgomery_multiply_twisted(a: i32, a_twisted: i32, b: i32) -> i32 {
        Self::multiply_high(a, b) - Self::multiply_high(a_twisted.wrapping_mul(b), Self::Q)
    }

    fn multiply_high(a: i32, b: i32) -> i32 {
        ((i64::from(a) * i64::from(b)) >> 32) as i32
    }

    const fn montgomery_form(a: i32) -> i32 {
        ((a as u64 * (1 << 32)) % Self::Q as u64) as i32
    }

    const fn zeta_power(exponent: usize) -> i32 {
        let mut power = Self::montgomery_form(1);
        let mut k = 0;
        while k < exponent {
            power = Self::montgomery_multiply(power, Self::montgomery_form(1753));
            k += 1;
        }
        power
    }

    const fn reduce(a: i32) -> i32 {
        a - ((a + (1 << 22)) >> 23) * Self::Q
    }
}

struct MlDsa<const K: usize, const L: usize, P, A, H, G>
where
    P: MlDsaParams<K, L>,
    A: MlDsaArithmetic,
    H: Xof<Block = [u8; 136]>,
    G: Xof<Block = [u8; 168]>,
{
    _marker: PhantomData<(P, A, H, G)>,
}

impl<const K: usize, const L: usize, P, A, H, G> MlDsa<K, L, P, A, H, G>
where
    P: MlDsaParams<K, L>,
    A: MlDsaArithmetic,
    H: Xof<Block = [u8; 136]>,
    G: Xof<Block = [u8; 168]>,
{
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut P::PrivateKey,
        public_key: &mut P::PublicKey,
    ) -> Result<(), Error> {
        let mut seed = Wiped::new(P::Seed::new());
        rng.fill(seed.as_mut())
            .inspect_err(|_| wipe(private_key.as_mut()))?;
        Self::key_pair(&seed, private_key, public_key);
        Ok(())
    }

    pub fn key_pair(
        seed: &P::Seed,
        private_key: &mut P::PrivateKey,
        public_key: &mut P::PublicKey,
    ) {
        Self::key_gen_internal(seed.as_ref(), public_key.as_mut(), private_key.as_mut());
    }

    pub fn public_key(private_key: &P::PrivateKey, public_key: &mut P::PublicKey) {
        let [rho, _, _, s1_bytes, s2_bytes, _] = Self::sk_parts(private_key.as_ref());
        let mut s1 = Wiped::new([[0i32; 256]; L]);
        let mut s2 = Wiped::new([[0i32; 256]; K]);
        Self::unpack_s(s1_bytes, &mut s1);
        Self::unpack_s(s2_bytes, &mut s2);
        let mut t = Wiped::new([[0i32; 256]; K]);
        Self::compute_t(rho, &mut s1, &s2, &mut t);
        let mut t1 = [0i32; 256];
        Self::pk_encode(rho, &mut t, &mut t1, public_key.as_mut());
    }

    pub fn sign(
        private_key: &P::PrivateKey,
        message: &[u8],
        rng: &mut impl CryptoRng,
        signature: &mut P::Signature,
    ) -> Result<(), Error> {
        let mut rnd = Wiped::new([0u8; 32]);
        rng.fill(rnd.as_mut())?;
        Self::sign_internal(
            private_key.as_ref(),
            &[&[0, 0], message],
            rnd.as_ref(),
            signature.as_mut(),
        );
        Ok(())
    }

    pub fn sign_deterministic(
        private_key: &P::PrivateKey,
        message: &[u8],
        signature: &mut P::Signature,
    ) {
        Self::sign_internal(
            private_key.as_ref(),
            &[&[0, 0], message],
            &[0; 32],
            signature.as_mut(),
        );
    }

    pub fn sign_with_context(
        private_key: &P::PrivateKey,
        message: &[u8],
        context: &[u8],
        rng: &mut impl CryptoRng,
        signature: &mut P::Signature,
    ) -> Result<(), Error> {
        let domain = Self::domain(context).ok_or(Error::Misuse)?;
        let mut rnd = Wiped::new([0u8; 32]);
        rng.fill(rnd.as_mut())?;
        Self::sign_internal(
            private_key.as_ref(),
            &[&domain, context, message],
            rnd.as_ref(),
            signature.as_mut(),
        );
        Ok(())
    }

    pub fn sign_deterministic_with_context(
        private_key: &P::PrivateKey,
        message: &[u8],
        context: &[u8],
        signature: &mut P::Signature,
    ) -> Result<(), Error> {
        let domain = Self::domain(context).ok_or(Error::Misuse)?;
        Self::sign_internal(
            private_key.as_ref(),
            &[&domain, context, message],
            &[0; 32],
            signature.as_mut(),
        );
        Ok(())
    }

    #[cfg(feature = "hazmat")]
    pub fn sign_external_mu(
        private_key: &P::PrivateKey,
        mu: &[u8; 64],
        rng: &mut impl CryptoRng,
        signature: &mut P::Signature,
    ) -> Result<(), Error> {
        let mut rnd = Wiped::new([0u8; 32]);
        rng.fill(rnd.as_mut())?;
        Self::sign_internal_mu(private_key.as_ref(), mu, rnd.as_ref(), signature.as_mut());
        Ok(())
    }

    #[cfg(feature = "hazmat")]
    pub fn sign_deterministic_external_mu(
        private_key: &P::PrivateKey,
        mu: &[u8; 64],
        signature: &mut P::Signature,
    ) {
        Self::sign_internal_mu(private_key.as_ref(), mu, &[0; 32], signature.as_mut());
    }

    pub fn verify(
        public_key: &P::PublicKey,
        message: &[u8],
        signature: &P::Signature,
    ) -> Result<(), Error> {
        Self::verify_internal(public_key.as_ref(), &[&[0, 0], message], signature.as_ref())
    }

    pub fn verify_with_context(
        public_key: &P::PublicKey,
        message: &[u8],
        context: &[u8],
        signature: &P::Signature,
    ) -> Result<(), Error> {
        let domain = Self::domain(context).ok_or(Error::Misuse)?;
        Self::verify_internal(
            public_key.as_ref(),
            &[&domain, context, message],
            signature.as_ref(),
        )
    }
}

impl<const K: usize, const L: usize, P, A, H, G> MlDsa<K, L, P, A, H, G>
where
    P: MlDsaParams<K, L>,
    A: MlDsaArithmetic,
    H: Xof<Block = [u8; 136]>,
    G: Xof<Block = [u8; 168]>,
{
    const D: usize = 13;
    const W1_BOUND: i32 = (MlDsaNtt::Q - 1) / (2 * P::GAMMA2) - 1;
    const DECOMPOSE_MULTIPLIER: u64 = (1u64 << 48).div_ceil(2 * P::GAMMA2 as u64);

    fn domain(context: &[u8]) -> Option<[u8; 2]> {
        (context.len() <= 255).then_some([0, context.len() as u8])
    }

    // Algorithm 6
    fn key_gen_internal(xi: &[u8], pk: &mut [u8], sk: &mut [u8]) {
        let mut seeds = Wiped::new([0u8; 128]);
        let mut xof = H::new();
        xof.update(xi);
        xof.update(&[K as u8, L as u8]);
        xof.finalize_into(seeds.as_mut());
        let (rho, rest) = seeds.split_at(32);
        let (rho_prime, k) = rest.split_at(64);
        let mut s1 = Wiped::new([[0i32; 256]; L]);
        let mut s2 = Wiped::new([[0i32; 256]; K]);
        Self::expand_s(rho_prime, &mut s1, &mut s2);
        let [rho_bytes, k_bytes, tr_bytes, s1_bytes, s2_bytes, t0_bytes] = Self::sk_parts_mut(sk);
        rho_bytes.copy_from_slice(rho);
        k_bytes.copy_from_slice(k);
        Self::pack_s(&s1, s1_bytes);
        Self::pack_s(&s2, s2_bytes);
        let mut t = Wiped::new([[0i32; 256]; K]);
        Self::compute_t(rho, &mut s1, &s2, &mut t);
        let mut t1 = [0i32; 256];
        Self::pk_encode(rho, &mut t, &mut t1, pk);
        H::digest(pk, tr_bytes);
        Self::pack_t0(&t, t0_bytes);
    }

    fn compute_t(
        rho: &[u8],
        s1: &mut [[i32; 256]; L],
        s2: &[[i32; 256]; K],
        t: &mut [[i32; 256]; K],
    ) {
        for s in s1.iter_mut() {
            A::reduce_poly(s);
            A::ntt(s);
        }
        Self::expand_a_vector_ntt(rho, s1, t);
        for t in t.iter_mut() {
            A::inverse_ntt(t);
        }
        Self::add_vector_ntt(t, s2);
    }

    // Algorithm 7
    fn sign_internal(sk: &[u8], m_prime: &[&[u8]], rnd: &[u8], signature: &mut [u8]) {
        let [_, _, tr, _, _, _] = Self::sk_parts(sk);
        let mut mu = Wiped::new([0u8; 64]);
        let mut xof = H::new();
        xof.update(tr);
        for part in m_prime {
            xof.update(part);
        }
        xof.finalize_into(mu.as_mut());
        Self::sign_internal_mu(sk, &mu, rnd, signature);
    }

    #[allow(clippy::too_many_lines)]
    fn sign_internal_mu(sk: &[u8], mu: &[u8; 64], rnd: &[u8], signature: &mut [u8]) {
        let mut product = Wiped::new([0i32; 256]);
        let mut operand = Wiped::new([0i32; 256]);
        let mut z = Wiped::new([[0i32; 256]; L]);
        let mut w = Wiped::new([[0i32; 256]; K]);
        let mut w1_bytes = [0u8; 192];
        let mut c_tilde = [0u8; 64];
        let mut c_hat = [0i32; 256];
        let mut h = [[0u8; 32]; K];
        let mut negated_ct0 = Wiped::new([0i32; 256]);
        let mut r = Wiped::new([0i32; 256]);
        let mut hints = [0u8; 256];
        let [rho, k, _, s1_bytes, s2_bytes, t0_bytes] = Self::sk_parts(sk);
        let mut s1_hat = Wiped::new([[0u8; 768]; L]);
        let mut s2_hat = Wiped::new([[0u8; 768]; K]);
        Self::unpack_s_ntt(s1_bytes, &mut product, &mut s1_hat);
        Self::unpack_s_ntt(s2_bytes, &mut product, &mut s2_hat);
        let mut rho_double_prime = Wiped::new([0u8; 64]);
        let mut xof = H::new();
        xof.update(k);
        xof.update(rnd);
        xof.update(mu);
        xof.finalize_into(rho_double_prime.as_mut());
        let mut a_hat = [[[0u8; 768]; L]; K];
        Self::expand_a(rho, &mut a_hat);
        let mut kappa = 0;
        let w1_size = Self::packed_size(Self::W1_BOUND);
        let t0_size = Self::packed_size((1 << Self::D) - 1);
        loop {
            Self::expand_mask(rho_double_prime.as_ref(), kappa, &mut z);
            kappa += L as u16;
            for y in z.iter_mut() {
                A::reduce_poly(y);
                A::ntt(y);
            }
            Self::matrix_vector_ntt(&a_hat, &z, &mut w);
            let mut xof = H::new();
            xof.update(mu);
            for w in w.iter_mut() {
                A::inverse_ntt(w);
                let w1 = &mut *product;
                Self::high_bits(w, w1);
                Self::simple_bit_pack(w1, Self::W1_BOUND, &mut w1_bytes[..w1_size]);
                xof.update(&w1_bytes[..w1_size]);
            }
            xof.finalize_into(&mut c_tilde[..P::LAMBDA / 4]);
            Self::sample_in_ball(&c_tilde[..P::LAMBDA / 4], &mut c_hat);
            A::reduce_poly(&mut c_hat);
            A::ntt(&mut c_hat);
            for (z, s1) in z.iter_mut().zip(s1_hat.iter()) {
                Self::unpack_poly(s1, &mut operand);
                A::multiply_ntt(&c_hat, &operand, &mut product);
                Self::add_ntt(z, &product);
                A::inverse_ntt(z);
            }
            if Self::norm_exceeds(&z, P::GAMMA1 - P::BETA) {
                continue;
            }
            for (w, s2) in w.iter_mut().zip(s2_hat.iter()) {
                Self::unpack_poly(s2, &mut operand);
                A::multiply_ntt(&c_hat, &operand, &mut product);
                A::inverse_ntt(&mut product);
                for (w, &cs2) in w.iter_mut().zip(product.iter()) {
                    *w -= cs2;
                }
            }
            let mut r0_bound = Choice::FALSE;
            for w in w.iter() {
                let r0 = &mut *operand;
                Self::low_bits(w, r0);
                A::reduce_poly(r0);
                r0_bound |= Self::norm_exceeds_poly(r0, P::GAMMA2 - P::BETA);
            }
            if r0_bound.to_bool() {
                continue;
            }
            let mut ones = 0;
            let mut ct0_bound = Choice::FALSE;
            for ((h, t0), w) in h
                .iter_mut()
                .zip(t0_bytes.chunks_exact(t0_size))
                .zip(w.iter())
            {
                let t0_hat = &mut *operand;
                Self::bit_unpack(t0, (1 << (Self::D - 1)) - 1, 1 << (Self::D - 1), t0_hat);
                A::reduce_poly(t0_hat);
                A::ntt(t0_hat);
                let ct0 = &mut *product;
                A::multiply_ntt(&c_hat, t0_hat, ct0);
                A::inverse_ntt(ct0);
                *h = [0; 32];
                negated_ct0.copy_from_slice(ct0);
                r.copy_from_slice(w);
                for (z, r) in negated_ct0.iter_mut().zip(r.iter_mut()) {
                    *r += *z;
                    *z = -*z;
                }
                hints.fill(0);
                Self::make_hint(&negated_ct0, &r).assign_with(&mut hints, |_| 1);
                for (j, &hint) in hints.iter().enumerate() {
                    h[j / 8] |= hint << (j % 8);
                    ones += usize::from(hint);
                }
                ct0_bound |= Self::norm_exceeds_poly(ct0, P::GAMMA2);
            }
            if (!ct0_bound & !Choice::less_than(P::OMEGA, ones)).to_bool() {
                break;
            }
        }
        for z in z.iter_mut() {
            Self::centered(z);
        }
        Self::sig_encode(&c_tilde[..P::LAMBDA / 4], &z, &h, signature);
    }

    // Algorithm 8
    fn verify_internal(pk: &[u8], m_prime: &[&[u8]], signature: &[u8]) -> Result<(), Error> {
        let mut product = [0i32; 256];
        let mut t1 = [[0i32; 256]; K];
        let rho = Self::pk_decode(pk, &mut t1);
        let mut z = [[0i32; 256]; L];
        let mut h = [[0u8; 32]; K];
        let c_tilde = Self::sig_decode(signature, &mut z, &mut h).ok_or(Error::Verification)?;
        let mut tr = [0u8; 64];
        H::digest(pk, &mut tr);
        let mut mu = [0u8; 64];
        let mut xof = H::new();
        xof.update(&tr);
        for part in m_prime {
            xof.update(part);
        }
        xof.finalize_into(&mut mu);
        for z in &mut z {
            A::reduce_poly(z);
        }
        let z_bound = Self::norm_exceeds(&z, P::GAMMA1 - P::BETA);
        let mut c_hat = [0i32; 256];
        Self::sample_in_ball(c_tilde, &mut c_hat);
        A::reduce_poly(&mut c_hat);
        A::ntt(&mut c_hat);
        for z in &mut z {
            A::ntt(z);
        }
        let mut w = [[0i32; 256]; K];
        Self::expand_a_vector_ntt(rho, &z, &mut w);
        for t1 in &mut t1 {
            for x in t1.iter_mut() {
                *x <<= Self::D;
            }
            A::ntt(t1);
        }
        for (w, t1) in w.iter_mut().zip(&t1) {
            A::multiply_ntt(&c_hat, t1, &mut product);
            for (w, &ct1) in w.iter_mut().zip(&product) {
                *w -= ct1;
            }
            A::reduce_poly(w);
            A::inverse_ntt(w);
        }
        for (w, h) in w.iter_mut().zip(&h) {
            Self::use_hint(h, w);
        }
        let w1 = &w;
        let mut w1_bytes = [0u8; 1024];
        let w1_size = K * Self::packed_size(Self::W1_BOUND);
        Self::w1_encode(w1, &mut w1_bytes[..w1_size]);
        let mut c_tilde_prime = [0u8; 64];
        let mut xof = H::new();
        xof.update(&mu);
        xof.update(&w1_bytes[..w1_size]);
        xof.finalize_into(&mut c_tilde_prime[..P::LAMBDA / 4]);
        if !z_bound & ct_eq(c_tilde, &c_tilde_prime[..P::LAMBDA / 4]) {
            Ok(())
        } else {
            Err(Error::Verification)
        }
    }

    // Algorithm 14
    fn coeff_from_three_bytes(b0: u8, b1: u8, b2: u8) -> Option<i32> {
        let z = 65536 * i32::from(b2 % 128) + 256 * i32::from(b1) + i32::from(b0);
        Choice::less_than(z as u32, MlDsaNtt::Q as u32)
            .to_bool()
            .then_some(z)
    }

    // Algorithm 15
    fn coeff_from_half_byte(b: u8) -> Option<i32> {
        let bound = if P::ETA == 2 { 15 } else { 9 };
        Choice::less_than(b, bound).to_bool().then(|| {
            if P::ETA == 2 {
                let b = Choice::less_than(b, 10).select(b.wrapping_sub(10), b);
                let b = Choice::less_than(b, 5).select(b.wrapping_sub(5), b);
                2 - i32::from(b)
            } else {
                4 - i32::from(b)
            }
        })
    }

    // Algorithm 16
    fn simple_bit_pack(w: &[i32; 256], b: i32, bytes: &mut [u8]) {
        Self::bit_pack_with(w, b, bytes, |x| x);
    }

    // Algorithm 17
    fn bit_pack(w: &[i32; 256], a: i32, b: i32, bytes: &mut [u8]) {
        Self::bit_pack_with(w, a + b, bytes, |x| b - x);
    }

    fn bit_pack_with(w: &[i32; 256], b: i32, bytes: &mut [u8], f: impl Fn(i32) -> i32) {
        let c = Self::bitlen(b);
        let (groups, _) = w.as_chunks::<8>();
        for (group, chunk) in groups.iter().zip(bytes.chunks_exact_mut(c)) {
            let mut packed = 0u32;
            let mut bits = 0;
            let mut chunk = chunk.iter_mut();
            for &x in group {
                packed |= (f(x) as u32) << bits;
                bits += c;
                while bits >= 8 {
                    if let Some(byte) = chunk.next() {
                        *byte = packed as u8;
                    }
                    packed >>= 8;
                    bits -= 8;
                }
            }
        }
    }

    // Algorithm 18
    fn simple_bit_unpack(bytes: &[u8], b: i32, w: &mut [i32; 256]) {
        let c = Self::bitlen(b);
        let mask = (1u32 << c) - 1;
        let (groups, _) = w.as_chunks_mut::<8>();
        for (group, chunk) in groups.iter_mut().zip(bytes.chunks_exact(c)) {
            let mut packed = 0u32;
            let mut bits = 0;
            let mut chunk = chunk.iter();
            for x in group.iter_mut() {
                while bits < c {
                    packed |= u32::from(chunk.next().copied().unwrap_or(0)) << bits;
                    bits += 8;
                }
                *x = (packed & mask) as i32;
                packed >>= c;
                bits -= c;
            }
        }
    }

    // Algorithm 19
    fn bit_unpack(bytes: &[u8], a: i32, b: i32, w: &mut [i32; 256]) {
        Self::simple_bit_unpack(bytes, a + b, w);
        for x in w.iter_mut() {
            *x = b - *x;
        }
    }

    // Algorithm 20
    fn hint_bit_pack(h: &[[u8; 32]; K], bytes: &mut [u8]) {
        bytes.fill(0);
        let mut index = 0;
        for (i, h) in h.iter().enumerate() {
            for j in 0..256 {
                if Choice::nonzero((h[j / 8] >> (j % 8)) & 1).to_bool() {
                    bytes[index] = j as u8;
                    index += 1;
                }
            }
            bytes[P::OMEGA + i] = index as u8;
        }
    }

    // Algorithm 21
    fn hint_bit_unpack(bytes: &[u8], h: &mut [[u8; 32]; K]) -> bool {
        *h = [[0; 32]; K];
        let mut index = 0;
        for (i, h) in h.iter_mut().enumerate() {
            let end = usize::from(bytes[P::OMEGA + i]);
            if end < index || end > P::OMEGA {
                return false;
            }
            let first = index;
            while index < end {
                if index > first && bytes[index - 1] >= bytes[index] {
                    return false;
                }
                let j = usize::from(bytes[index]);
                h[j / 8] |= 1 << (j % 8);
                index += 1;
            }
        }
        bytes[index..P::OMEGA].iter().all(|&y| y == 0)
    }

    // Algorithm 22
    fn pk_encode(rho: &[u8], t: &mut [[i32; 256]; K], t1: &mut [i32; 256], pk: &mut [u8]) {
        let (rho_bytes, t1_bytes) = pk.split_at_mut(32);
        let (t1_bytes, _) = t1_bytes.as_chunks_mut::<320>();
        rho_bytes.copy_from_slice(rho);
        for (t, bytes) in t.iter_mut().zip(t1_bytes) {
            Self::power2round(t, t1);
            Self::simple_bit_pack(t1, 1023, bytes);
        }
    }

    // Algorithm 23
    fn pk_decode<'a>(pk: &'a [u8], t1: &mut [[i32; 256]; K]) -> &'a [u8] {
        let (rho, t1_bytes) = pk.split_at(32);
        let (t1_bytes, _) = t1_bytes.as_chunks::<320>();
        for (t, bytes) in t1.iter_mut().zip(t1_bytes) {
            Self::simple_bit_unpack(bytes, 1023, t);
        }
        rho
    }

    // Algorithm 24
    const fn sk_parts_mut(sk: &mut [u8]) -> [&mut [u8]; 6] {
        let s_size = Self::packed_size(2 * P::ETA);
        let (rho, rest) = sk.split_at_mut(32);
        let (k, rest) = rest.split_at_mut(32);
        let (tr, rest) = rest.split_at_mut(64);
        let (s1, rest) = rest.split_at_mut(L * s_size);
        let (s2, t0) = rest.split_at_mut(K * s_size);
        [rho, k, tr, s1, s2, t0]
    }

    fn pack_s<const N: usize>(s: &[[i32; 256]; N], bytes: &mut [u8]) {
        let s_size = Self::packed_size(2 * P::ETA);
        for (s, bytes) in s.iter().zip(bytes.chunks_exact_mut(s_size)) {
            Self::bit_pack(s, P::ETA, P::ETA, bytes);
        }
    }

    fn pack_t0(t0: &[[i32; 256]; K], bytes: &mut [u8]) {
        let t0_size = Self::packed_size((1 << Self::D) - 1);
        for (t, bytes) in t0.iter().zip(bytes.chunks_exact_mut(t0_size)) {
            Self::bit_pack(t, (1 << (Self::D - 1)) - 1, 1 << (Self::D - 1), bytes);
        }
    }

    // Algorithm 25
    const fn sk_parts(sk: &[u8]) -> [&[u8]; 6] {
        let s_size = Self::packed_size(2 * P::ETA);
        let (rho, rest) = sk.split_at(32);
        let (k, rest) = rest.split_at(32);
        let (tr, rest) = rest.split_at(64);
        let (s1, rest) = rest.split_at(L * s_size);
        let (s2, t0) = rest.split_at(K * s_size);
        [rho, k, tr, s1, s2, t0]
    }

    fn unpack_s<const N: usize>(bytes: &[u8], s: &mut [[i32; 256]; N]) {
        let s_size = Self::packed_size(2 * P::ETA);
        for (s, bytes) in s.iter_mut().zip(bytes.chunks_exact(s_size)) {
            Self::bit_unpack(bytes, P::ETA, P::ETA, s);
        }
    }

    fn unpack_s_ntt<const N: usize>(bytes: &[u8], s: &mut [i32; 256], s_hat: &mut [[u8; 768]; N]) {
        let s_size = Self::packed_size(2 * P::ETA);
        for (s_hat, bytes) in s_hat.iter_mut().zip(bytes.chunks_exact(s_size)) {
            Self::bit_unpack(bytes, P::ETA, P::ETA, s);
            A::reduce_poly(s);
            A::ntt(s);
            Self::pack_poly(s, s_hat);
        }
    }

    // Algorithm 26
    fn sig_encode(c_tilde: &[u8], z: &[[i32; 256]; L], h: &[[u8; 32]; K], signature: &mut [u8]) {
        let z_size = Self::packed_size(2 * P::GAMMA1 - 1);
        let (c_bytes, rest) = signature.split_at_mut(P::LAMBDA / 4);
        let (z_bytes, h_bytes) = rest.split_at_mut(L * z_size);
        c_bytes.copy_from_slice(c_tilde);
        for (z, bytes) in z.iter().zip(z_bytes.chunks_exact_mut(z_size)) {
            Self::bit_pack(z, P::GAMMA1 - 1, P::GAMMA1, bytes);
        }
        Self::hint_bit_pack(h, h_bytes);
    }

    // Algorithm 27
    fn sig_decode<'a>(
        signature: &'a [u8],
        z: &mut [[i32; 256]; L],
        h: &mut [[u8; 32]; K],
    ) -> Option<&'a [u8]> {
        let z_size = Self::packed_size(2 * P::GAMMA1 - 1);
        let (c_tilde, rest) = signature.split_at(P::LAMBDA / 4);
        let (z_bytes, h_bytes) = rest.split_at(L * z_size);
        for (z, bytes) in z.iter_mut().zip(z_bytes.chunks_exact(z_size)) {
            Self::bit_unpack(bytes, P::GAMMA1 - 1, P::GAMMA1, z);
        }
        Self::hint_bit_unpack(h_bytes, h).then_some(c_tilde)
    }

    // Algorithm 28
    fn w1_encode(w1: &[[i32; 256]; K], bytes: &mut [u8]) {
        let size = Self::packed_size(Self::W1_BOUND);
        for (w, bytes) in w1.iter().zip(bytes.chunks_exact_mut(size)) {
            Self::simple_bit_pack(w, Self::W1_BOUND, bytes);
        }
    }

    // Algorithm 29
    fn sample_in_ball(rho: &[u8], c: &mut [i32; 256]) {
        *c = [0; 256];
        let mut xof = H::new();
        xof.update(rho);
        let mut s = [0u8; 8];
        xof.squeeze(&mut s);
        let h = u64::from_le_bytes(s);
        let mut j = [0u8; 1];
        for i in 256 - P::TAU..256 {
            xof.squeeze(&mut j);
            while Choice::less_than(i as u8, j[0]).to_bool() {
                xof.squeeze(&mut j);
            }
            let sign = 1 - 2 * ((h >> (i + P::TAU - 256)) & 1) as i32;
            let mut swapped = 0;
            for (k, coefficient) in c.iter_mut().enumerate().take(i + 1) {
                let is_j = Choice::eq(k as u8, j[0]);
                swapped = is_j.select(swapped, *coefficient);
                *coefficient = is_j.select(*coefficient, sign);
            }
            c[i] = Choice::eq(i as u8, j[0]).select(swapped, sign);
        }
    }

    // Algorithm 30
    fn rej_ntt_poly(rho: &[u8], s: u8, r: u8, a: &mut [i32; 256]) {
        let mut xof = G::new();
        xof.update(rho);
        xof.update(&[s, r]);
        let mut j = 0;
        while j < 256 {
            let mut block = [[0u8; 3]; 56];
            xof.squeeze(block.as_flattened_mut());
            for &[b0, b1, b2] in &block {
                if j < 256
                    && let Some(z) = Self::coeff_from_three_bytes(b0, b1, b2)
                {
                    a[j] = z;
                    j += 1;
                }
            }
        }
    }

    // Algorithm 31
    fn rej_bounded_poly(rho: &[u8], r: u16, a: &mut [i32; 256]) {
        let mut xof = H::new();
        xof.update(rho);
        xof.update(&r.to_le_bytes());
        let mut j = 0;
        while j < 256 {
            let mut block = Wiped::new([0u8; 136]);
            xof.squeeze(block.as_mut());
            let coefficients = block
                .iter()
                .flat_map(|&z| {
                    [
                        Self::coeff_from_half_byte(z % 16),
                        Self::coeff_from_half_byte(z / 16),
                    ]
                })
                .flatten();
            for z in coefficients {
                if j < 256 {
                    a[j] = z;
                    j += 1;
                }
            }
        }
    }

    // Algorithm 32
    fn expand_a(rho: &[u8], a_hat: &mut [[[u8; 768]; L]; K]) {
        let mut a = [0i32; 256];
        for (r, row) in a_hat.iter_mut().enumerate() {
            for (s, packed) in row.iter_mut().enumerate() {
                Self::rej_ntt_poly(rho, s as u8, r as u8, &mut a);
                Self::pack_poly(&a, packed);
            }
        }
    }

    // Algorithm 33
    fn expand_s(rho: &[u8], s1: &mut [[i32; 256]; L], s2: &mut [[i32; 256]; K]) {
        for (r, s) in s1.iter_mut().enumerate() {
            Self::rej_bounded_poly(rho, r as u16, s);
        }
        for (r, s) in s2.iter_mut().enumerate() {
            Self::rej_bounded_poly(rho, (L + r) as u16, s);
        }
    }

    // Algorithm 34
    fn expand_mask(rho: &[u8], mu: u16, y: &mut [[i32; 256]; L]) {
        let c = 1 + Self::bitlen(P::GAMMA1 - 1);
        let mut v = Wiped::new([0u8; 640]);
        for (r, y) in y.iter_mut().enumerate() {
            let mut xof = H::new();
            xof.update(rho);
            xof.update(&(mu + r as u16).to_le_bytes());
            xof.finalize_into(&mut v.as_mut()[..32 * c]);
            Self::bit_unpack(&v.as_ref()[..32 * c], P::GAMMA1 - 1, P::GAMMA1, y);
        }
    }

    // Algorithm 35
    fn power2round(t: &mut [i32; 256], t1: &mut [i32; 256]) {
        A::reduce_poly(t);
        for (t1, t) in t1.iter_mut().zip(t.iter()) {
            *t1 = t & ((1 << Self::D) - 1);
        }
        let high = Choices::less_than(|_| 1u32 << (Self::D - 1), |i| t1[i] as u32);
        high.assign_with(t1, |r0| r0 - (1 << Self::D));
        for (t1, t) in t1.iter_mut().zip(t.iter_mut()) {
            let t0 = *t1;
            *t1 = (*t - t0) >> Self::D;
            *t = t0;
        }
    }

    // Algorithm 36
    fn decompose(r: &mut [i32; 256], r1: &mut [i32; 256]) {
        A::reduce_poly(r);
        for (r1, r0) in r1.iter_mut().zip(r.iter_mut()) {
            *r1 = (((*r0 + P::GAMMA2 - 1) as u64 * Self::DECOMPOSE_MULTIPLIER) >> 48) as i32;
            *r0 -= *r1 * 2 * P::GAMMA2;
        }
        let corner = Choices::eq(|i| r1[i], |_| Self::W1_BOUND + 1);
        corner.assign_with(r1, |_| 0);
        corner.assign_with(r, |r0| r0 - 1);
    }

    // Algorithm 37
    fn high_bits(r: &[i32; 256], r1: &mut [i32; 256]) {
        let mut r0 = Wiped::new(*r);
        Self::decompose(&mut r0, r1);
    }

    // Algorithm 38
    fn low_bits(r: &[i32; 256], r0: &mut [i32; 256]) {
        let mut r1 = Wiped::new([0i32; 256]);
        *r0 = *r;
        Self::decompose(r0, &mut r1);
    }

    // Algorithm 39
    fn make_hint(z: &[i32; 256], r: &[i32; 256]) -> Choices<256> {
        let mut r_plus_z = Wiped::new(*r);
        for (r_plus_z, z) in r_plus_z.iter_mut().zip(z) {
            *r_plus_z += z;
        }
        let mut high = Wiped::new([0i32; 256]);
        let mut high_plus_z = Wiped::new([0i32; 256]);
        Self::high_bits(r, &mut high);
        Self::high_bits(&r_plus_z, &mut high_plus_z);
        !Choices::eq(|i| high[i], |i| high_plus_z[i])
    }

    // Algorithm 40
    fn use_hint(h: &[u8; 32], r: &mut [i32; 256]) {
        let m = (MlDsaNtt::Q - 1) / (2 * P::GAMMA2);
        let mut r1 = [0i32; 256];
        Self::decompose(r, &mut r1);
        for (j, r0) in r.iter_mut().enumerate() {
            let h = (h[j / 8] >> (j % 8)) & 1 != 0;
            *r0 = match (h, *r0 > 0) {
                (true, true) => (r1[j] + 1) % m,
                (true, false) => (r1[j] - 1).rem_euclid(m),
                (false, _) => r1[j],
            };
        }
    }

    // Algorithm 44
    fn add_ntt(a: &mut [i32; 256], b: &[i32; 256]) {
        for (a, b) in a.iter_mut().zip(b) {
            *a += b;
        }
        A::reduce_poly(a);
    }

    // Algorithm 46
    fn add_vector_ntt<const N: usize>(v: &mut [[i32; 256]; N], w: &[[i32; 256]; N]) {
        for (v, w) in v.iter_mut().zip(w) {
            Self::add_ntt(v, w);
        }
    }

    // Algorithm 48
    fn matrix_vector_ntt(
        a_hat: &[[[u8; 768]; L]; K],
        v: &[[i32; 256]; L],
        w: &mut [[i32; 256]; K],
    ) {
        let mut row = [[0i32; 256]; L];
        for (packed, w) in a_hat.iter().zip(w) {
            for (entry, packed) in row.iter_mut().zip(packed) {
                Self::unpack_poly(packed, entry);
            }
            A::multiply_accumulate_ntt(&row, v, w);
        }
    }

    fn expand_a_vector_ntt(rho: &[u8], v: &[[i32; 256]; L], w: &mut [[i32; 256]; K]) {
        let mut row = [[0i32; 256]; L];
        for (r, w) in w.iter_mut().enumerate() {
            for (s, a) in row.iter_mut().enumerate() {
                Self::rej_ntt_poly(rho, s as u8, r as u8, a);
            }
            A::multiply_accumulate_ntt(&row, v, w);
        }
    }

    fn pack_poly(w: &[i32; 256], packed: &mut [u8; 768]) {
        let mut w = Wiped::new(*w);
        A::reduce_poly(&mut w);
        let (coefficients, _) = packed.as_chunks_mut::<3>();
        for (packed, &x) in coefficients.iter_mut().zip(w.iter()) {
            let [b0, b1, b2, _] = x.to_le_bytes();
            *packed = [b0, b1, b2];
        }
    }

    fn unpack_poly(packed: &[u8; 768], w: &mut [i32; 256]) {
        let (coefficients, _) = packed.as_chunks::<3>();
        for (w, packed) in w.iter_mut().zip(coefficients) {
            *w = Self::unpack_coefficient(*packed);
        }
    }

    const fn unpack_coefficient(packed: [u8; 3]) -> i32 {
        i32::from_le_bytes([packed[0], packed[1], packed[2], 0])
    }

    const fn bitlen(b: i32) -> usize {
        (32 - b.leading_zeros()) as usize
    }

    const fn packed_size(b: i32) -> usize {
        32 * Self::bitlen(b)
    }

    fn centered(w: &mut [i32; 256]) {
        A::reduce_poly(w);
        let above = Choices::less_than(|_| ((MlDsaNtt::Q - 1) / 2) as u32, |i| w[i] as u32);
        above.assign_with(w, |a| a - MlDsaNtt::Q);
    }

    fn norm_exceeds<const M: usize>(v: &[[i32; 256]; M], bound: i32) -> bool {
        v.iter()
            .fold(Choice::FALSE, |exceeds, w| {
                exceeds | Self::norm_exceeds_poly(w, bound)
            })
            .to_bool()
    }

    fn norm_exceeds_poly(w: &[i32; 256], bound: i32) -> Choice {
        let within = Choices::<256>::less_than(
            |_| (MlDsaNtt::Q - 2 * bound) as u32,
            |i| (w[i] - bound) as u32,
        );
        (!within).any()
    }
}

impl Sealed for MlDsa44 {}

impl Sealed for MlDsa65 {}

impl Sealed for MlDsa87 {}

#[cfg(feature = "hazmat")]
impl<P> Sealed for MlDsa44With<P> where P: KeccakPermutation {}

#[cfg(feature = "hazmat")]
impl<P> Sealed for MlDsa65With<P> where P: KeccakPermutation {}

#[cfg(feature = "hazmat")]
impl<P> Sealed for MlDsa87With<P> where P: KeccakPermutation {}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{csprngs::ChaCha20Rng, hashes::Sha3_256},
        hex_literal::hex,
    };

    const MESSAGE: &[u8] = b"example";

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ml_dsa_44() {
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        let mut private_key = [0u8; 2560];
        let mut public_key = [0u8; 1312];
        MlDsa44::generate_key_pair(&mut rng, &mut private_key, &mut public_key).unwrap();
        let mut computed = [0u8; 32];
        Sha3_256::digest(private_key.as_ref(), &mut computed);
        assert_eq!(
            computed,
            hex!("2a53271a0792dc8527cd6a26a500e833647f57d5ce32bdc6b0465b2c911a1094")
        );
        let mut computed = [0u8; 32];
        Sha3_256::digest(&public_key, &mut computed);
        assert_eq!(
            computed,
            hex!("7531823c328891e2037e3fde929cef597506b3d684f18a9a4446320c5c5245c9")
        );
        let mut computed = [0u8; 1312];
        MlDsa44::public_key(&private_key, &mut computed);
        assert_eq!(computed, public_key);
        let mut signature = [0u8; 2420];
        MlDsa44::sign(&private_key, MESSAGE, &mut rng, &mut signature).unwrap();
        let mut computed = [0u8; 32];
        Sha3_256::digest(&signature, &mut computed);
        assert_eq!(
            computed,
            hex!("82f680b1d2bb03e60ee4c20322cd03c6a146932df7984a0ec7d5e7aa350a271e")
        );
        MlDsa44::verify(&public_key, MESSAGE, &signature).unwrap();
        let mut signature = [0u8; 2420];
        MlDsa44::sign_deterministic(&private_key, MESSAGE, &mut signature);
        let mut computed = [0u8; 32];
        Sha3_256::digest(&signature, &mut computed);
        assert_eq!(
            computed,
            hex!("84ac426c24b8f9ef126efd628b77c1fb02136ccf0f5ebcd29a708a6062b247e4")
        );
        MlDsa44::verify(&public_key, MESSAGE, &signature).unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ml_dsa_44_context() {
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        let mut private_key = [0u8; 2560];
        let mut public_key = [0u8; 1312];
        MlDsa44::generate_key_pair(&mut rng, &mut private_key, &mut public_key).unwrap();
        let context = b"context";
        let mut signature = [0u8; 2420];
        MlDsa44::sign_with_context(&private_key, MESSAGE, context, &mut rng, &mut signature)
            .expect("Context fits");
        MlDsa44::verify_with_context(&public_key, MESSAGE, context, &signature).unwrap();
        assert_eq!(
            MlDsa44::verify_with_context(&public_key, MESSAGE, b"", &signature),
            Err(Error::Verification)
        );
        assert_eq!(
            MlDsa44::verify(&public_key, MESSAGE, &signature),
            Err(Error::Verification)
        );
        let mut signature = [0u8; 2420];
        MlDsa44::sign_deterministic_with_context(&private_key, MESSAGE, context, &mut signature)
            .expect("Context fits");
        let mut computed = [0u8; 32];
        Sha3_256::digest(&signature, &mut computed);
        assert_eq!(
            computed,
            hex!("814e5a2a005de3e4a3598148a2545c2f804452f5e67b67ede27e6ec67304f6a8")
        );
        MlDsa44::verify_with_context(&public_key, MESSAGE, context, &signature).unwrap();
        let mut signature = [0u8; 2420];
        MlDsa44::sign_deterministic_with_context(&private_key, MESSAGE, b"", &mut signature)
            .unwrap();
        let mut computed = [0u8; 2420];
        MlDsa44::sign_deterministic(&private_key, MESSAGE, &mut computed);
        assert_eq!(signature, computed);
        let context = [0u8; 256];
        let mut computed = [0u8; 2420];
        assert_eq!(
            MlDsa44::sign_deterministic_with_context(
                &private_key,
                MESSAGE,
                &context,
                &mut computed
            )
            .unwrap_err(),
            Error::Misuse
        );
        let mut computed = [0u8; 2420];
        assert_eq!(
            MlDsa44::sign_with_context(&private_key, MESSAGE, &context, &mut rng, &mut computed)
                .unwrap_err(),
            Error::Misuse
        );
        let mut computed = [0u8; 2420];
        MlDsa44::sign_deterministic(&private_key, MESSAGE, &mut computed);
        assert_eq!(
            MlDsa44::verify_with_context(&public_key, MESSAGE, &context, &computed),
            Err(Error::Misuse)
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ml_dsa_65() {
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        let mut private_key = [0u8; 4032];
        let mut public_key = [0u8; 1952];
        MlDsa65::generate_key_pair(&mut rng, &mut private_key, &mut public_key).unwrap();
        let mut computed = [0u8; 32];
        Sha3_256::digest(private_key.as_ref(), &mut computed);
        assert_eq!(
            computed,
            hex!("31007b09c799569f7ea3c16605104066ac33ae02ad8551ca6b595e1ead1f1ac5")
        );
        let mut computed = [0u8; 32];
        Sha3_256::digest(&public_key, &mut computed);
        assert_eq!(
            computed,
            hex!("55c5ce17bbbe51aa3aa81b6f60c28417068c0f73658074f28e41408138694460")
        );
        let mut computed = [0u8; 1952];
        MlDsa65::public_key(&private_key, &mut computed);
        assert_eq!(computed, public_key);
        let mut signature = [0u8; 3309];
        MlDsa65::sign(&private_key, MESSAGE, &mut rng, &mut signature).unwrap();
        let mut computed = [0u8; 32];
        Sha3_256::digest(&signature, &mut computed);
        assert_eq!(
            computed,
            hex!("4575e0ac2c119b44ee64f4c1b326439ccd6c5625896f01dad9ff86c7400cfa6f")
        );
        MlDsa65::verify(&public_key, MESSAGE, &signature).unwrap();
        let mut signature = [0u8; 3309];
        MlDsa65::sign_deterministic(&private_key, MESSAGE, &mut signature);
        let mut computed = [0u8; 32];
        Sha3_256::digest(&signature, &mut computed);
        assert_eq!(
            computed,
            hex!("fb3a183cba57f2938296207636635956b6032dbb39fb5d604037a6916810b982")
        );
        MlDsa65::verify(&public_key, MESSAGE, &signature).unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_ml_dsa_87() {
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        let mut private_key = [0u8; 4896];
        let mut public_key = [0u8; 2592];
        MlDsa87::generate_key_pair(&mut rng, &mut private_key, &mut public_key).unwrap();
        let mut computed = [0u8; 32];
        Sha3_256::digest(private_key.as_ref(), &mut computed);
        assert_eq!(
            computed,
            hex!("7a158d508c2e1668ac322f8b58313903a8c0f7fabcc4c07e3b0950e76c805e5c")
        );
        let mut computed = [0u8; 32];
        Sha3_256::digest(&public_key, &mut computed);
        assert_eq!(
            computed,
            hex!("e71e245b70ccccfa98ced0540566f3c574f1dc734047cb25fe5286259e1d21ea")
        );
        let mut computed = [0u8; 2592];
        MlDsa87::public_key(&private_key, &mut computed);
        assert_eq!(computed, public_key);
        let mut signature = [0u8; 4627];
        MlDsa87::sign(&private_key, MESSAGE, &mut rng, &mut signature).unwrap();
        let mut computed = [0u8; 32];
        Sha3_256::digest(&signature, &mut computed);
        assert_eq!(
            computed,
            hex!("78458967ef612de55b68fd566b3b2754d74a9df7742f788ce07a505c5397e848")
        );
        MlDsa87::verify(&public_key, MESSAGE, &signature).unwrap();
        let mut signature = [0u8; 4627];
        MlDsa87::sign_deterministic(&private_key, MESSAGE, &mut signature);
        let mut computed = [0u8; 32];
        Sha3_256::digest(&signature, &mut computed);
        assert_eq!(
            computed,
            hex!("6ff3d4afec58ff4338f6d9255eefa299835cf27145f1cdf039dd4b649fcf2c3a")
        );
        MlDsa87::verify(&public_key, MESSAGE, &signature).unwrap();
    }
}
