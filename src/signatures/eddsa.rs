#![allow(non_snake_case)]
use {
    crate::{
        Error,
        elliptic_curves::{Edwards, EdwardsParams, EdwardsScalar, FieldElement},
        hashes::Hasher,
        memory::{Wiped, wipe},
        traits::{ByteArray, CryptoRng},
    },
    core::{marker::PhantomData, ops::Neg},
};

pub struct Eddsa<E, F, H, S>
where
    E: EdwardsScalar,
    F: FieldElement + EdwardsParams<F>,
    H: Hasher<Output = E::WideBytes>,
    S: ByteArray,
{
    _marker: PhantomData<(E, F, H, S)>,
}

impl<E, F, H, S> Eddsa<E, F, H, S>
where
    E: EdwardsScalar,
    F: FieldElement + EdwardsParams<F>,
    H: Hasher<Output = E::WideBytes>,
    S: ByteArray,
{
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut S,
        public_key: &mut F::Bytes,
    ) -> Result<(), Error> {
        let (s, _) =
            Self::private_key_components_mut(private_key).expect("private key size is correct");
        rng.fill(s).inspect_err(|_| wipe(private_key.as_mut()))?;
        Self::complete_key_pair(private_key, public_key);
        Ok(())
    }

    pub fn key_pair(seed: &E::SecretBytes, private_key: &mut S, public_key: &mut F::Bytes) {
        let (s, _) =
            Self::private_key_components_mut(private_key).expect("private key size is correct");
        s.copy_from_slice(seed.as_ref());
        Self::complete_key_pair(private_key, public_key);
    }

    pub fn public_key(private_key: &S, public_key: &mut F::Bytes) {
        let (_, A) = Self::read_private_key(private_key);
        public_key.as_mut().copy_from_slice(A);
    }

    pub fn sign(private_key: &S, message: &[u8], signature: &mut S) {
        Self::sign_message(private_key, 0, &[], message, signature);
    }

    pub fn verify(public_key: &F::Bytes, message: &[u8], signature: &S) -> Result<(), Error> {
        Self::verify_message(0, &[], message, public_key, signature)
    }
}

pub struct HashEddsa<E, F, H, S, P>
where
    E: EdwardsScalar,
    F: FieldElement + EdwardsParams<F>,
    H: Hasher<Output = E::WideBytes>,
    S: ByteArray,
    P: Hasher<Output = [u8; 64]>,
{
    prehash: P,
    _marker: PhantomData<(E, F, H, S)>,
}

impl<E, F, H, S, P> HashEddsa<E, F, H, S, P>
where
    E: EdwardsScalar,
    F: FieldElement + EdwardsParams<F>,
    H: Hasher<Output = E::WideBytes>,
    S: ByteArray,
    P: Hasher<Output = [u8; 64]>,
{
    pub fn new() -> Self {
        Self {
            prehash: P::new(),
            _marker: PhantomData,
        }
    }

    pub fn update(&mut self, message: &[u8]) {
        self.prehash.update(message);
    }

    pub fn sign(
        &mut self,
        private_key: &S,
        context: &[u8],
        signature: &mut S,
    ) -> Result<(), Error> {
        u8::try_from(context.len()).map_err(|_| Error::Misuse)?;
        let mut digest = P::Output::new();
        self.prehash.finalize_into(&mut digest);
        Eddsa::<E, F, H, S>::sign_message(private_key, 1, context, digest.as_ref(), signature);
        Ok(())
    }

    pub fn verify(
        &mut self,
        public_key: &F::Bytes,
        context: &[u8],
        signature: &S,
    ) -> Result<(), Error> {
        u8::try_from(context.len()).map_err(|_| Error::Misuse)?;
        let mut digest = P::Output::new();
        self.prehash.finalize_into(&mut digest);
        Eddsa::<E, F, H, S>::verify_message(1, context, digest.as_ref(), public_key, signature)
    }
}

impl<E, F, H, S, P> Default for HashEddsa<E, F, H, S, P>
where
    E: EdwardsScalar,
    F: FieldElement + EdwardsParams<F>,
    H: Hasher<Output = E::WideBytes>,
    S: ByteArray,
    P: Hasher<Output = [u8; 64]>,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<E, F, H, S> Eddsa<E, F, H, S>
where
    E: EdwardsScalar,
    F: FieldElement + EdwardsParams<F>,
    H: Hasher<Output = E::WideBytes>,
    S: ByteArray,
{
    const SEED_SIZE: usize = E::SecretBytes::SIZE;

    fn sign_message(
        private_key: &S,
        phflag: u8,
        context: &[u8],
        message: &[u8],
        signature: &mut S,
    ) {
        let (seed, A) = Self::read_private_key(private_key);
        let mut prefix = Wiped::new(E::SecretBytes::new());
        let a = Self::expand(seed, &mut prefix);
        let mut state = Self::hasher(phflag, context);
        state.update(prefix.as_ref());
        state.update(message);
        let mut digest = Wiped::new(E::WideBytes::new());
        state.finalize_into(&mut digest);
        let r = E::from(&*digest);
        let R = Edwards::<F, E>::mul_base(&r).compress();
        let mut state = Self::hasher(phflag, context);
        state.update(R.as_ref());
        state.update(A);
        state.update(message);
        state.finalize_into(&mut digest);
        let k = E::from(&*digest);
        let s = E::Bytes::from(&(r + k * a));
        Self::write_signature(&R, &s, signature);
    }

    fn verify_message(
        phflag: u8,
        context: &[u8],
        message: &[u8],
        public_key: &F::Bytes,
        signature: &S,
    ) -> Result<(), Error> {
        let (r, s) = Self::read_signature(signature);
        let valid_s = E::is_canonical(&s);
        let (A, valid_a) = Edwards::<F, E>::decompress(public_key);
        let (R, valid_r) = Edwards::<F, E>::decompress(&r);
        let small_order = A.has_small_order() | R.has_small_order();
        let mut state = Self::hasher(phflag, context);
        state.update(r.as_ref());
        state.update(public_key.as_ref());
        state.update(message);
        let mut digest = E::WideBytes::new();
        state.finalize_into(&mut digest);
        let k = E::from(&digest);
        let s = E::from(&s);
        let r2 = Edwards::<F, E>::vartime_double_base(&k, A.neg(), &s);
        let residue = R + r2.neg();
        if (residue.has_small_order() & valid_a & valid_r & valid_s & !small_order).to_bool() {
            Ok(())
        } else {
            Err(Error::Verification)
        }
    }

    fn hasher(phflag: u8, context: &[u8]) -> H {
        let mut state = H::new();
        if F::DOMAIN_PURE || phflag != 0 || !context.is_empty() {
            state.update(F::DOMAIN);
            state.update(&[phflag, context.len() as u8]);
            state.update(context);
        }
        state
    }

    fn expand(seed: &[u8], prefix: &mut E::SecretBytes) -> E {
        let mut digest = Wiped::new(E::WideBytes::new());
        let mut state = H::new();
        state.update(seed);
        state.finalize_into(&mut digest);
        let mut a = Wiped::new(E::SecretBytes::new());
        E::split(&digest, &mut a, prefix);
        E::clamp(&mut a);
        E::from(&*a)
    }

    fn complete_key_pair(private_key: &mut S, public_key: &mut F::Bytes) {
        let (s, A) =
            Self::private_key_components_mut(private_key).expect("private key size is correct");
        let mut prefix = Wiped::new(E::SecretBytes::new());
        let a = Self::expand(s, &mut prefix);
        *public_key = Edwards::<F, E>::mul_base(&a).compress();
        A.copy_from_slice(public_key.as_ref());
    }

    fn private_key_components_mut(private_key: &mut S) -> Option<(&mut [u8], &mut [u8])> {
        let (seed, public_key) = private_key.as_mut().split_at_mut_checked(Self::SEED_SIZE)?;
        (public_key.len() == F::Bytes::SIZE).then_some((seed, public_key))
    }

    fn read_private_key(private_key: &S) -> (&[u8], &[u8]) {
        private_key.as_ref().split_at(Self::SEED_SIZE)
    }

    fn write_signature(r_bytes: &F::Bytes, s_bytes: &E::Bytes, signature: &mut S) {
        let (r, s) =
            Self::signature_from_components_mut(signature).expect("Signature size is correct");
        r.copy_from_slice(r_bytes.as_ref());
        s.copy_from_slice(s_bytes.as_ref());
    }

    fn signature_from_components_mut(signature: &mut S) -> Option<(&mut [u8], &mut [u8])> {
        let (r, s) = signature.as_mut().split_at_mut_checked(F::Bytes::SIZE)?;
        (s.len() == E::Bytes::SIZE).then_some((r, s))
    }

    fn read_signature(signature: &S) -> (F::Bytes, E::Bytes) {
        let (r, s) = signature.as_ref().split_at(F::Bytes::SIZE);
        let r = F::Bytes::from_slice(r);
        let s = E::Bytes::from_slice(s);
        (r, s)
    }
}
