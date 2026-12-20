#![allow(non_snake_case)]
use {
    crate::{
        Error,
        constant_time::shift_right,
        csprngs::HmacDrbg,
        elliptic_curves::{FieldElement, Weierstrass, WeierstrassParams, WeierstrassScalar},
        hashes::Hasher,
        memory::{Wiped, wipe},
        traits::{ByteArray, CryptoRng},
    },
    core::{cmp::Ordering, marker::PhantomData},
};

pub struct Ecdsa<F, H, S, B>
where
    F: FieldElement + WeierstrassParams<F>,
    H: Hasher,
    S: WeierstrassScalar,
    B: ByteArray,
{
    _marker: PhantomData<(F, H, S, B)>,
}

impl<F, H, S, B> Ecdsa<F, H, S, B>
where
    F: FieldElement + WeierstrassParams<F>,
    H: Hasher,
    S: WeierstrassScalar,
    B: ByteArray,
{
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut S::Bytes,
        public_key: &mut F::PointBytes,
    ) -> Result<(), Error> {
        loop {
            rng.fill(private_key.as_mut())
                .inspect_err(|_| wipe(private_key.as_mut()))?;
            shift_right(private_key.as_mut(), Self::DISCARD_BITS);
            if Self::public_key(private_key, public_key).is_ok() {
                return Ok(());
            }
        }
    }

    pub fn public_key(private_key: &S::Bytes, public_key: &mut F::PointBytes) -> Result<(), Error> {
        let d = S::from_canonical(private_key).ok_or(Error::InvalidKey)?;
        *public_key = Weierstrass::<F, S>::mul_base(&d).compress();
        Ok(())
    }

    pub fn sign(private_key: &S::Bytes, message: &[u8], signature: &mut B) -> Result<(), Error> {
        let d = S::from_canonical(private_key).ok_or(Error::InvalidKey)?;
        let e = Self::message_representative(message);
        let d_bytes = Wiped::new(S::Bytes::from(&d));
        let e_bytes = S::Bytes::from(&e);
        let mut drbg = HmacDrbg::<H>::instantiate(d_bytes.as_ref(), e_bytes.as_ref());
        loop {
            let k = Self::next_scalar(&mut drbg).expect("a fresh DRBG never reaches its limit");
            if Self::try_sign(&k, &d, &e, signature) {
                return Ok(());
            }
        }
    }

    pub fn verify(public_key: &F::PointBytes, message: &[u8], signature: &B) -> Result<(), Error> {
        let (r, s) = Self::read_signature(signature).ok_or(Error::Verification)?;
        let (q, valid_q) = Weierstrass::<F, S>::decompress(public_key);
        if !valid_q.to_bool() {
            return Err(Error::Verification);
        }
        let e = Self::message_representative(message);
        let w = s.invert();
        let u1 = e * w.clone();
        let u2 = r.clone() * w;
        let R = Weierstrass::<F, S>::vartime_double_base(&u2, q, &u1);
        if R.is_identity().to_bool() {
            return Err(Error::Verification);
        }
        if Self::affine_x_mod_order(&R).ct_eq(&r).to_bool() {
            Ok(())
        } else {
            Err(Error::Verification)
        }
    }
}

impl<F, H, S, B> Ecdsa<F, H, S, B>
where
    F: FieldElement + WeierstrassParams<F>,
    H: Hasher,
    S: WeierstrassScalar,
    B: ByteArray,
{
    const DISCARD_BITS: usize = S::Bytes::SIZE * 8 - S::ORDER_BITS;

    fn next_scalar(rng: &mut impl CryptoRng) -> Result<S, Error> {
        loop {
            let mut bytes = Wiped::new(S::Bytes::new());
            rng.fill(bytes.as_mut())?;
            let mut candidate = Wiped::new(S::Bytes::new());
            Self::bits2octets(bytes.as_ref(), &mut candidate);
            if let Some(scalar) = S::from_canonical(&candidate) {
                return Ok(scalar);
            }
        }
    }

    fn try_sign(k: &S, d: &S, e: &S, signature: &mut B) -> bool {
        let point = Wiped::new(Weierstrass::<F, S>::mul_base(k));
        let r = Self::affine_x_mod_order(&point);
        let s = k.clone().invert() * (e.clone() + r.clone() * d.clone());
        let valid = (!r.is_zero() & !s.is_zero()).to_bool();
        if valid {
            Self::write_signature(&(&r).into(), &(&s).into(), signature);
        }
        valid
    }

    fn write_signature(r_bytes: &S::Bytes, s_bytes: &S::Bytes, signature: &mut B) {
        let (r, s) =
            Self::signature_from_components_mut(signature).expect("Signature size is correct");
        r.copy_from_slice(r_bytes.as_ref());
        s.copy_from_slice(s_bytes.as_ref());
    }

    fn signature_from_components_mut(signature: &mut B) -> Option<(&mut [u8], &mut [u8])> {
        let (r, s) = signature.as_mut().split_at_mut_checked(S::Bytes::SIZE)?;
        (s.len() == S::Bytes::SIZE).then_some((r, s))
    }

    fn read_signature(signature: &B) -> Option<(S, S)> {
        let (r, s) = signature.as_ref().split_at(S::Bytes::SIZE);
        let r = S::from_canonical(&S::Bytes::from_slice(r))?;
        let s = S::from_canonical(&S::Bytes::from_slice(s))?;
        Some((r, s))
    }

    fn affine_x_mod_order(point: &Weierstrass<F, S>) -> S {
        let x = point.affine_x();
        let bytes = S::Bytes::from_slice(x.as_ref());
        S::from(&bytes)
    }

    fn message_representative(message: &[u8]) -> S {
        const { assert!(H::OUTPUT_SIZE >= 32, "ECDSA digests are at least 32 bytes") }
        let mut digest = H::Output::new();
        H::digest(message, &mut digest);
        let mut bytes = S::Bytes::new();
        Self::bits2octets(digest.as_ref(), &mut bytes);
        S::from(&bytes)
    }

    fn bits2octets(bits: &[u8], bytes: &mut S::Bytes) {
        let size = bits.len();
        match size.cmp(&S::Bytes::SIZE) {
            Ordering::Equal => {
                bytes.as_mut().copy_from_slice(bits);
                shift_right(bytes.as_mut(), Self::DISCARD_BITS);
            }
            Ordering::Less => {
                let offset = S::Bytes::SIZE - size;
                bytes.as_mut()[offset..].copy_from_slice(bits);
            }
            Ordering::Greater => {
                bytes.as_mut().copy_from_slice(&bits[..S::Bytes::SIZE]);
                shift_right(bytes.as_mut(), Self::DISCARD_BITS);
            }
        }
    }
}
