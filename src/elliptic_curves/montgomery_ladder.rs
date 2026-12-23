use {
    crate::{
        Error,
        constant_time::Choice,
        elliptic_curves::{EllipticCurve, FieldElement, MontgomeryParams},
        memory::{Wipe, Wiped},
        traits::ByteArray,
    },
    core::marker::PhantomData,
};

pub struct MontgomeryLadder<F>
where
    F: FieldElement + MontgomeryParams<F>,
{
    _marker: PhantomData<F>,
}

#[derive(Clone)]
pub struct MontgomeryScalar<F>(F::PointBytes)
where
    F: FieldElement + MontgomeryParams<F>;

impl<F> Drop for MontgomeryScalar<F>
where
    F: FieldElement + MontgomeryParams<F>,
{
    fn drop(&mut self) {
        self.0.wipe();
    }
}

impl<F> MontgomeryLadder<F>
where
    F: FieldElement + MontgomeryParams<F>,
{
    const TOP: usize = F::BITS - 1;

    fn clamp(bytes: &mut F::PointBytes) {
        bytes[0] &= !(F::COFACTOR - 1);
        Self::truncate(bytes);
        bytes[Self::TOP / 8] |= 1 << (Self::TOP % 8);
    }

    fn truncate(bytes: &mut F::PointBytes) {
        bytes[Self::TOP / 8] &= u8::MAX >> (7 - Self::TOP % 8);
    }

    fn ladder(scalar: &MontgomeryScalar<F>, point: &mut F) {
        const {
            assert!(
                F::COFACTOR.is_power_of_two(),
                "the cofactor is a power of two"
            );
        }
        const {
            assert!(
                F::BITS <= 8 * F::PointBytes::SIZE,
                "the scalar bits fit in the encoding"
            );
        }
        let mut scalar = Wiped::new(scalar.0.clone());
        Self::clamp(&mut scalar);
        let x1 = *point;
        let mut x2 = Wiped::new(F::ONE);
        let mut z2 = Wiped::new(F::ZERO);
        let mut x3 = Wiped::new(*point);
        let mut z3 = Wiped::new(F::ONE);
        let mut swap = Choice::FALSE;
        for i in (0..F::BITS).rev() {
            let bit = Choice::nonzero((scalar[i / 8] >> (i % 8)) & 1);
            swap ^= bit;
            F::swap(&mut x2, &mut x3, swap);
            F::swap(&mut z2, &mut z3, swap);
            swap = bit;
            let a = Wiped::new(*x2 + *z2);
            let aa = Wiped::new(a.square());
            let b = Wiped::new(*x2 - *z2);
            let bb = Wiped::new(b.square());
            let e = Wiped::new(*aa - *bb);
            let c = Wiped::new(*x3 + *z3);
            let d = Wiped::new(*x3 - *z3);
            let da = Wiped::new(*d * *a);
            let cb = Wiped::new(*c * *b);
            *x3 = (*da + *cb).square();
            *z3 = x1 * (*da - *cb).square();
            *x2 = *aa * *bb;
            *z2 = *e * (*aa + F::mul_a24(*e));
        }
        F::swap(&mut x2, &mut x3, swap);
        F::swap(&mut z2, &mut z3, swap);
        *point = *x2 * z2.invert();
    }
}

impl<F> EllipticCurve for MontgomeryLadder<F>
where
    F: FieldElement + MontgomeryParams<F>,
{
    type Point = F;
    type Scalar = MontgomeryScalar<F>;
    type PointBytes = F::PointBytes;
    type ScalarBytes = F::PointBytes;
    type SharedSecretBytes = F::PointBytes;

    fn point_from_bytes(bytes: &Self::PointBytes) -> Result<Self::Point, Error> {
        let mut bytes = bytes.clone();
        Self::truncate(&mut bytes);
        Ok(F::point_from_bytes(&bytes))
    }

    fn point_to_bytes(point: &Self::Point) -> Self::PointBytes {
        let mut bytes = F::PointBytes::new();
        F::point_to_bytes(point, &mut bytes);
        bytes
    }

    fn shared_secret_bytes(point: &Self::Point, bytes: &mut Self::SharedSecretBytes) {
        F::point_to_bytes(point, bytes);
    }

    fn scalar_from_bytes(bytes: &Self::ScalarBytes) -> Result<Self::Scalar, Error> {
        Ok(MontgomeryScalar(bytes.clone()))
    }

    fn scalar_mult_base(scalar: &Self::Scalar) -> Self::Point {
        let mut point = F::BASE_POINT;
        Self::ladder(scalar, &mut point);
        point
    }

    fn scalar_mult(scalar: &Self::Scalar, point: &mut Self::Point) -> Result<(), Error> {
        Self::ladder(scalar, point);
        if point.ct_eq(&F::ZERO).to_bool() {
            Err(Error::InvalidKey)
        } else {
            Ok(())
        }
    }
}
