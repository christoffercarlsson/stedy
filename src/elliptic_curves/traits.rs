use {
    crate::{
        Error,
        ct::{Choice, is_zero, less_than},
        memory::{Wipe, Wiped},
        traits::ByteArray,
    },
    core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ByteOrder {
    BigEndian,
    LittleEndian,
}

pub trait EdwardsParams<F>
where
    F: FieldElement,
{
    const A: i8;
    const COFACTOR: u8;
    const D: F;
    const D2: F;
    const DOMAIN: &'static [u8];
    const DOMAIN_PURE: bool;
    const BASE_POINT_X: F;
    const BASE_POINT_Y: F;
    const BASE_POINT_T: F;
    const BASE_COMB_LOW: [[F; 3]; 8];
    const BASE_COMB_HIGH: [[F; 3]; 8];

    fn montgomery_u(x: F, y: F, z: F) -> F;
}

pub trait EdwardsScalar:
    Sized
    + Clone
    + for<'a> From<&'a Self::Bytes>
    + for<'a> From<&'a Self::SecretBytes>
    + for<'a> From<&'a Self::WideBytes>
    + Add<Self, Output = Self>
    + AddAssign
    + Mul<Self, Output = Self>
    + MulAssign
    + Neg<Output = Self>
{
    type Bytes: ByteArray + for<'a> From<&'a Self>;
    type SecretBytes: ByteArray;
    type WideBytes: ByteArray;
    type Radix16: AsRef<[i8]> + Wipe;
    type Naf5: AsRef<[i8]>;

    fn split(bytes: &Self::WideBytes, low: &mut Self::SecretBytes, high: &mut Self::SecretBytes);

    fn clamp(bytes: &mut Self::SecretBytes);

    fn is_canonical(bytes: &Self::Bytes) -> Choice;

    fn as_radix_16(&self) -> Self::Radix16;

    fn non_adjacent_form_5(&self) -> Self::Naf5;

    fn as_signed_bits(&self) -> Self::SecretBytes;
}

pub trait EllipticCurve {
    type Point: Wipe;
    type Scalar;
    type PointBytes: ByteArray;
    type ScalarBytes: ByteArray;
    type SharedSecretBytes: ByteArray;

    fn scalar_mult_base(scalar: &Self::Scalar) -> Self::Point;

    fn point_from_bytes(bytes: &Self::PointBytes) -> Result<Self::Point, Error>;

    fn point_to_bytes(point: &Self::Point) -> Self::PointBytes;

    fn shared_secret_bytes(point: &Self::Point, bytes: &mut Self::SharedSecretBytes);

    fn scalar_from_bytes(bytes: &Self::ScalarBytes) -> Result<Self::Scalar, Error>;

    fn scalar_mult(scalar: &Self::Scalar, point: &mut Self::Point) -> Result<(), Error>;
}

pub trait FieldElement:
    Sized
    + Copy
    + Wipe
    + Add<Output = Self>
    + AddAssign
    + Sub<Output = Self>
    + SubAssign
    + Mul<Output = Self>
    + MulAssign
    + Neg<Output = Self>
    + for<'a> From<&'a Self::Bytes>
    + Into<Self::Bytes>
{
    const CAPACITY: usize;
    const BYTE_ORDER: ByteOrder;

    const ZERO: Self;
    const ONE: Self;

    type Bytes: ByteArray;

    fn swap(a: &mut Self, b: &mut Self, condition: Choice) {
        let swapped = Self::select(a, b, condition);
        *b = Self::select(b, a, condition);
        *a = swapped;
    }

    fn select(a: &Self, b: &Self, condition: Choice) -> Self;

    fn assign(&mut self, other: &Self, condition: Choice) {
        *self = Self::select(self, other, condition);
    }

    fn ct_eq(&self, other: &Self) -> Choice {
        let difference: Wiped<Self::Bytes> = Wiped::new((*self - *other).into());
        is_zero((*difference).as_ref())
    }

    fn square(self) -> Self {
        self * self
    }

    fn square2(self) -> Self {
        let square = self.square();
        square + square
    }

    fn double_value(self) -> Self {
        self + self
    }

    fn invert(self) -> Self;

    fn sqrt(self, b: Self) -> (Self, Choice);

    fn from_u32(value: u32) -> Self {
        let mut bytes = Self::Bytes::new();
        let size = Self::Bytes::SIZE.min(4);
        match Self::BYTE_ORDER {
            ByteOrder::BigEndian => bytes.as_mut()[Self::Bytes::SIZE - size..]
                .copy_from_slice(&value.to_be_bytes()[4 - size..]),
            ByteOrder::LittleEndian => {
                bytes.as_mut()[..size].copy_from_slice(&value.to_le_bytes()[..size]);
            }
        }
        Self::from(&bytes)
    }
}

impl<F, const N: usize> Wipe for [F; N]
where
    F: FieldElement,
{
    fn wipe(&mut self) {
        self.as_mut_slice().wipe();
    }
}

#[cfg(feature = "hazmat")]
pub trait FieldArithmetic {
    type Bytes: ByteArray;

    fn add(a: &Self::Bytes, b: &Self::Bytes) -> Self::Bytes;

    fn sub(a: &Self::Bytes, b: &Self::Bytes) -> Self::Bytes;

    fn mul(a: &Self::Bytes, b: &Self::Bytes) -> Self::Bytes;

    fn square(a: &Self::Bytes) -> Self::Bytes {
        Self::mul(a, a)
    }
}

pub trait MontgomeryFormParams<const LIMBS: usize>: Copy + Clone {
    const MOD: [u64; LIMBS];
    const ONE: [u64; LIMBS];
    const R2: [u64; LIMBS];
    const N0: u64;
}

pub trait MontgomeryParams<F>
where
    F: FieldElement,
{
    const BITS: usize;
    const COFACTOR: u8;
    const BASE_POINT: F;

    type PointBytes: ByteArray;

    fn point_from_bytes(bytes: &Self::PointBytes) -> F;

    fn point_to_bytes(point: &F, bytes: &mut Self::PointBytes);

    fn mul_a24(element: F) -> F;
}

pub trait WeierstrassParams<F>
where
    F: FieldElement,
{
    const A: F;
    const B: F;
    const BASE_POINT_X: F;
    const BASE_POINT_Y: F;
    const BASE_NAF: [[F; 2]; 8];
    const BASE_COMB_LOW: [[F; 2]; 8];
    const BASE_COMB_HIGH: [[F; 2]; 8];

    type PointBytes: ByteArray;
    type UncompressedBytes: ByteArray;
}

pub trait WeierstrassScalar:
    Sized
    + Clone
    + for<'a> From<&'a Self::Bytes>
    + for<'a> From<&'a Self::Bytes>
    + Add<Self, Output = Self>
    + AddAssign
    + Sub<Self, Output = Self>
    + SubAssign
    + Mul<Self, Output = Self>
    + MulAssign
    + Neg<Output = Self>
{
    const ORDER_BITS: usize;
    const ORDER: Self::Bytes;

    type Bytes: ByteArray + for<'a> From<&'a Self>;
    type Radix16: AsRef<[i8]> + Wipe;
    type Naf5: AsRef<[i8]>;

    fn is_zero(&self) -> Choice;

    fn ct_eq(&self, other: &Self) -> Choice;

    fn invert(self) -> Self;

    fn from_canonical(bytes: &Self::Bytes) -> Option<Self> {
        let non_zero = !is_zero(bytes.as_ref());
        let below = less_than(bytes.as_ref(), Self::ORDER.as_ref());
        (non_zero & below).to_bool().then(|| Self::from(bytes))
    }

    fn as_radix_16(&self) -> Self::Radix16;

    fn non_adjacent_form_5(&self) -> Self::Naf5;

    fn as_signed_bits(&self) -> Self::Bytes;
}
