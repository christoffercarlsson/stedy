use crate::{
    Error,
    elliptic_curves::{Edwards, EllipticCurve, MontgomeryLadder, MontgomeryScalar},
};

#[cfg(feature = "hazmat")]
mod arithmetic;
mod edwards;
mod field;
mod scalar;

#[cfg(feature = "hazmat")]
pub use arithmetic::Field25519With;
use edwards::Edwards25519;
pub use field::Field25519;
pub use scalar::Scalar25519;

pub struct Curve25519;

#[cfg(feature = "hazmat")]
pub type Curve25519With<A> = MontgomeryLadder<Field25519With<A>>;

impl Curve25519 {
    pub(crate) const BITS: usize = 255;
    pub(crate) const COFACTOR: u8 = 8;
    pub(crate) const A24: u32 = 121665;
    pub(crate) const BASE_POINT: [u8; 32] = [
        9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ];
}

type Ladder = MontgomeryLadder<Field25519>;

impl EllipticCurve for Curve25519 {
    type Point = Field25519;
    type Scalar = MontgomeryScalar<Field25519>;
    type PointBytes = [u8; 32];
    type ScalarBytes = [u8; 32];
    type SharedSecretBytes = [u8; 32];

    fn point_from_bytes(bytes: &Self::PointBytes) -> Result<Self::Point, Error> {
        Ladder::point_from_bytes(bytes)
    }

    fn point_to_bytes(point: &Self::Point) -> Self::PointBytes {
        Ladder::point_to_bytes(point)
    }

    fn shared_secret_bytes(point: &Self::Point, bytes: &mut Self::SharedSecretBytes) {
        Ladder::shared_secret_bytes(point, bytes);
    }

    fn scalar_from_bytes(bytes: &Self::ScalarBytes) -> Result<Self::Scalar, Error> {
        Ladder::scalar_from_bytes(bytes)
    }

    fn scalar_mult_base(scalar: &Self::Scalar) -> Self::Point {
        let bytes = Ladder::clamped(scalar);
        let scalar = Scalar25519::from(&*bytes);
        Edwards::<Field25519, Scalar25519>::mul_base(&scalar).montgomery_u()
    }

    fn scalar_mult(scalar: &Self::Scalar, point: &mut Self::Point) -> Result<(), Error> {
        Ladder::scalar_mult(scalar, point)
    }
}

#[cfg(test)]
mod tests {
    use {super::*, crate::csprngs::ChaCha20Rng};

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_curve25519_scalar_mult_base_matches_ladder() {
        let mut rng = ChaCha20Rng::from(&[7u8; 96]);
        for _ in 0..64 {
            let mut bytes = [0u8; 32];
            rng.fill(&mut bytes).unwrap();
            let scalar = Ladder::scalar_from_bytes(&bytes).unwrap();
            let point: [u8; 32] = Ladder::point_to_bytes(&Curve25519::scalar_mult_base(&scalar));
            let expected: [u8; 32] = Ladder::point_to_bytes(&Ladder::scalar_mult_base(&scalar));
            assert_eq!(point, expected);
        }
    }
}
