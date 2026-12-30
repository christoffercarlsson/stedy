use crate::{
    Error,
    elliptic_curves::{Edwards, EllipticCurve, MontgomeryLadder, MontgomeryScalar},
    memory::Wiped,
};

#[cfg(feature = "hazmat")]
mod arithmetic;
mod edwards;
mod field;
mod scalar;

#[cfg(feature = "hazmat")]
pub use arithmetic::Field448With;
use edwards::Edwards448;
pub use field::Field448;
pub use scalar::Scalar448;

pub struct Curve448;

#[cfg(feature = "hazmat")]
pub type Curve448With<A> = MontgomeryLadder<Field448With<A>>;

impl Curve448 {
    pub(crate) const BITS: usize = 448;
    pub(crate) const COFACTOR: u8 = 4;
    pub(crate) const A24: u32 = 39081;
    pub(crate) const BASE_POINT: [u8; 56] = [
        5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
}

type Ladder = MontgomeryLadder<Field448>;

impl EllipticCurve for Curve448 {
    type Point = Field448;
    type Scalar = MontgomeryScalar<Field448>;
    type PointBytes = [u8; 56];
    type ScalarBytes = [u8; 56];
    type SharedSecretBytes = [u8; 56];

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
        let clamped = Ladder::clamped(scalar);
        let mut bytes = Wiped::new([0u8; 57]);
        bytes[..56].copy_from_slice(clamped.as_ref());
        let scalar = Scalar448::from(&*bytes);
        Edwards::<Field448, Scalar448>::mul_base(&scalar).montgomery_u()
    }

    fn scalar_mult(scalar: &Self::Scalar, point: &mut Self::Point) -> Result<(), Error> {
        Ladder::scalar_mult(scalar, point)
    }
}

#[cfg(test)]
mod tests {
    use {super::*, crate::csprngs::ChaCha20Rng};

    fn scalar_mult_base(bytes: &[u8; 56]) -> ([u8; 56], [u8; 56]) {
        let scalar = Ladder::scalar_from_bytes(bytes).unwrap();
        (
            Ladder::point_to_bytes(&Curve448::scalar_mult_base(&scalar)),
            Ladder::point_to_bytes(&Ladder::scalar_mult_base(&scalar)),
        )
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_curve448_scalar_mult_base_matches_ladder() {
        let mut rng = ChaCha20Rng::from(&[7u8; 96]);
        for _ in 0..64 {
            let mut bytes = [0u8; 56];
            rng.fill(&mut bytes).unwrap();
            let (point, expected) = scalar_mult_base(&bytes);
            assert_eq!(point, expected);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_curve448_scalar_mult_base_with_multiple_of_group_order() {
        let bytes = [
            204, 19, 97, 173, 74, 10, 227, 141, 84, 61, 22, 55, 202, 9, 179, 133, 64, 218, 88, 187,
            38, 109, 59, 17, 167, 143, 40, 243, 253, 255, 255, 255, 255, 255, 255, 255, 255, 255,
            255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
            255,
        ];
        let (point, expected) = scalar_mult_base(&bytes);
        assert_eq!(point, [0u8; 56]);
        assert_eq!(point, expected);
    }
}
