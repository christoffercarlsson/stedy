#[cfg(feature = "hazmat")]
mod arithmetic;
mod field;
mod scalar;
mod weierstrass;

use crate::{
    Error,
    elliptic_curves::{EllipticCurve, Weierstrass},
};
#[cfg(feature = "hazmat")]
pub use arithmetic::FieldP256With;
pub use field::FieldP256;
pub use scalar::ScalarP256;

pub struct P256;

type Point = Weierstrass<FieldP256, ScalarP256>;

impl P256 {
    pub(crate) fn compress(uncompressed: &[u8; 65]) -> Result<[u8; 33], Error> {
        let (point, valid) = Point::from_uncompressed(uncompressed);
        if valid.to_bool() {
            Ok(point.compress())
        } else {
            Err(Error::InvalidKey)
        }
    }

    pub(crate) fn decompress(compressed: &[u8; 33]) -> Result<[u8; 65], Error> {
        let (point, valid) = Point::decompress(compressed);
        if valid.to_bool() {
            Ok(point.to_uncompressed())
        } else {
            Err(Error::InvalidKey)
        }
    }
}

impl EllipticCurve for P256 {
    type Point = Point;
    type Scalar = ScalarP256;
    type PointBytes = [u8; 33];
    type ScalarBytes = [u8; 32];
    type SharedSecretBytes = [u8; 32];

    fn point_from_bytes(bytes: &Self::PointBytes) -> Result<Self::Point, Error> {
        Point::point_from_bytes(bytes)
    }

    fn point_to_bytes(point: &Self::Point) -> Self::PointBytes {
        Point::point_to_bytes(point)
    }

    fn shared_secret_bytes(point: &Self::Point, bytes: &mut Self::SharedSecretBytes) {
        Point::shared_secret_bytes(point, bytes);
    }

    fn scalar_from_bytes(bytes: &Self::ScalarBytes) -> Result<Self::Scalar, Error> {
        Point::scalar_from_bytes(bytes)
    }

    fn scalar_mult_base(scalar: &Self::Scalar) -> Self::Point {
        Point::scalar_mult_base(scalar)
    }

    fn scalar_mult(scalar: &Self::Scalar, point: &mut Self::Point) -> Result<(), Error> {
        Point::scalar_mult(scalar, point)
    }
}
