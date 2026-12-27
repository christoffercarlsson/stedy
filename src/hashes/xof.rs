use crate::traits::ByteArray;

pub trait Xof {
    type Block: ByteArray;

    fn new() -> Self;

    fn digest(message: &[u8], output: &mut [u8]);

    fn update(&mut self, message: &[u8]);

    fn squeeze(&mut self, output: &mut [u8]);

    fn finalize_into(&mut self, output: &mut [u8]);
}
