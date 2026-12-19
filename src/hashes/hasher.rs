use crate::traits::ByteArray;

pub trait Hasher: Sized {
    const BLOCK_SIZE: usize;
    const OUTPUT_SIZE: usize;

    type Block: ByteArray;
    type Output: ByteArray;

    fn new() -> Self;

    fn update(&mut self, message: &[u8]);

    fn finalize_into(self, digest: &mut Self::Output);

    fn digest(message: &[u8], digest: &mut Self::Output);
}
