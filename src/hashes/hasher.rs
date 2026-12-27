use crate::traits::ByteArray;

pub trait Hasher: Clone + Sized {
    const BLOCK_SIZE: usize;
    const OUTPUT_SIZE: usize;

    type Block: ByteArray;
    type Output: ByteArray;

    fn new() -> Self;

    fn update(&mut self, message: &[u8]);

    fn finalize_into(&mut self, digest: &mut Self::Output);

    fn digest(message: &[u8], digest: &mut Self::Output);
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::hashes::{
            Blake2b256, Blake2s256, Sha3_256, Sha3_512, Sha256, Sha384, Sha512, Shake256Digest,
        },
    };

    #[cfg(feature = "hazmat")]
    use crate::hashes::Sha1;

    struct Reset;

    impl Reset {
        fn check<H>()
        where
            H: Hasher,
            H::Output: PartialEq + core::fmt::Debug,
        {
            let mut expected = H::Output::new();
            H::digest(b"second", &mut expected);
            let mut hasher = H::new();
            hasher.update(b"first");
            let mut digest = H::Output::new();
            hasher.finalize_into(&mut digest);
            assert_ne!(digest, expected);
            hasher.update(b"second");
            hasher.finalize_into(&mut digest);
            assert_eq!(digest, expected);
        }
    }

    #[test]
    fn test_hasher_resets_after_finalize() {
        #[cfg(feature = "hazmat")]
        Reset::check::<Sha1>();
        Reset::check::<Sha256>();
        Reset::check::<Sha384>();
        Reset::check::<Sha512>();
        Reset::check::<Sha3_256>();
        Reset::check::<Sha3_512>();
        Reset::check::<Blake2b256>();
        Reset::check::<Blake2s256>();
        Reset::check::<Shake256Digest<32>>();
    }
}
