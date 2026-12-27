use crate::{
    hashes::{Hasher, sha512::Sha512Core},
    traits::{HashFunction, Sealed},
};

pub struct Sha384(Sha512Core);

impl Clone for Sha384 {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }

    fn clone_from(&mut self, source: &Self) {
        self.0.clone_from(&source.0);
    }
}

impl Sha384 {
    #[must_use]
    pub const fn is_accelerated() -> bool {
        Sha512Core::is_accelerated()
    }

    pub fn digest(message: &[u8], digest: &mut [u8; 48]) {
        let mut hasher = Self::new();
        hasher.update(message);
        hasher.finalize_into(digest);
    }

    #[must_use]
    pub fn new() -> Self {
        Self(Sha512Core::new([
            0xcbbb9d5dc1059ed8,
            0x629a292a367cd507,
            0x9159015a3070dd17,
            0x152fecd8f70e5939,
            0x67332667ffc00b31,
            0x8eb44a8768581511,
            0xdb0c2e0d64f98fa7,
            0x47b5481dbefa4fa4,
        ]))
    }

    pub fn update(&mut self, message: &[u8]) {
        self.0.update(message);
    }

    pub fn finalize_into(&mut self, digest: &mut [u8; 48]) {
        self.0.finalize_into(digest);
        *self = Self::new();
    }
}

impl Default for Sha384 {
    fn default() -> Self {
        Self::new()
    }
}

impl HashFunction for Sha384 {
    const ID: u16 = 0x0703;

    type Output = <Self as Hasher>::Output;

    fn new() -> Self {
        <Self as Hasher>::new()
    }

    fn update(&mut self, message: &[u8]) {
        <Self as Hasher>::update(self, message);
    }

    fn finalize_into(&mut self, digest: &mut Self::Output) {
        <Self as Hasher>::finalize_into(self, digest);
    }

    fn digest(message: &[u8], digest: &mut Self::Output) {
        <Self as Hasher>::digest(message, digest);
    }
}

impl Hasher for Sha384 {
    const BLOCK_SIZE: usize = 128;
    const OUTPUT_SIZE: usize = 48;

    type Block = [u8; Self::BLOCK_SIZE];

    type Output = [u8; Self::OUTPUT_SIZE];

    fn new() -> Self {
        Self::new()
    }

    fn update(&mut self, message: &[u8]) {
        self.update(message);
    }

    fn finalize_into(&mut self, digest: &mut Self::Output) {
        self.finalize_into(digest);
    }

    fn digest(message: &[u8], digest: &mut Self::Output) {
        Self::digest(message, digest);
    }
}

impl Sealed for Sha384 {}

#[cfg(test)]
mod tests {
    use {super::*, hex_literal::hex};

    #[test]
    fn test_sha384_is_accelerated() {
        let expected = cfg!(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "sha3"
        ));
        assert_eq!(Sha384::is_accelerated(), expected);
    }

    // https://www.di-mgt.com.au/sha_testvectors.html

    #[test]
    fn test_sha384_0bits() {
        let mut digest = [0u8; 48];
        Sha384::digest(b"", &mut digest);
        assert_eq!(
            digest,
            hex!(
                "38b060a751ac9638 4cd9327eb1b1e36a 21fdb71114be0743 4c0cc7bf63f6e1da 274edebfe76f65fb d51ad2f14898b95b"
            )
        );
    }

    #[test]
    fn test_sha384_24bits() {
        let mut digest = [0u8; 48];
        Sha384::digest(b"abc", &mut digest);
        assert_eq!(
            digest,
            hex!(
                "cb00753f45a35e8b b5a03d699ac65007 272c32ab0eded163 1a8b605a43ff5bed 8086072ba1e7cc23 58baeca134c825a7"
            )
        );
    }

    #[test]
    fn test_sha384_448bits() {
        let mut digest = [0u8; 48];
        Sha384::digest(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            &mut digest,
        );
        assert_eq!(
            digest,
            hex!(
                "3391fdddfc8dc739 3707a65b1b470939 7cf8b1d162af05ab fe8f450de5f36bc6 b0455a8520bc4e6f 5fe95b1fe3c8452b"
            )
        );
    }

    #[test]
    fn test_sha384_896bits() {
        let mut computed = [0u8; 48];
        Sha384::digest(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", &mut computed);
        let digest = computed;
        assert_eq!(
            digest,
            hex!(
                "09330c33f71147e8 3d192fc782cd1b47 53111b173b3b05d2 2fa08086e3b0f712 fcc7c71a557e2db9 66c3e9fa91746039"
            ),
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_sha384_1m() {
        let mut hasher = Sha384::new();
        for _ in 0..1000000 {
            hasher.update(b"a");
        }
        let mut digest = [0u8; 48];
        hasher.finalize_into(&mut digest);
        assert_eq!(
            digest,
            hex!(
                "9d0e1809716474cb 086e834e310a4a1c ed149e9c00f24852 7972cec5704c2a5b 07b8b3dc38ecc4eb ae97ddd87f3d8985"
            )
        );
    }
}
