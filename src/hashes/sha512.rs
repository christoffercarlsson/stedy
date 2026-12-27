use crate::{
    hashes::Hasher,
    memory::{Block, Wipe, Wiped},
    traits::{HashFunction, Sealed},
};

#[cfg_attr(
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "sha3"
    ),
    path = "sha512/aarch64.rs"
)]
#[cfg_attr(
    not(all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "sha3"
    )),
    path = "sha512/soft.rs"
)]
mod backend;

pub(super) struct Sha512Core {
    h: [u64; 8],
    block: Block<128>,
    total_size: u64,
}

impl Clone for Sha512Core {
    fn clone(&self) -> Self {
        Self {
            h: self.h,
            block: self.block.clone(),
            total_size: self.total_size,
        }
    }

    fn clone_from(&mut self, source: &Self) {
        self.h = source.h;
        self.block.clone_from(&source.block);
        self.total_size = source.total_size;
    }
}

impl Drop for Sha512Core {
    fn drop(&mut self) {
        self.h.wipe();
    }
}

impl Sha512Core {
    const K: [u64; 80] = [
        0x428a2f98d728ae22,
        0x7137449123ef65cd,
        0xb5c0fbcfec4d3b2f,
        0xe9b5dba58189dbbc,
        0x3956c25bf348b538,
        0x59f111f1b605d019,
        0x923f82a4af194f9b,
        0xab1c5ed5da6d8118,
        0xd807aa98a3030242,
        0x12835b0145706fbe,
        0x243185be4ee4b28c,
        0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f,
        0x80deb1fe3b1696b1,
        0x9bdc06a725c71235,
        0xc19bf174cf692694,
        0xe49b69c19ef14ad2,
        0xefbe4786384f25e3,
        0x0fc19dc68b8cd5b5,
        0x240ca1cc77ac9c65,
        0x2de92c6f592b0275,
        0x4a7484aa6ea6e483,
        0x5cb0a9dcbd41fbd4,
        0x76f988da831153b5,
        0x983e5152ee66dfab,
        0xa831c66d2db43210,
        0xb00327c898fb213f,
        0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2,
        0xd5a79147930aa725,
        0x06ca6351e003826f,
        0x142929670a0e6e70,
        0x27b70a8546d22ffc,
        0x2e1b21385c26c926,
        0x4d2c6dfc5ac42aed,
        0x53380d139d95b3df,
        0x650a73548baf63de,
        0x766a0abb3c77b2a8,
        0x81c2c92e47edaee6,
        0x92722c851482353b,
        0xa2bfe8a14cf10364,
        0xa81a664bbc423001,
        0xc24b8b70d0f89791,
        0xc76c51a30654be30,
        0xd192e819d6ef5218,
        0xd69906245565a910,
        0xf40e35855771202a,
        0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8,
        0x1e376c085141ab53,
        0x2748774cdf8eeb99,
        0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63,
        0x4ed8aa4ae3418acb,
        0x5b9cca4f7763e373,
        0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc,
        0x78a5636f43172f60,
        0x84c87814a1f0ab72,
        0x8cc702081a6439ec,
        0x90befffa23631e28,
        0xa4506cebde82bde9,
        0xbef9a3f7b2c67915,
        0xc67178f2e372532b,
        0xca273eceea26619c,
        0xd186b8c721c0c207,
        0xeada7dd6cde0eb1e,
        0xf57d4f7fee6ed178,
        0x06f067aa72176fba,
        0x0a637dc5a2c898a6,
        0x113f9804bef90dae,
        0x1b710b35131c471b,
        0x28db77f523047d84,
        0x32caab7b40c72493,
        0x3c9ebe0a15c9bebc,
        0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6,
        0x597f299cfc657e2a,
        0x5fcb6fab3ad6faec,
        0x6c44198c4a475817,
    ];

    pub(super) const fn is_accelerated() -> bool {
        backend::is_accelerated()
    }

    pub(super) fn new(h: [u64; 8]) -> Self {
        Self {
            h,
            block: Block::<128>::new(),
            total_size: 0,
        }
    }

    pub(super) fn update(&mut self, message: &[u8]) {
        self.block.blocks(message, |block| {
            backend::compress(&mut self.h, block);
            self.total_size += 128;
        });
    }

    pub(super) fn finalize_into(&mut self, digest: &mut [u8]) {
        self.pad();
        let (chunks, _) = digest.as_chunks_mut::<8>();
        for (dest, word) in chunks.iter_mut().zip(self.h.iter()) {
            let bytes = Wiped::new(word.to_be_bytes());
            dest.copy_from_slice(bytes.as_ref());
        }
    }

    fn pad(&mut self) {
        let mut padding = [0u8; 256];
        padding[0] = 128;
        let remaining = self.block.remaining();
        let padding_size = if remaining.len() < 112 {
            128 - remaining.len()
        } else {
            256 - remaining.len()
        };
        let total_bits = u128::from((self.total_size + remaining.len() as u64) * 8);
        padding[(padding_size - 16)..padding_size].copy_from_slice(&total_bits.to_be_bytes());
        self.update(&padding[..padding_size]);
    }
}

pub struct Sha512(Sha512Core);

impl Clone for Sha512 {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }

    fn clone_from(&mut self, source: &Self) {
        self.0.clone_from(&source.0);
    }
}

impl Sha512 {
    #[must_use]
    pub const fn is_accelerated() -> bool {
        Sha512Core::is_accelerated()
    }

    pub fn digest(message: &[u8], digest: &mut [u8; 64]) {
        let mut hasher = Self::new();
        hasher.update(message);
        hasher.finalize_into(digest);
    }

    #[must_use]
    pub fn new() -> Self {
        Self(Sha512Core::new([
            0x6a09e667f3bcc908,
            0xbb67ae8584caa73b,
            0x3c6ef372fe94f82b,
            0xa54ff53a5f1d36f1,
            0x510e527fade682d1,
            0x9b05688c2b3e6c1f,
            0x1f83d9abfb41bd6b,
            0x5be0cd19137e2179,
        ]))
    }

    pub fn update(&mut self, message: &[u8]) {
        self.0.update(message);
    }

    pub fn finalize_into(&mut self, digest: &mut [u8; 64]) {
        self.0.finalize_into(digest);
        *self = Self::new();
    }
}

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

impl HashFunction for Sha512 {
    const ID: u16 = 0x0704;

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

impl Hasher for Sha512 {
    const BLOCK_SIZE: usize = 128;
    const OUTPUT_SIZE: usize = 64;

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

impl Sealed for Sha512 {}

#[cfg(test)]
mod tests {
    use {super::*, hex_literal::hex};

    #[test]
    fn test_sha512_is_accelerated() {
        let expected = cfg!(all(
            target_arch = "aarch64",
            target_endian = "little",
            target_feature = "sha3"
        ));
        assert_eq!(Sha512::is_accelerated(), expected);
    }

    // https://www.di-mgt.com.au/sha_testvectors.html

    #[test]
    fn test_sha512_0bits() {
        let mut digest = [0u8; 64];
        Sha512::digest(b"", &mut digest);
        assert_eq!(
            digest,
            hex!(
                "cf83e1357eefb8bd f1542850d66d8007 d620e4050b5715dc 83f4a921d36ce9ce 47d0d13c5d85f2b0 ff8318d2877eec2f 63b931bd47417a81 a538327af927da3e"
            )
        );
    }

    #[test]
    fn test_sha512_24bits() {
        let mut digest = [0u8; 64];
        Sha512::digest(b"abc", &mut digest);
        assert_eq!(
            digest,
            hex!(
                "ddaf35a193617aba cc417349ae204131 12e6fa4e89a97ea2 0a9eeee64b55d39a 2192992a274fc1a8 36ba3c23a3feebbd 454d4423643ce80e 2a9ac94fa54ca49f"
            )
        );
    }

    #[test]
    fn test_sha512_448bits() {
        let mut digest = [0u8; 64];
        Sha512::digest(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            &mut digest,
        );
        assert_eq!(
            digest,
            hex!(
                "204a8fc6dda82f0a 0ced7beb8e08a416 57c16ef468b228a8 279be331a703c335 96fd15c13b1b07f9 aa1d3bea57789ca0 31ad85c7a71dd703 54ec631238ca3445"
            ),
        );
    }

    #[test]
    fn test_sha512_896bits() {
        let mut computed = [0u8; 64];
        Sha512::digest(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", &mut computed);
        let digest = computed;
        assert_eq!(
            digest,
            hex!(
                "8e959b75dae313da 8cf4f72814fc143f 8f7779c6eb9f7fa1 7299aeadb6889018 501d289e4900f7e4 331b99dec4b5433a c7d329eeb6dd2654 5e96e55b874be909"
            )
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_sha512_1m() {
        let mut hasher = Sha512::new();
        for _ in 0..1000000 {
            hasher.update(b"a");
        }
        let mut digest = [0u8; 64];
        hasher.finalize_into(&mut digest);
        assert_eq!(
            digest,
            hex!(
                "e718483d0ce76964 4e2e42c7bc15b463 8e1f98b13b204428 5632a803afa973eb de0ff244877ea60a 4cb0432ce577c31b eb009c5c2c49aa2e 4eadb217ad8cc09b"
            )
        );
    }
}
