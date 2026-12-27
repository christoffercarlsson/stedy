use crate::{
    hashes::Hasher,
    memory::{Block, Wipe, Wiped},
    traits::{HashFunction, Sealed},
};

pub struct Sha1 {
    h: [u32; 5],
    block: Block<64>,
    total_size: u64,
}

impl Clone for Sha1 {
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

impl Drop for Sha1 {
    fn drop(&mut self) {
        self.h.wipe();
    }
}

impl Sha1 {
    pub fn digest(message: &[u8], digest: &mut [u8; 20]) {
        let mut hasher = Self::new();
        hasher.update(message);
        hasher.finalize_into(digest);
    }

    #[must_use]
    pub fn new() -> Self {
        Self {
            h: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0],
            block: Block::<64>::new(),
            total_size: 0,
        }
    }

    pub fn update(&mut self, message: &[u8]) {
        self.block.blocks(message, |block| {
            Self::process_block(&mut self.h, block);
            self.total_size += 64;
        });
    }

    pub fn finalize_into(&mut self, digest: &mut [u8; 20]) {
        self.pad();
        for (i, dest) in digest.chunks_mut(4).take(5).enumerate() {
            let src = Wiped::new(self.h[i].to_be_bytes());
            dest.copy_from_slice(&src[..dest.len()]);
        }
        *self = Self::new();
    }
}

impl Default for Sha1 {
    fn default() -> Self {
        Self::new()
    }
}

impl HashFunction for Sha1 {
    const ID: u16 = 0x0701;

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

impl Hasher for Sha1 {
    const BLOCK_SIZE: usize = 64;
    const OUTPUT_SIZE: usize = 20;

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

impl Sha1 {
    fn process_block(h: &mut [u32; 5], block: &[u8; 64]) {
        let mut words = Wiped::new([0u32; 80]);
        Self::schedule(block, &mut words);
        Self::compress(h, words.as_slice());
    }

    fn compress(h: &mut [u32; 5], words: &[u32]) {
        let mut a = h[0];
        let mut b = h[1];
        let mut c = h[2];
        let mut d = h[3];
        let mut e = h[4];
        for (i, &w) in words.iter().enumerate().take(80) {
            let t = a
                .rotate_left(5)
                .wrapping_add(Self::f(i, b, c, d))
                .wrapping_add(e)
                .wrapping_add(Self::k(i))
                .wrapping_add(w);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    fn pad(&mut self) {
        let mut padding = [0u8; 128];
        padding[0] = 128;
        let remaining = self.block.remaining();
        let padding_size = if remaining.len() < 56 {
            64 - remaining.len()
        } else {
            128 - remaining.len()
        };
        let total_bits = (self.total_size + remaining.len() as u64) * 8;
        padding[(padding_size - 8)..padding_size].copy_from_slice(&total_bits.to_be_bytes());
        self.update(&padding[..padding_size]);
    }

    fn f(t: usize, b: u32, c: u32, d: u32) -> u32 {
        match t {
            0..=19 => (b & c) | ((!b) & d),
            40..=59 => (b & c) | (b & d) | (c & d),
            _ => b ^ c ^ d,
        }
    }

    fn k(t: usize) -> u32 {
        match t {
            0..=19 => 0x5a827999,
            20..=39 => 0x6ed9eba1,
            40..=59 => 0x8f1bbcdc,
            _ => 0xca62c1d6,
        }
    }

    fn schedule(block: &[u8], w: &mut [u32; 80]) {
        let (words, _) = block.as_chunks::<4>();
        for (i, &word) in words.iter().enumerate().take(16) {
            w[i] = u32::from_be_bytes(word);
        }
        for t in 16..80 {
            w[t] = (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]).rotate_left(1);
        }
    }
}

impl Sealed for Sha1 {}

#[cfg(test)]
mod tests {
    use {super::*, hex_literal::hex};

    // https://www.di-mgt.com.au/sha_testvectors.html

    #[test]
    fn test_sha1_0bits() {
        let mut digest = [0u8; 20];
        Sha1::digest(b"", &mut digest);
        assert_eq!(digest, hex!("da39a3ee 5e6b4b0d 3255bfef 95601890 afd80709"));
    }

    #[test]
    fn test_sha1_24bits() {
        let mut digest = [0u8; 20];
        Sha1::digest(b"abc", &mut digest);
        assert_eq!(digest, hex!("a9993e36 4706816a ba3e2571 7850c26c 9cd0d89d"));
    }

    #[test]
    fn test_sha1_448bits() {
        let mut digest = [0u8; 20];
        Sha1::digest(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            &mut digest,
        );
        assert_eq!(digest, hex!("84983e44 1c3bd26e baae4aa1 f95129e5 e54670f1"));
    }

    #[test]
    fn test_sha1_896bits() {
        let mut digest = [0u8; 20];
        Sha1::digest(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", &mut digest);
        assert_eq!(digest, hex!("a49b2446 a02c645b f419f995 b6709125 3a04a259"));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_sha1_1m() {
        let mut hasher = Sha1::new();
        for _ in 0..1000000 {
            hasher.update(b"a");
        }
        let mut digest = [0u8; 20];
        hasher.finalize_into(&mut digest);
        assert_eq!(digest, hex!("34aa973c d4c4daa4 f61eeb2b dbad2731 6534016f"));
    }
}
