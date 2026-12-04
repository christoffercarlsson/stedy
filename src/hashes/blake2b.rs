use crate::{
    Error,
    memory::constant_time_eq,
    memory::{Block, Secret},
    traits::{HashFunction, Hasher, Sealed},
};

#[derive(Clone)]
pub struct Blake2b<const N: usize>(Blake2bCore);

impl<const N: usize> Blake2b<N> {
    pub fn digest(message: &[u8]) -> [u8; N] {
        let mut hasher = Self::with_key(None);
        hasher.update(message);
        hasher.finalize()
    }

    pub fn new(key: Option<&[u8]>) -> Result<Self, Error> {
        if key.is_some_and(|key| key.len() > Blake2bCore::MAX_KEY_SIZE) {
            return Err(Error::InvalidKey);
        }
        Ok(Self::with_key(key))
    }

    pub fn update(&mut self, message: &[u8]) {
        self.0.update(message);
    }

    pub fn finalize_into(self, digest: &mut [u8]) {
        let size = digest.len().min(N);
        self.0.finalize_into(&mut digest[..size]);
    }

    pub fn finalize(self) -> [u8; N] {
        let mut digest = [0u8; N];
        self.finalize_into(digest.as_mut());
        digest
    }

    pub fn verify(self, code: &[u8; N]) -> Result<(), Error> {
        let computed = Secret::from(self.finalize());
        if constant_time_eq(code, computed.get()) {
            Ok(())
        } else {
            Err(Error::Verification)
        }
    }
}

impl<const N: usize> Default for Blake2b<N> {
    fn default() -> Self {
        Self::with_key(None)
    }
}

impl<const N: usize> HashFunction for Blake2b<N> {
    const ID: u16 = {
        assert!(
            N >= 1 && N <= Blake2bCore::MAX_OUTPUT_SIZE,
            "BLAKE2b digests are 1 to 64 bytes"
        );
        0x0740 + (N as u16 - 1)
    };

    type Output = <Self as Hasher>::Output;

    fn new() -> Self {
        <Self as Hasher>::new()
    }

    fn update(&mut self, message: &[u8]) {
        <Self as Hasher>::update(self, message);
    }

    fn finalize(self) -> Self::Output {
        <Self as Hasher>::finalize(self)
    }
}

impl<const N: usize> Hasher for Blake2b<N> {
    const BLOCK_SIZE: usize = 128;
    const OUTPUT_SIZE: usize = N;

    type Block = [u8; 128];
    type Output = [u8; N];

    fn new() -> Self {
        Self::with_key(None)
    }

    fn update(&mut self, message: &[u8]) {
        self.update(message);
    }

    fn finalize(self) -> Self::Output {
        self.finalize()
    }

    fn finalize_into(self, output: &mut [u8]) {
        self.finalize_into(output);
    }

    fn digest(message: &[u8]) -> Self::Output {
        Self::digest(message)
    }
}

pub type Blake2b160 = Blake2b<20>;

pub type Blake2b256 = Blake2b<32>;

pub type Blake2b384 = Blake2b<48>;

pub type Blake2b512 = Blake2b<64>;

impl<const N: usize> Blake2b<N> {
    fn with_key(key: Option<&[u8]>) -> Self {
        const {
            assert!(
                N >= 1 && N <= Blake2bCore::MAX_OUTPUT_SIZE,
                "BLAKE2b digests are 1 to 64 bytes"
            );
        }
        Self(Blake2bCore::new(key, N))
    }
}

#[cfg(feature = "argon2")]
#[derive(Clone)]
pub struct Blake2bVar {
    core: Blake2bCore,
    output_size: usize,
}

#[cfg(feature = "argon2")]
impl Blake2bVar {
    pub(crate) fn new(key: Option<&[u8]>, output_size: usize) -> Result<Self, Error> {
        if output_size == 0 || output_size > Blake2bCore::MAX_OUTPUT_SIZE {
            return Err(Error::Misuse);
        }
        if key.is_some_and(|key| key.len() > Blake2bCore::MAX_KEY_SIZE) {
            return Err(Error::InvalidKey);
        }
        Ok(Self {
            core: Blake2bCore::new(key, output_size),
            output_size,
        })
    }

    pub(crate) fn update(&mut self, message: &[u8]) {
        self.core.update(message);
    }

    pub(crate) fn finalize_into(self, digest: &mut [u8]) {
        let size = digest.len().min(self.output_size);
        self.core.finalize_into(&mut digest[..size]);
    }
}

#[derive(Clone)]
struct Blake2bCore {
    h: Secret<[u64; 8]>,
    t: Secret<[u64; 2]>,
    block: Block<128>,
}

impl Blake2bCore {
    const MAX_OUTPUT_SIZE: usize = 64;
    const MAX_KEY_SIZE: usize = 64;
    const IV: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    const SIGMA: [[usize; 16]; 10] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    ];

    fn new(key: Option<&[u8]>, output_size: usize) -> Self {
        let key = key.unwrap_or_default();
        let mut state = Self {
            h: Secret::from(Self::IV),
            t: Secret::from([0u64; 2]),
            block: Block::<128>::new(),
        };
        state.h[0] ^= 0x01010000 ^ ((key.len() as u64) << 8) ^ (output_size as u64);
        if !key.is_empty() {
            let mut block = Secret::from([0u8; 128]);
            block[..key.len()].copy_from_slice(key);
            state.update(block.get());
        }
        state
    }

    fn update(&mut self, message: &[u8]) {
        if let Some((head, tail)) = self.block.blocks_except_last(message) {
            self.process_block(head.get());
            for block in tail {
                self.process_block(block);
            }
        }
    }

    fn finalize_into(mut self, digest: &mut [u8]) {
        let remaining = self.block.remaining();
        let mut block = Secret::from([0u8; 128]);
        block[..remaining.len()].copy_from_slice(remaining);
        self.accumulate(remaining.len());
        self.compress(block.get(), 1);
        for (i, dest) in digest.chunks_mut(8).take(8).enumerate() {
            let src = self.h[i].to_le_bytes();
            dest.copy_from_slice(&src[..dest.len()]);
        }
    }

    fn process_block(&mut self, block: &[u8]) {
        self.accumulate(block.len());
        self.compress(block, 0);
    }

    fn accumulate(&mut self, size: usize) {
        let size = size as u128;
        self.t[0] += size as u64;
        self.t[1] += (size >> 64) as u64;
    }

    fn compress(&mut self, block: &[u8], is_final: u64) {
        let mut m = Secret::from([0u64; 16]);
        let (chunks, _) = block.as_chunks::<8>();
        for (i, chunk) in chunks.iter().take(16).enumerate() {
            m[i] = u64::from_le_bytes(*chunk);
        }
        let mut v = Secret::from([0u64; 16]);
        v[0..8].copy_from_slice(self.h.get());
        v[8..16].copy_from_slice(&Self::IV);
        v[12] ^= self.t[0];
        v[13] ^= self.t[1];
        v[14] ^= is_final.wrapping_neg();
        for i in 0..12 {
            let s = &Self::SIGMA[i % 10];
            Self::g(v.get_mut(), 0, 4, 8, 12, m[s[0]], m[s[1]]);
            Self::g(v.get_mut(), 1, 5, 9, 13, m[s[2]], m[s[3]]);
            Self::g(v.get_mut(), 2, 6, 10, 14, m[s[4]], m[s[5]]);
            Self::g(v.get_mut(), 3, 7, 11, 15, m[s[6]], m[s[7]]);
            Self::g(v.get_mut(), 0, 5, 10, 15, m[s[8]], m[s[9]]);
            Self::g(v.get_mut(), 1, 6, 11, 12, m[s[10]], m[s[11]]);
            Self::g(v.get_mut(), 2, 7, 8, 13, m[s[12]], m[s[13]]);
            Self::g(v.get_mut(), 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }

    fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(32);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(24);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(63);
    }
}

impl<const N: usize> Sealed for Blake2b<N> {}

#[cfg(test)]
mod tests {
    use {super::*, hex_literal::hex};

    // https://datatracker.ietf.org/doc/html/rfc7693#appendix-A

    #[test]
    fn test_blake2b512() {
        let digest = Blake2b512::digest(b"abc");
        assert_eq!(
            digest,
            hex!(
                "BA 80 A5 3F 98 1C 4D 0D 6A 27 97 B6 9F 12 F6 E9
                4C 21 2F 14 68 5A C4 B7 4B 12 BB 6F DB FF A2 D1
                7D 87 C5 39 2A AB 79 2D C2 52 D5 DE 45 33 CC 95
                18 D3 8A A8 DB F1 92 5A B9 23 86 ED D4 00 99 23"
            )
        );
    }
}
