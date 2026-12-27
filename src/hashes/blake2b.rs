use crate::{
    Error,
    hashes::Hasher,
    memory::{Block, Wipe, Wiped, constant_time_eq},
    traits::{HashFunction, Sealed},
};

#[derive(Clone)]
pub struct Blake2b<const N: usize> {
    core: Blake2bCore,
    key: [u8; Blake2bCore::MAX_KEY_SIZE],
    key_size: usize,
}

impl<const N: usize> Drop for Blake2b<N> {
    fn drop(&mut self) {
        self.key[..self.key_size].wipe();
    }
}

impl<const N: usize> Blake2b<N> {
    pub fn digest(message: &[u8], digest: &mut [u8; N]) {
        let mut hasher = Self::with_key(None);
        hasher.update(message);
        hasher.finalize_into(digest);
    }

    pub fn new(key: Option<&[u8]>) -> Result<Self, Error> {
        if key.is_some() && N < 16 {
            return Err(Error::Misuse);
        }
        if key.is_some_and(|key| key.len() > Blake2bCore::MAX_KEY_SIZE) {
            return Err(Error::InvalidKey);
        }
        Ok(Self::with_key(key))
    }

    pub fn update(&mut self, message: &[u8]) {
        self.core.update(message);
    }

    pub fn finalize_into(&mut self, digest: &mut [u8; N]) {
        self.core.finalize_into(digest);
        self.core.reset(&self.key[..self.key_size], N);
    }

    pub fn verify(&mut self, code: &[u8; N]) -> Result<(), Error> {
        const { assert!(N >= 16, "BLAKE2b tags are at least 16 bytes") }
        let mut computed = Wiped::new([0u8; N]);
        self.finalize_into(&mut computed);
        if constant_time_eq(code, computed.as_ref()) {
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

    fn finalize_into(&mut self, digest: &mut Self::Output) {
        <Self as Hasher>::finalize_into(self, digest);
    }

    fn digest(message: &[u8], digest: &mut Self::Output) {
        <Self as Hasher>::digest(message, digest);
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

    fn finalize_into(&mut self, digest: &mut Self::Output) {
        self.finalize_into(digest);
    }

    fn digest(message: &[u8], digest: &mut Self::Output) {
        Self::digest(message, digest);
    }
}

pub type Blake2b160 = Blake2b<20>;

pub type Blake2b256 = Blake2b<32>;

pub type Blake2b384 = Blake2b<48>;

pub type Blake2b512 = Blake2b<64>;

impl<const N: usize> Blake2b<N> {
    #[inline(never)]
    fn with_key(key: Option<&[u8]>) -> Self {
        const {
            assert!(
                N >= 1 && N <= Blake2bCore::MAX_OUTPUT_SIZE,
                "BLAKE2b digests are 1 to 64 bytes"
            );
        }
        let key = key.unwrap_or_default();
        let mut hasher = Self {
            core: Blake2bCore::new(),
            key: [0u8; Blake2bCore::MAX_KEY_SIZE],
            key_size: key.len(),
        };
        hasher.core.absorb_key(key, N);
        hasher.key[..key.len()].copy_from_slice(key);
        hasher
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
        let mut hasher = Self {
            core: Blake2bCore::new(),
            output_size,
        };
        hasher.core.absorb_key(key.unwrap_or_default(), output_size);
        Ok(hasher)
    }

    pub(crate) fn update(&mut self, message: &[u8]) {
        self.core.update(message);
    }

    pub(crate) fn finalize_into(&mut self, digest: &mut [u8]) {
        let size = digest.len().min(self.output_size);
        self.core.finalize_into(&mut digest[..size]);
        self.core.reset(&[], self.output_size);
    }
}

#[derive(Clone)]
struct Blake2bCore {
    h: [u64; 8],
    t: [u64; 2],
    block: Block<128>,
}

impl Drop for Blake2bCore {
    fn drop(&mut self) {
        self.h.wipe();
    }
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

    fn new() -> Self {
        Self {
            h: Self::IV,
            t: [0u64; 2],
            block: Block::<128>::new(),
        }
    }

    fn reset(&mut self, key: &[u8], output_size: usize) {
        self.h = Self::IV;
        self.t = [0u64; 2];
        self.block.clear();
        self.absorb_key(key, output_size);
    }

    fn absorb_key(&mut self, key: &[u8], output_size: usize) {
        self.h[0] ^= 0x01010000 ^ ((key.len() as u64) << 8) ^ (output_size as u64);
        if !key.is_empty() {
            self.update(key);
            self.update(&[0u8; 128][key.len()..]);
        }
    }

    fn update(&mut self, message: &[u8]) {
        self.block.blocks_except_last(message, |block| {
            Self::accumulate(&mut self.t, 128);
            Self::compress(&mut self.h, &self.t, block, 0);
        });
    }

    fn finalize_into(&mut self, digest: &mut [u8]) {
        let remaining = self.block.remaining();
        let mut block = Wiped::new([0u8; 128]);
        block[..remaining.len()].copy_from_slice(remaining);
        Self::accumulate(&mut self.t, remaining.len());
        Self::compress(&mut self.h, &self.t, block.as_ref(), 1);
        for (i, dest) in digest.chunks_mut(8).take(8).enumerate() {
            let src = Wiped::new(self.h[i].to_le_bytes());
            dest.copy_from_slice(&src[..dest.len()]);
        }
    }

    fn accumulate(t: &mut [u64; 2], size: usize) {
        let size = size as u128;
        t[0] += size as u64;
        t[1] += (size >> 64) as u64;
    }

    fn compress(h: &mut [u64; 8], t: &[u64; 2], block: &[u8], is_final: u64) {
        let mut m = Wiped::new([0u64; 16]);
        let (chunks, _) = block.as_chunks::<8>();
        for (i, chunk) in chunks.iter().take(16).enumerate() {
            m[i] = u64::from_le_bytes(*chunk);
        }
        let mut v = Wiped::new([0u64; 16]);
        v[0..8].copy_from_slice(h);
        v[8..16].copy_from_slice(&Self::IV);
        v[12] ^= t[0];
        v[13] ^= t[1];
        v[14] ^= is_final.wrapping_neg();
        for i in 0..12 {
            let s = &Self::SIGMA[i % 10];
            Self::g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            Self::g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            Self::g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            Self::g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            Self::g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            Self::g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            Self::g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            Self::g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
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
        let mut digest = [0u8; 64];
        Blake2b512::digest(b"abc", &mut digest);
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

    #[test]
    fn test_blake2b_rejects_short_keyed_digests() {
        let key = [0u8; 32];
        assert_eq!(Blake2b::<1>::new(Some(&key)).err(), Some(Error::Misuse));
        assert_eq!(Blake2b::<15>::new(Some(&key)).err(), Some(Error::Misuse));
        assert!(Blake2b::<16>::new(Some(&key)).is_ok());
        assert!(Blake2b::<64>::new(Some(&key)).is_ok());
    }

    #[test]
    fn test_blake2b_allows_short_unkeyed_digests() {
        assert!(Blake2b::<1>::new(None).is_ok());
        assert!(Blake2b::<15>::new(None).is_ok());
    }

    #[test]
    fn test_blake2b_rejects_oversized_keys() {
        let key = [0u8; 65];
        assert_eq!(
            Blake2b::<64>::new(Some(&key)).err(),
            Some(Error::InvalidKey)
        );
        assert_eq!(Blake2b::<15>::new(Some(&key)).err(), Some(Error::Misuse));
    }

    #[test]
    fn test_blake2b_resets_to_keyed_after_finalize() {
        let key = [7u8; 32];
        let mut expected = [0u8; 32];
        let mut fresh = Blake2b::<32>::new(Some(&key)).unwrap();
        fresh.update(b"second");
        fresh.finalize_into(&mut expected);
        let mut mac = Blake2b::<32>::new(Some(&key)).unwrap();
        mac.update(b"first");
        let mut code = [0u8; 32];
        mac.finalize_into(&mut code);
        assert_ne!(code, expected);
        mac.update(b"second");
        mac.finalize_into(&mut code);
        assert_eq!(code, expected);
        mac.update(b"second");
        mac.verify(&expected).unwrap();
    }

    #[test]
    fn test_blake2b_verify() {
        let key = [0u8; 32];
        let mut code = [0u8; 16];
        let mut mac = Blake2b::<16>::new(Some(&key)).unwrap();
        mac.update(b"abc");
        mac.clone().finalize_into(&mut code);
        assert_eq!(mac.clone().verify(&code), Ok(()));
        code[0] ^= 1;
        assert_eq!(mac.verify(&code), Err(Error::Verification));
    }
}
