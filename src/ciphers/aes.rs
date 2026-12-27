use crate::{
    Error,
    ciphers::{SeedableStreamCipher, SeekableStreamCipher, StreamCipher},
    memory::{Wipe, Wiped},
};

#[cfg_attr(
    all(target_arch = "aarch64", target_feature = "aes"),
    path = "aes/aarch64.rs"
)]
#[cfg_attr(
    all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature = "aes",
        target_feature = "pclmulqdq"
    ),
    path = "aes/x86.rs"
)]
#[cfg_attr(
    not(any(
        all(target_arch = "aarch64", target_feature = "aes"),
        all(
            any(target_arch = "x86", target_arch = "x86_64"),
            target_feature = "aes",
            target_feature = "pclmulqdq"
        )
    )),
    path = "aes/soft.rs"
)]
mod backend;

pub use backend::multiply;

pub struct AesCtr<const KEY_SIZE: usize> {
    round_keys: [[u8; 16]; 15],
    nonce: [u8; 12],
    counter: u32,
    keystream: [u8; 128],
    offset: u8,
    blocks: u64,
}

impl<const KEY_SIZE: usize> Drop for AesCtr<KEY_SIZE> {
    fn drop(&mut self) {
        self.round_keys.wipe();
        self.keystream.wipe();
    }
}

impl<const KEY_SIZE: usize> AesCtr<KEY_SIZE> {
    pub const fn is_accelerated() -> bool {
        backend::is_accelerated()
    }

    #[cfg(any(test, feature = "hazmat"))]
    pub fn new(key: &[u8; KEY_SIZE], nonce: &[u8; 12]) -> Self {
        let mut round_keys = Wiped::new([[0u8; 16]; 15]);
        Self::expand_key(key, &mut round_keys);
        Self::with_round_keys(&round_keys, nonce)
    }

    pub fn apply_keystream(&mut self, mut data: &mut [u8]) -> Result<(), Error> {
        if data.len() as u64 > self.available() {
            return Err(Error::LimitExceeded);
        }
        while !data.is_empty() {
            if self.offset == 128 && data.len() >= 128 {
                let (head, tail) = data.split_at_mut(128);
                self.next_blocks(head);
                data = tail;
                continue;
            }
            if self.offset == 128 {
                self.refill();
            }
            let offset = self.offset as usize;
            let take = data.len().min(128 - offset);
            let keystream = &self.keystream[offset..offset + take];
            let (head, tail) = data.split_at_mut(take);
            for (b, k) in head.iter_mut().zip(keystream.iter()) {
                *b ^= k;
            }
            self.offset += take as u8;
            data = tail;
        }
        Ok(())
    }

    pub fn seek(&mut self, counter: u32) {
        self.counter = counter;
        self.offset = 128;
        self.blocks = u64::from(u32::MAX - counter) + 1;
    }
}

impl<const KEY_SIZE: usize> StreamCipher for AesCtr<KEY_SIZE> {
    const KEY_SIZE: usize = KEY_SIZE;
    const NONCE_SIZE: usize = 12;

    type Key = [u8; KEY_SIZE];
    type Nonce = [u8; 12];

    fn apply_keystream(&mut self, data: &mut [u8]) -> Result<(), Error> {
        self.apply_keystream(data)
    }
}

macro_rules! impl_seekable_stream_cipher {
    ($key_size:literal) => {
        impl SeekableStreamCipher for AesCtr<$key_size> {
            type Schedule = [[u8; 16]; 15];

            fn schedule(key: &Self::Key, schedule: &mut Self::Schedule) {
                Self::expand_key(key, schedule);
            }

            fn with_schedule(schedule: &Self::Schedule, nonce: &Self::Nonce) -> Self {
                Self::with_round_keys(schedule, nonce)
            }

            fn seek(&mut self, counter: u32) {
                self.seek(counter);
            }
        }

        impl SeedableStreamCipher for AesCtr<$key_size> {
            const SEED_SIZE: usize = $key_size + 16;

            type Seed = [u8; Self::SEED_SIZE];

            fn seed(seed: &Self::Seed) -> Self {
                Self::seed(seed)
            }

            fn reseed(&mut self, seed: &Self::Seed) {
                self.reseed(seed);
            }
        }
    };
}

impl_seekable_stream_cipher!(16);
impl_seekable_stream_cipher!(32);

impl<const KEY_SIZE: usize> AesCtr<KEY_SIZE> {
    const ROUNDS: usize = {
        assert!(
            KEY_SIZE == 16 || KEY_SIZE == 32,
            "AES keys are 16 or 32 bytes"
        );
        KEY_SIZE / 4 + 6
    };

    pub(crate) fn hash_subkey(&self, subkey: &mut [u8; 16]) {
        *subkey = [0u8; 16];
        Self::encrypt_blocks(
            &self.round_keys,
            &[[0u8; 16]],
            core::array::from_mut(subkey),
        );
    }

    pub(crate) fn authentication_mask(&mut self, mask: &mut [u8; 16]) {
        let mut blocks = [[0u8; 16]; 8];
        for (i, block) in blocks.iter_mut().enumerate() {
            *block = self.counter_block(i as u32 + 1);
        }
        self.keystream = [0u8; 128];
        let (chunks, _) = self.keystream.as_chunks_mut::<16>();
        let chunks: &mut [[u8; 16]; 8] = chunks.try_into().expect("the keystream holds 8 blocks");
        Self::encrypt_blocks(&self.round_keys, &blocks, chunks);
        *mask = chunks[0];
        self.keystream[..16].wipe();
        self.counter = 9;
        self.offset = 16;
        self.blocks = u64::from(u32::MAX) - 8;
    }

    pub(crate) fn with_round_keys(round_keys: &[[u8; 16]; 15], nonce: &[u8; 12]) -> Self {
        Self {
            round_keys: *round_keys,
            nonce: *nonce,
            counter: 1,
            keystream: [0u8; 128],
            offset: 128,
            blocks: u64::from(u32::MAX),
        }
    }

    #[inline(never)]
    fn seed(seed: &[u8]) -> Self {
        let (key, remaining) = seed.split_at(KEY_SIZE);
        let (nonce, counter) = remaining.split_at(12);
        let key = <&[u8; KEY_SIZE]>::try_from(key).expect("AES key fits within the seed");
        let counter = <&[u8; 4]>::try_from(counter).expect("AES counter fits within the seed");
        let mut round_keys = Wiped::new([[0u8; 16]; 15]);
        Self::expand_key(key, &mut round_keys);
        Self {
            round_keys: *round_keys,
            nonce: <[u8; 12]>::try_from(nonce).expect("AES nonce fits within the seed"),
            counter: u32::from_be_bytes(*counter),
            keystream: [0u8; 128],
            offset: 128,
            blocks: u64::MAX,
        }
    }

    fn reseed(&mut self, seed: &[u8]) {
        let (key, remaining) = seed.split_at(KEY_SIZE);
        let (nonce, counter) = remaining.split_at(12);
        let key = <&[u8; KEY_SIZE]>::try_from(key).expect("AES key fits within the seed");
        let counter = <&[u8; 4]>::try_from(counter).expect("AES counter fits within the seed");
        Self::expand_key(key, &mut self.round_keys);
        self.nonce.copy_from_slice(nonce);
        self.counter = u32::from_be_bytes(*counter);
        self.keystream.wipe();
        self.offset = 128;
        self.blocks = u64::MAX;
    }

    fn encrypt_blocks<const N: usize>(
        round_keys: &[[u8; 16]; 15],
        blocks: &[[u8; 16]; N],
        data: &mut [[u8; 16]; N],
    ) {
        match KEY_SIZE {
            16 => backend::encrypt_blocks::<10, N>(round_keys, blocks, data),
            _ => backend::encrypt_blocks::<14, N>(round_keys, blocks, data),
        }
    }

    fn counter_block(&self, counter: u32) -> [u8; 16] {
        let mut block = [0u8; 16];
        block[..12].copy_from_slice(&self.nonce);
        block[12..].copy_from_slice(&counter.to_be_bytes());
        block
    }

    fn refill(&mut self) {
        let count = self.blocks.min(8) as usize;
        let skip = 8 - count;
        let mut blocks = [[0u8; 16]; 8];
        for (i, block) in blocks.iter_mut().enumerate().skip(skip) {
            *block = self.counter_block(self.counter.wrapping_add((i - skip) as u32));
        }
        self.keystream = [0u8; 128];
        let (chunks, _) = self.keystream.as_chunks_mut::<16>();
        let chunks: &mut [[u8; 16]; 8] = chunks.try_into().expect("the keystream holds 8 blocks");
        Self::encrypt_blocks(&self.round_keys, &blocks, chunks);
        self.counter = self.counter.wrapping_add(count as u32);
        self.blocks -= count as u64;
        self.offset = (16 * skip) as u8;
    }

    fn available(&self) -> u64 {
        self.blocks
            .saturating_mul(16)
            .saturating_add(128 - u64::from(self.offset))
    }

    fn next_blocks(&mut self, data: &mut [u8]) {
        let mut blocks = [[0u8; 16]; 8];
        for (i, block) in blocks.iter_mut().enumerate() {
            *block = self.counter_block(self.counter.wrapping_add(i as u32));
        }
        let (chunks, _) = data.as_chunks_mut::<16>();
        let chunks = chunks.try_into().expect("a batch holds 8 blocks");
        Self::encrypt_blocks(&self.round_keys, &blocks, chunks);
        self.counter = self.counter.wrapping_add(8);
        self.blocks = self.blocks.saturating_sub(8);
    }

    fn expand_key(key: &[u8; KEY_SIZE], round_keys: &mut [[u8; 16]; 15]) {
        let nk = KEY_SIZE / 4;
        let mut words = Wiped::new([0u32; 60]);
        let (chunks, _) = key.as_chunks::<4>();
        for (i, chunk) in chunks.iter().enumerate() {
            words[i] = u32::from_le_bytes(*chunk);
        }
        let mut rcon = 1u8;
        for i in nk..4 * (Self::ROUNDS + 1) {
            let mut temp = words[i - 1];
            if i % nk == 0 {
                temp = Self::sub_word(temp.rotate_right(8)) ^ u32::from(rcon);
                rcon = (rcon << 1) ^ (0x1b & (rcon >> 7).wrapping_neg());
            } else if nk > 6 && i % nk == 4 {
                temp = Self::sub_word(temp);
            }
            words[i] = words[i - nk] ^ temp;
        }
        let (chunks, _) = words.as_chunks::<4>();
        for (i, chunk) in chunks.iter().enumerate() {
            let (bytes, _) = round_keys[i].as_chunks_mut::<4>();
            for (j, b) in bytes.iter_mut().enumerate() {
                b.copy_from_slice(&chunk[j].to_le_bytes());
            }
        }
    }

    #[allow(clippy::inline_always)]
    #[inline(always)]
    fn sub_word(word: u32) -> u32 {
        let mut block = Wiped::new([[0u8; 16]]);
        let (chunks, _) = block[0].as_chunks_mut::<4>();
        for chunk in chunks.iter_mut() {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        let mut data = Wiped::new([[0u8; 16]]);
        backend::encrypt_blocks::<1, 1>(&[[0u8; 16]; 15], &block, &mut data);
        u32::from_le_bytes([data[0][0], data[0][1], data[0][2], data[0][3]])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aes_ctr_is_accelerated() {
        let expected = cfg!(any(
            all(target_arch = "aarch64", target_feature = "aes"),
            all(
                any(target_arch = "x86", target_arch = "x86_64"),
                target_feature = "aes",
                target_feature = "pclmulqdq"
            )
        ));
        assert_eq!(AesCtr::<16>::is_accelerated(), expected);
        assert_eq!(AesCtr::<32>::is_accelerated(), expected);
    }

    #[test]
    fn test_aes_ctr_keystream_in_pieces_matches_one_request() {
        let mut expected = [0u8; 700];
        AesCtr::<32>::new(&[7u8; 32], &[9u8; 12])
            .apply_keystream(&mut expected)
            .unwrap();
        let mut cipher = AesCtr::<32>::new(&[7u8; 32], &[9u8; 12]);
        let mut actual = [0u8; 700];
        let mut remaining = &mut actual[..];
        for size in [1, 15, 16, 17, 100, 128, 129, 250, 44] {
            let (head, tail) = remaining.split_at_mut(size);
            cipher.apply_keystream(head).unwrap();
            remaining = tail;
        }
        assert_eq!(actual, expected);
    }

    #[test]
    fn test_aes_ctr_stops_at_the_last_counter() {
        let mut expected = [0u8; 48];
        let mut cipher = AesCtr::<16>::new(&[7u8; 16], &[9u8; 12]);
        for (i, block) in expected.chunks_mut(16).enumerate() {
            cipher.seek(u32::MAX - 2 + i as u32);
            cipher.apply_keystream(block).unwrap();
        }
        cipher.seek(u32::MAX - 2);
        let mut actual = [0u8; 48];
        cipher.apply_keystream(&mut actual[..20]).unwrap();
        cipher.apply_keystream(&mut actual[20..]).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(
            cipher.apply_keystream(&mut [0u8; 1]),
            Err(Error::LimitExceeded)
        );
        cipher.seek(u32::MAX - 2);
        assert_eq!(
            cipher.apply_keystream(&mut [0u8; 49]),
            Err(Error::LimitExceeded)
        );
    }
}
