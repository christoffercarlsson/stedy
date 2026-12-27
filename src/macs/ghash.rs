use crate::{
    ciphers::{AesCtr, SeekableStreamCipher, multiply},
    macs::Authenticator,
    memory::{Wipe, Wiped, constant_time_eq},
};

pub struct GHash {
    h: u128,
    y: u128,
    mask: [u8; 16],
}

impl Drop for GHash {
    fn drop(&mut self) {
        self.h.wipe();
        self.y.wipe();
        self.mask.wipe();
    }
}

impl<const KEY_SIZE: usize> Authenticator<AesCtr<KEY_SIZE>> for GHash
where
    AesCtr<KEY_SIZE>: SeekableStreamCipher<Schedule = [[u8; 16]; 15]>,
{
    type Key = [u8; 16];
    type Output = [u8; 16];

    fn key(schedule: &[[u8; 16]; 15], key: &mut Self::Key) {
        let cipher = AesCtr::<KEY_SIZE>::with_round_keys(schedule, &[0u8; 12]);
        cipher.hash_subkey(key);
    }

    fn new(cipher: &mut AesCtr<KEY_SIZE>, key: &Self::Key) -> Self {
        let mut mac = Self {
            h: Self::element(key),
            y: 0,
            mask: [0u8; 16],
        };
        cipher.authentication_mask(&mut mac.mask);
        mac
    }

    fn tag(&mut self, ciphertext: &[u8], aad: Option<&[u8]>, tag: &mut Self::Output) {
        self.calculate_tag(ciphertext, aad);
        self.finalize_into(tag);
    }

    fn verify(&mut self, ciphertext: &[u8], aad: Option<&[u8]>, tag: &Self::Output) -> bool {
        self.calculate_tag(ciphertext, aad);
        let mut computed = Wiped::new([0u8; 16]);
        self.finalize_into(&mut computed);
        constant_time_eq(computed.as_ref(), tag)
    }
}

impl GHash {
    fn calculate_tag(&mut self, ciphertext: &[u8], aad: Option<&[u8]>) {
        let aad = aad.unwrap_or_default();
        self.update(aad);
        self.update(ciphertext);
        let mut lengths = [0u8; 16];
        lengths[..8].copy_from_slice(&((aad.len() as u64) << 3).to_be_bytes());
        lengths[8..].copy_from_slice(&((ciphertext.len() as u64) << 3).to_be_bytes());
        self.update(&lengths);
    }

    fn update(&mut self, message: &[u8]) {
        let (batches, remaining) = message.as_chunks::<128>();
        if !batches.is_empty() {
            let mut powers = Wiped::new([self.h; 8]);
            self.powers(&mut powers);
            let mut x = Wiped::new([0u128; 8]);
            for batch in batches {
                let (blocks, _) = batch.as_chunks::<16>();
                for (x, block) in x.iter_mut().rev().zip(blocks.iter()) {
                    *x = Self::element(block);
                }
                x[7] ^= self.y;
                self.y = multiply(&x, &powers);
            }
        }
        for chunk in remaining.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            let x = Wiped::new([self.y ^ Self::element(&block)]);
            self.y = multiply(&x, core::array::from_ref(&self.h));
        }
    }

    fn powers(&self, powers: &mut [u128; 8]) {
        for i in 1..8 {
            let (previous, next) = powers.split_at_mut(i);
            next[0] = multiply(
                core::array::from_ref(&previous[i - 1]),
                core::array::from_ref(&self.h),
            );
        }
    }

    fn finalize_into(&self, tag: &mut [u8; 16]) {
        *tag = self.y.reverse_bits().to_be_bytes();
        for (t, m) in tag.iter_mut().zip(self.mask.iter()) {
            *t ^= m;
        }
    }

    fn element(block: &[u8; 16]) -> u128 {
        u128::from_be_bytes(*block).reverse_bits()
    }
}
