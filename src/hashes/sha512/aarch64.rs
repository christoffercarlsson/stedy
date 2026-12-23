#![allow(unsafe_code)]
use {
    super::Sha512Core,
    crate::memory::Wiped,
    core::{
        arch::aarch64::{
            uint64x2_t, vaddq_u64, vextq_u64, vld1q_u8, vld1q_u64, vreinterpretq_u64_u8,
            vrev64q_u8, vsha512h2q_u64, vsha512hq_u64, vsha512su0q_u64, vsha512su1q_u64, vst1q_u64,
        },
        array::from_fn,
    },
};

pub const fn is_accelerated() -> bool {
    true
}

pub fn compress(state: &mut [u64; 8], block: &[u8; 128]) {
    let (chunks, _) = block.as_chunks::<16>();
    let (keys, _) = Sha512Core::K.as_chunks::<2>();
    unsafe {
        let mut words = Wiped::new(from_fn::<uint64x2_t, 8, _>(|i| load(&chunks[i])));
        let initial = Wiped::new(from_fn::<uint64x2_t, 4, _>(|i| {
            vld1q_u64(state.as_ptr().add(2 * i))
        }));
        let [mut ab, mut cd, mut ef, mut gh] = *initial;
        for (i, key) in keys.iter().enumerate() {
            if i >= 8 {
                words[i % 8] = vsha512su1q_u64(
                    vsha512su0q_u64(words[i % 8], words[(i + 1) % 8]),
                    words[(i + 7) % 8],
                    vextq_u64::<1>(words[(i + 4) % 8], words[(i + 5) % 8]),
                );
            }
            let sum = vaddq_u64(words[i % 8], vld1q_u64(key.as_ptr()));
            let sum = vaddq_u64(vextq_u64::<1>(sum, sum), gh);
            let t = vsha512hq_u64(sum, vextq_u64::<1>(ef, gh), vextq_u64::<1>(cd, ef));
            (ab, cd, ef, gh) = (vsha512h2q_u64(t, cd, ab), ab, vaddq_u64(cd, t), ef);
        }
        for (i, (value, initial)) in [ab, cd, ef, gh].into_iter().zip(initial.iter()).enumerate() {
            vst1q_u64(state.as_mut_ptr().add(2 * i), vaddq_u64(value, *initial));
        }
    }
}

fn load(bytes: &[u8; 16]) -> uint64x2_t {
    unsafe { vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(bytes.as_ptr()))) }
}
