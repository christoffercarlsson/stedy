#![allow(unsafe_code)]
use {
    super::Sha256,
    crate::memory::Wiped,
    core::{
        arch::aarch64::{
            uint32x4_t, vaddq_u32, vld1q_u8, vld1q_u32, vreinterpretq_u32_u8, vrev32q_u8,
            vsha256h2q_u32, vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32, vst1q_u32,
        },
        array::from_fn,
    },
};

pub const fn is_accelerated() -> bool {
    true
}

pub fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let (chunks, _) = block.as_chunks::<16>();
    let (keys, _) = Sha256::K.as_chunks::<4>();
    unsafe {
        let mut words = Wiped::new(from_fn::<uint32x4_t, 4, _>(|i| load(&chunks[i])));
        let initial = Wiped::new(from_fn::<uint32x4_t, 2, _>(|i| {
            vld1q_u32(state.as_ptr().add(4 * i))
        }));
        let [mut abcd, mut efgh] = *initial;
        for (i, key) in keys.iter().enumerate() {
            let sum = vaddq_u32(words[i % 4], vld1q_u32(key.as_ptr()));
            (abcd, efgh) = (
                vsha256hq_u32(abcd, efgh, sum),
                vsha256h2q_u32(efgh, abcd, sum),
            );
            if i < 12 {
                words[i % 4] = vsha256su1q_u32(
                    vsha256su0q_u32(words[i % 4], words[(i + 1) % 4]),
                    words[(i + 2) % 4],
                    words[(i + 3) % 4],
                );
            }
        }
        for (i, (value, initial)) in [abcd, efgh].into_iter().zip(initial.iter()).enumerate() {
            vst1q_u32(state.as_mut_ptr().add(4 * i), vaddq_u32(value, *initial));
        }
    }
}

fn load(bytes: &[u8; 16]) -> uint32x4_t {
    unsafe { vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(bytes.as_ptr()))) }
}
