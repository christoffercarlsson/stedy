#![allow(unsafe_code)]
#[cfg(target_arch = "x86")]
use core::arch::x86::{
    __m128i, _mm_add_epi32, _mm_alignr_epi8, _mm_blend_epi16, _mm_loadu_si128, _mm_set_epi64x,
    _mm_sha256msg1_epu32, _mm_sha256msg2_epu32, _mm_sha256rnds2_epu32, _mm_shuffle_epi8,
    _mm_shuffle_epi32, _mm_storeu_si128,
};
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::{
    __m128i, _mm_add_epi32, _mm_alignr_epi8, _mm_blend_epi16, _mm_loadu_si128, _mm_set_epi64x,
    _mm_sha256msg1_epu32, _mm_sha256msg2_epu32, _mm_sha256rnds2_epu32, _mm_shuffle_epi8,
    _mm_shuffle_epi32, _mm_storeu_si128,
};
use {
    super::Sha256,
    crate::memory::Wiped,
    core::{array::from_fn, hint::black_box},
};

pub const fn is_accelerated() -> bool {
    true
}

pub fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let (chunks, _) = block.as_chunks::<16>();
    let (keys, _) = Sha256::K.as_chunks::<4>();
    let (groups, _) = keys.as_chunks::<4>();
    unsafe {
        let mut words = Wiped::new(from_fn::<__m128i, 4, _>(|i| load(&chunks[i])));
        let [w0, w1, w2, w3] = &mut *words;
        let dcba = _mm_loadu_si128(state.as_ptr().cast());
        let hgfe = _mm_loadu_si128(state.as_ptr().add(4).cast());
        let cdab = _mm_shuffle_epi32::<0xb1>(dcba);
        let efgh = _mm_shuffle_epi32::<0x1b>(hgfe);
        let initial = Wiped::new([
            _mm_alignr_epi8::<8>(cdab, efgh),
            _mm_blend_epi16::<0xf0>(efgh, cdab),
        ]);
        let [mut abef, mut cdgh] = *initial;
        for (group, keys) in black_box(groups).iter().enumerate() {
            for key in keys {
                if group > 0 {
                    let sum = _mm_add_epi32(
                        _mm_sha256msg1_epu32(*w0, *w1),
                        _mm_alignr_epi8::<4>(*w3, *w2),
                    );
                    *w0 = _mm_sha256msg2_epu32(sum, *w3);
                }
                let sum = _mm_add_epi32(*w0, _mm_loadu_si128(key.as_ptr().cast()));
                cdgh = _mm_sha256rnds2_epu32(cdgh, abef, sum);
                abef = _mm_sha256rnds2_epu32(abef, cdgh, _mm_shuffle_epi32::<0x0e>(sum));
                (*w0, *w1, *w2, *w3) = (*w1, *w2, *w3, *w0);
            }
        }
        let feba = _mm_shuffle_epi32::<0x1b>(_mm_add_epi32(abef, initial[0]));
        let dchg = _mm_shuffle_epi32::<0xb1>(_mm_add_epi32(cdgh, initial[1]));
        _mm_storeu_si128(
            state.as_mut_ptr().cast(),
            _mm_blend_epi16::<0xf0>(feba, dchg),
        );
        _mm_storeu_si128(
            state.as_mut_ptr().add(4).cast(),
            _mm_alignr_epi8::<8>(dchg, feba),
        );
    }
}

fn load(bytes: &[u8; 16]) -> __m128i {
    unsafe {
        let mask = _mm_set_epi64x(0x0c0d_0e0f_0809_0a0b, 0x0405_0607_0001_0203);
        _mm_shuffle_epi8(_mm_loadu_si128(bytes.as_ptr().cast()), mask)
    }
}
