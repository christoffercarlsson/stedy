#[cfg(target_arch = "aarch64")]
use core::arch::aarch64::{uint8x16_t, uint32x4_t, uint64x2_t};
#[cfg(target_arch = "x86")]
use core::arch::x86::__m128i;
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::__m128i;
use {
    crate::traits::ByteArray,
    core::{
        mem::{MaybeUninit, zeroed},
        ops::{Deref, DerefMut},
        ptr,
        sync::atomic::{Ordering, compiler_fence},
    },
};

const FRAME_WORDS: usize = 64;
const OFFSET_FRAME_WORDS: usize = 29;

#[inline]
pub fn wipe(data: &mut [u8]) {
    data.wipe();
}

pub fn wipe_stack(size: usize) {
    if size > 0 {
        wipe_frames(size);
        wipe_offset_frames(size);
    }
}

#[inline(never)]
#[allow(unsafe_code)]
fn wipe_frames(size: usize) {
    let mut words = [MaybeUninit::<u64>::uninit(); FRAME_WORDS];
    let remaining = size.saturating_sub(size_of_val(&words));
    if remaining > 0 {
        wipe_frames(remaining);
    }
    for word in &mut words {
        unsafe {
            zero(word);
        }
    }
}

#[inline(never)]
#[allow(unsafe_code)]
fn wipe_offset_frames(size: usize) {
    let mut words = [MaybeUninit::<u64>::uninit(); OFFSET_FRAME_WORDS];
    wipe_frames(size);
    for word in &mut words {
        unsafe {
            zero(word);
        }
    }
}

pub trait Wipe {
    fn wipe(&mut self);

    #[doc(hidden)]
    #[inline]
    fn wipe_slice(slice: &mut [Self])
    where
        Self: Sized,
    {
        for item in slice.iter_mut() {
            item.wipe();
        }
    }
}

#[inline]
#[allow(unsafe_code)]
pub(crate) unsafe fn zero<T>(target: &mut T) {
    unsafe {
        ptr::write_volatile(target, zeroed());
    }
    compiler_fence(Ordering::SeqCst);
}

macro_rules! impl_wipe {
    ($($word:ty),*) => {$(
        impl Wipe for $word {
            #[inline]
            #[allow(unsafe_code)]
            fn wipe(&mut self) {
                unsafe {
                    zero(self);
                }
            }
        }
    )*};
}

macro_rules! impl_wipe_array {
    ($($word:ty),*) => {$(
        impl<const N: usize> Wipe for [$word; N] {
            #[inline]
            fn wipe(&mut self) {
                self.as_mut_slice().wipe();
            }
        }
    )*};
}

impl Wipe for u8 {
    #[inline]
    #[allow(unsafe_code)]
    fn wipe(&mut self) {
        unsafe {
            zero(self);
        }
    }

    #[inline]
    #[allow(unsafe_code)]
    fn wipe_slice(slice: &mut [Self]) {
        if slice.len() < 16 {
            for byte in slice.iter_mut() {
                unsafe {
                    zero(byte);
                }
            }
        } else {
            wipe_bytes(slice);
        }
    }
}

#[inline(never)]
#[allow(unsafe_code)]
fn wipe_bytes(bytes: &mut [u8]) {
    let (chunks, remaining) = bytes.as_chunks_mut::<16>();
    for chunk in chunks.iter_mut() {
        unsafe {
            zero(chunk);
        }
    }
    for byte in remaining.iter_mut() {
        unsafe {
            zero(byte);
        }
    }
}

impl_wipe!(u16, u32, u64, u128, i8, i16, i32);
impl_wipe_array!(u16, u32, u64, u128, i8, i16, i32);
#[cfg(target_arch = "aarch64")]
impl_wipe!(uint8x16_t, uint32x4_t, uint64x2_t);
#[cfg(target_arch = "aarch64")]
impl_wipe_array!(uint8x16_t, uint32x4_t, uint64x2_t);
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
impl_wipe!(__m128i);
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
impl_wipe_array!(__m128i);

impl<B> Wipe for B
where
    B: ByteArray,
{
    #[inline]
    fn wipe(&mut self) {
        self.as_mut().wipe();
    }
}

impl<T> Wipe for [T]
where
    T: Wipe,
{
    #[inline]
    fn wipe(&mut self) {
        T::wipe_slice(self);
    }
}

impl<T, const M: usize, const N: usize> Wipe for [[T; M]; N]
where
    [T; M]: Wipe,
{
    #[inline]
    fn wipe(&mut self) {
        self.as_mut_slice().wipe();
    }
}

pub(crate) struct Wiped<T>(T)
where
    T: Wipe;

impl<T> Wiped<T>
where
    T: Wipe,
{
    pub(crate) const fn new(value: T) -> Self {
        Self(value)
    }
}

impl<T> Deref for Wiped<T>
where
    T: Wipe,
{
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for Wiped<T>
where
    T: Wipe,
{
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<T> Drop for Wiped<T>
where
    T: Wipe,
{
    fn drop(&mut self) {
        self.0.wipe();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! test_wipe_words {
        ($($name:ident: $word:ty),*) => {$(
            #[test]
            fn $name() {
                let mut word = <$word>::MAX;
                word.wipe();
                assert_eq!(word, 0);
                let mut words = [<$word>::MAX; 67];
                words.wipe();
                assert_eq!(words, [0; 67]);
                let mut nested = [[<$word>::MAX; 5]; 3];
                nested.wipe();
                assert_eq!(nested, [[0; 5]; 3]);
            }
        )*};
    }

    test_wipe_words!(
        test_wipe_zeroes_u8: u8,
        test_wipe_zeroes_u16: u16,
        test_wipe_zeroes_u32: u32,
        test_wipe_zeroes_u64: u64,
        test_wipe_zeroes_u128: u128,
        test_wipe_zeroes_i8: i8,
        test_wipe_zeroes_i16: i16,
        test_wipe_zeroes_i32: i32
    );

    #[test]
    fn test_wipe() {
        let mut data = [0xffu8; 67];
        wipe(&mut data);
        assert_eq!(data, [0u8; 67]);
        let mut empty = [0u8; 0];
        wipe(&mut empty);
    }

    #[test]
    fn test_wipe_stack() {
        wipe_stack(0);
        wipe_stack(1);
        wipe_stack(4096);
    }

    #[test]
    fn test_wipe_zeroes_only_the_given_bytes() {
        let mut data = [u8::MAX; 100];
        data[3..70].wipe();
        let mut expected = [u8::MAX; 100];
        expected[3..70].fill(0);
        assert_eq!(data, expected);
    }

    #[test]
    fn test_wipe_zeroes_slices() {
        let mut data = [u32::MAX; 8];
        data[2..6].wipe();
        assert_eq!(data, [u32::MAX, u32::MAX, 0, 0, 0, 0, u32::MAX, u32::MAX]);
    }

    #[test]
    fn test_wiped_dereferences_to_inner_value() {
        let mut guard = Wiped::new([0u8; 4]);
        guard[1] = 7;
        guard.as_mut()[3] = 9;
        assert_eq!(*guard, [0, 7, 0, 9]);
        assert_eq!(guard.as_ref(), &[0, 7, 0, 9]);
    }
}
