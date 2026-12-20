use {
    crate::traits::ByteArray,
    core::{
        ops::{Deref, DerefMut},
        ptr,
        sync::atomic::{Ordering, compiler_fence},
    },
};

#[inline]
pub fn wipe(data: &mut [u8]) {
    data.wipe();
}

pub trait Wipe {
    fn wipe(&mut self);
}

macro_rules! impl_wipe {
    ($($word:ty),*) => {$(
        impl Wipe for $word {
            #[inline]
            #[allow(unsafe_code)]
            fn wipe(&mut self) {
                unsafe {
                    ptr::write_volatile(self, 0);
                }
                compiler_fence(Ordering::SeqCst);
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

impl_wipe!(u8, u16, u32, u64, u128, i8, i16, i32);
impl_wipe_array!(u16, u32, u64, u128, i8, i16, i32);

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
        for item in self.iter_mut() {
            item.wipe();
        }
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
