#![allow(unsafe_code)]
use core::{
    ptr,
    sync::atomic::{Ordering, compiler_fence},
};

#[inline]
pub fn wipe(data: &mut [u8]) {
    for byte in data.iter_mut() {
        unsafe {
            ptr::write_volatile(byte, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wipe() {
        let mut data = [0xffu8; 67];
        wipe(&mut data);
        assert_eq!(data, [0u8; 67]);
        let mut empty = [0u8; 0];
        wipe(&mut empty);
    }
}
