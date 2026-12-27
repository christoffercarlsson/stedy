pub fn xor(x: &mut [u8], y: &[u8]) {
    for (a, b) in x.iter_mut().zip(y) {
        *a ^= b;
    }
}

#[cfg(test)]
mod tests {
    use {super::*, hex_literal::hex};

    #[test]
    fn test_xor() {
        let mut x = hex!("00ba584e8d77f1389f268cd8");
        let y = hex!("0081818afef3ece352cf0ac3");
        let z = hex!("003bd9c473841ddbcde9861b");
        xor(&mut x, &y);
        assert_eq!(x, z);
    }

    #[test]
    fn test_xor_different_sizes() {
        let mut x = hex!("00ba584e8d77f1389f268cd8");
        let y = hex!("0081818afef3ece3");
        let z = hex!("003bd9c473841ddb9f268cd8");
        xor(&mut x, &y);
        assert_eq!(x, z);
    }
}
