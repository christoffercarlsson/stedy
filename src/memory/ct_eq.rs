use crate::ct::Choice;

#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    Choice::eq_slice(a, b).to_bool()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ct_eq() {
        let a = [0; 16];
        let b = [0; 16];
        let c = [1; 16];
        assert!(ct_eq(&a, &b));
        assert!(!ct_eq(&a, &c));
        assert!(!ct_eq(&b, &c));
        assert!(!ct_eq(&a[..15], &b));
    }
}
