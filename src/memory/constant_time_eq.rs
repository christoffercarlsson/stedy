use crate::constant_time::Choice;

#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    Choice::eq_slice(a, b).to_bool()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_constant_time_eq() {
        let a = [0; 16];
        let b = [0; 16];
        let c = [1; 16];
        assert!(constant_time_eq(&a, &b));
        assert!(!constant_time_eq(&a, &c));
        assert!(!constant_time_eq(&b, &c));
        assert!(!constant_time_eq(&a[..15], &b));
    }
}
