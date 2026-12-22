use {
    crate::{
        Error,
        constant_time::Choice,
        elliptic_curves::{ByteOrder, FieldElement},
        memory::{Wipe, Wiped, wipe},
        traits::{ByteArray, CryptoRng},
    },
    core::{
        array::from_fn,
        marker::PhantomData,
        ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign},
    },
};

pub struct Shamir;

impl Shamir {
    pub fn split<'a, const K: usize, const N: usize>(
        secret: &[u8],
        rng: &mut impl CryptoRng,
        output: &'a mut [u8],
    ) -> Result<[&'a [u8]; N], Error> {
        ShamirWith::<Gf256>::split::<K, N>(secret, rng, output)
    }

    pub fn combine<'a, const K: usize>(
        shares: [&[u8]; K],
        secret: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        ShamirWith::<Gf256>::combine(shares, secret)
    }

    #[cfg(stedy_ffi)]
    pub(crate) fn split_into(
        rng: &mut impl CryptoRng,
        threshold: usize,
        count: usize,
        secret: &[u8],
        output: &mut [u8],
    ) -> Result<usize, Error> {
        if threshold > ShamirWith::<Gf256>::MAX_SHARES {
            wipe(output);
            return Err(Error::Misuse);
        }
        let mut coefficients = Wiped::new([Gf256::ZERO; ShamirWith::<Gf256>::MAX_SHARES]);
        ShamirWith::<Gf256>::split_into(rng, count, secret, output, &mut coefficients[..threshold])
    }

    #[cfg(stedy_ffi)]
    pub(crate) fn combine_into<'s>(
        threshold: usize,
        share: &impl Fn(usize) -> &'s [u8],
        secret: &mut [u8],
    ) -> Result<usize, Error> {
        if threshold > ShamirWith::<Gf256>::MAX_SHARES {
            wipe(secret);
            return Err(Error::Misuse);
        }
        let mut pairs = [(Gf256::ZERO, Gf256::ZERO); ShamirWith::<Gf256>::MAX_SHARES];
        ShamirWith::<Gf256>::combine_into(share, &mut pairs[..threshold], secret)
    }
}

struct ShamirWith<F>
where
    F: FieldElement,
{
    _marker: PhantomData<F>,
}

impl<F> ShamirWith<F>
where
    F: FieldElement,
{
    const CHUNK_SIZE: usize = F::CAPACITY / 8;
    const MAX_SHARES: usize = if F::CAPACITY < u32::BITS as usize {
        (1 << F::CAPACITY) - 1
    } else {
        u32::MAX as usize
    };
    const ELEMENT_SIZE: usize = F::Bytes::SIZE;

    fn split<'a, const K: usize, const N: usize>(
        secret: &[u8],
        rng: &mut impl CryptoRng,
        output: &'a mut [u8],
    ) -> Result<[&'a [u8]; N], Error> {
        const {
            assert!(
                N <= Self::MAX_SHARES,
                "the field has an index for every share"
            );
        }
        const { assert!(K <= N, "the threshold is at most the number of shares") }
        let mut coefficients = Wiped::new([F::ZERO; K]);
        let share_size = Self::split_into(rng, N, secret, output, coefficients.as_mut_slice())?;
        let output = &*output;
        let shares: [&'a [u8]; N] = from_fn(|i| {
            let begin = i * share_size;
            let end = begin + share_size;
            &output[begin..end]
        });
        Ok(shares)
    }

    fn split_into(
        rng: &mut impl CryptoRng,
        count: usize,
        secret: &[u8],
        output: &mut [u8],
        coefficients: &mut [F],
    ) -> Result<usize, Error> {
        let threshold = coefficients.len();
        let columns = secret.len().div_ceil(Self::CHUNK_SIZE);
        let share_size = 4 + columns * Self::ELEMENT_SIZE;
        if threshold == 0
            || threshold > count
            || count > Self::MAX_SHARES
            || count * share_size > output.len()
        {
            wipe(output);
            return Err(Error::Misuse);
        }
        for (i, share) in output.chunks_mut(share_size).take(count).enumerate() {
            let x = (i + 1) as u32;
            share[..4].copy_from_slice(&x.to_be_bytes());
        }
        for share in output.chunks_mut(share_size).take(threshold).skip(1) {
            if let Err(error) = rng.fill(&mut share[4..]) {
                wipe(output);
                return Err(error);
            }
        }
        let mut chunk = Wiped::new(F::Bytes::new());
        for i in 0..columns {
            Self::encode_chunk(secret, i, &mut chunk);
            Self::split_chunk(share_size, i, &chunk, count, output, coefficients);
        }
        Ok(share_size)
    }

    fn combine<'a, const K: usize>(
        shares: [&[u8]; K],
        secret: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let mut pairs = [(F::ZERO, F::ZERO); K];
        let size = Self::combine_into(&|i| shares[i], &mut pairs, secret)?;
        Ok(&secret[..size])
    }

    fn combine_into<'s>(
        share: &impl Fn(usize) -> &'s [u8],
        pairs: &mut [(F, F)],
        secret: &mut [u8],
    ) -> Result<usize, Error> {
        Self::combine_secret(share, pairs, secret).inspect_err(|_| wipe(secret))
    }

    fn encode_chunk(secret: &[u8], index: usize, bytes: &mut F::Bytes) {
        let begin = index * Self::CHUNK_SIZE;
        let end = (begin + Self::CHUNK_SIZE).min(secret.len());
        let chunk = &secret[begin..end];
        bytes.as_mut().fill(0);
        bytes.as_mut()[..chunk.len()].copy_from_slice(chunk);
    }

    fn split_chunk(
        share_size: usize,
        index: usize,
        secret: &F::Bytes,
        count: usize,
        output: &mut [u8],
        coefficients: &mut [F],
    ) {
        Self::calculate_coefficients(share_size, index, secret, output, coefficients);
        for i in 0..count {
            let x = (i + 1) as u32;
            let sub_share = Self::calculate_share(x, coefficients);
            let begin = i * share_size + (4 + index * Self::ELEMENT_SIZE);
            let end = begin + Self::ELEMENT_SIZE;
            output[begin..end].copy_from_slice(sub_share.as_ref());
        }
    }

    fn calculate_coefficients(
        share_size: usize,
        index: usize,
        secret: &F::Bytes,
        output: &[u8],
        coefficients: &mut [F],
    ) {
        let mut bytes = Wiped::new(secret.clone());
        Self::reverse_if_big_endian(&mut bytes);
        coefficients[0] = F::from(&*bytes);
        let offset = 4 + index * Self::ELEMENT_SIZE;
        for (i, coefficient) in coefficients.iter_mut().enumerate().skip(1) {
            let begin = i * share_size + offset;
            let end = begin + Self::ELEMENT_SIZE;
            bytes.as_mut().copy_from_slice(&output[begin..end]);
            *coefficient = F::from(&*bytes);
        }
    }

    fn calculate_share(x: u32, coefficients: &[F]) -> F::Bytes {
        let x = F::from_u32(x);
        let mut t = Wiped::new(F::ZERO);
        for &coefficient in coefficients.iter().rev() {
            *t = *t * x + coefficient;
        }
        (*t).into()
    }

    fn calculate_columns<'s>(
        share: &impl Fn(usize) -> &'s [u8],
        threshold: usize,
        secret: &[u8],
    ) -> Result<usize, Error> {
        if threshold == 0 {
            return Err(Error::Misuse);
        }
        let share_size = share(0).len();
        if share_size < 4 {
            return Err(Error::Encoding);
        }
        let payload_size = share_size - 4;
        if !payload_size.is_multiple_of(Self::ELEMENT_SIZE) {
            return Err(Error::Encoding);
        }
        let valid = |share: &[u8]| {
            share.len() == share_size
                && (1..=Self::MAX_SHARES).contains(&(Self::index(share) as usize))
        };
        if !(0..threshold).all(|i| valid(share(i))) {
            return Err(Error::Encoding);
        }
        let columns = payload_size / Self::ELEMENT_SIZE;
        if secret.len() >= columns * Self::CHUNK_SIZE {
            Ok(columns)
        } else {
            Err(Error::Misuse)
        }
    }

    fn combine_column(pairs: &[(F, F)], output: &mut F::Bytes) {
        let mut secret = Wiped::new(F::ZERO);
        for (j, &pair) in pairs.iter().enumerate() {
            let (xj, yj) = pair;
            let mut lambda = F::ONE;
            for (m, &pair) in pairs.iter().enumerate() {
                if m == j {
                    continue;
                }
                let (xm, _) = pair;
                lambda *= xm * (xm - xj).invert();
            }
            *secret += yj * lambda;
        }
        *output = (*secret).into();
        Self::reverse_if_big_endian(output);
    }

    fn combine_secret<'s>(
        share: &impl Fn(usize) -> &'s [u8],
        pairs: &mut [(F, F)],
        secret: &mut [u8],
    ) -> Result<usize, Error> {
        let columns = Self::calculate_columns(share, pairs.len(), secret)?;
        let mut column = Wiped::new(F::Bytes::new());
        for i in 0..columns {
            let begin = 4 + i * Self::ELEMENT_SIZE;
            let end = begin + Self::ELEMENT_SIZE;
            for (j, pair) in pairs.iter_mut().enumerate() {
                let share = share(j);
                let bytes = F::Bytes::try_from_slice(&share[begin..end])
                    .expect("Each secret column is one field element");
                *pair = (F::from_u32(Self::index(share)), F::from(&bytes));
            }
            Self::combine_column(pairs, &mut column);
            let offset = i * Self::CHUNK_SIZE;
            secret[offset..offset + Self::CHUNK_SIZE]
                .copy_from_slice(&column.as_ref()[..Self::CHUNK_SIZE]);
        }
        Ok(columns * Self::CHUNK_SIZE)
    }

    fn index(share: &[u8]) -> u32 {
        u32::from_be_bytes([share[0], share[1], share[2], share[3]])
    }

    fn reverse_if_big_endian(bytes: &mut F::Bytes) {
        if F::BYTE_ORDER == ByteOrder::BigEndian {
            bytes.as_mut().reverse();
        }
    }
}

#[derive(Clone, Copy)]
struct Gf256(u8);

impl Wipe for Gf256 {
    fn wipe(&mut self) {
        self.0.wipe();
    }
}

impl Gf256 {
    const POLYNOMIAL: u8 = 0x1b;

    fn add(self, rhs: Self) -> Self {
        Self(self.0 ^ rhs.0)
    }

    fn mul(self, rhs: Self) -> Self {
        let mut a = self.0;
        let mut b = rhs.0;
        let mut r = 0u8;
        for _ in 0..8 {
            r ^= a & Choice::nonzero(b & 1).mask::<u8>();
            a = (a << 1) ^ (Self::POLYNOMIAL & Choice::nonzero(a >> 7).mask::<u8>());
            b >>= 1;
        }
        Self(r)
    }

    fn square(self) -> Self {
        self.mul(self)
    }

    fn invert(self) -> Self {
        let x = self;
        let x4 = x.square().square();
        let x8 = x4.square();
        let x9 = x8.mul(x);
        let x25 = x8.square().mul(x9);
        let x50 = x25.square();
        let x250 = x50.square().square().mul(x50);
        x250.mul(x4)
    }

    fn sqrt(self) -> Self {
        let mut x = self;
        for _ in 0..7 {
            x = x.square();
        }
        x
    }

    fn swap(a: &mut Self, b: &mut Self, condition: Choice) {
        let swapped = *a;
        *a = Self::select(*a, *b, condition);
        *b = Self::select(*b, swapped, condition);
    }

    fn select(a: Self, b: Self, condition: Choice) -> Self {
        Self(condition.select(a.0, b.0))
    }

    fn ct_eq(self, other: Self) -> Choice {
        Choice::eq(self.0, other.0)
    }
}

impl Add for Gf256 {
    type Output = Self;

    fn add(self, rhs: Self) -> Self::Output {
        self.add(rhs)
    }
}

impl AddAssign for Gf256 {
    fn add_assign(&mut self, rhs: Self) {
        *self = self.add(rhs);
    }
}

impl Sub for Gf256 {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self::Output {
        self.add(rhs)
    }
}

impl SubAssign for Gf256 {
    fn sub_assign(&mut self, rhs: Self) {
        *self = self.sub(rhs);
    }
}

impl Neg for Gf256 {
    type Output = Self;

    fn neg(self) -> Self::Output {
        self
    }
}

impl Mul for Gf256 {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self::Output {
        self.mul(rhs)
    }
}

impl MulAssign for Gf256 {
    fn mul_assign(&mut self, rhs: Self) {
        *self = self.mul(rhs);
    }
}

impl From<&[u8; 1]> for Gf256 {
    fn from(value: &[u8; 1]) -> Self {
        Self(value[0])
    }
}

impl From<Gf256> for [u8; 1] {
    fn from(value: Gf256) -> Self {
        [value.0]
    }
}

impl FieldElement for Gf256 {
    const ZERO: Self = Self(0);
    const ONE: Self = Self(1);

    const CAPACITY: usize = 8;
    const BYTE_ORDER: ByteOrder = ByteOrder::LittleEndian;

    type Bytes = [u8; 1];

    fn swap(a: &mut Self, b: &mut Self, condition: Choice) {
        Self::swap(a, b, condition);
    }

    fn select(a: &Self, b: &Self, condition: Choice) -> Self {
        Self::select(*a, *b, condition)
    }

    fn ct_eq(&self, other: &Self) -> Choice {
        Self::ct_eq(*self, *other)
    }

    fn square(self) -> Self {
        self.square()
    }

    fn invert(self) -> Self {
        self.invert()
    }

    fn sqrt(self, b: Self) -> (Self, Choice) {
        let valid = !b.ct_eq(Self::ZERO);
        let r = self.mul(b.invert()).sqrt();
        (Self::select(Self::ZERO, r, valid), valid)
    }

    fn from_u32(value: u32) -> Self {
        Self(value as u8)
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{csprngs::ChaCha20Rng, elliptic_curves::Field25519},
    };

    #[test]
    fn test_shamir_secret_sharing() {
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        let mut secret = [0u8; 32];
        rng.fill(&mut secret).unwrap();
        assert_eq!(
            secret,
            [
                189, 98, 126, 118, 130, 133, 147, 107, 179, 195, 232, 245, 105, 149, 156, 11, 102,
                238, 246, 149, 42, 27, 28, 74, 169, 187, 175, 23, 175, 195, 58, 204
            ]
        );
        let mut output = [0u8; 108];
        let shares = Shamir::split::<2, 3>(&secret, &mut rng, &mut output).unwrap();
        assert_eq!(shares.len(), 3);
        assert_eq!(
            shares[0],
            [
                0, 0, 0, 1, 119, 127, 157, 20, 165, 186, 73, 158, 204, 105, 118, 171, 189, 230,
                158, 29, 11, 58, 29, 191, 253, 26, 100, 130, 172, 26, 2, 181, 159, 90, 63, 40
            ]
        );
        assert_eq!(
            shares[1],
            [
                0, 0, 0, 2, 50, 88, 163, 178, 204, 251, 60, 154, 77, 140, 207, 73, 218, 115, 152,
                39, 188, 93, 59, 193, 159, 25, 236, 193, 163, 226, 238, 72, 207, 234, 48, 31
            ]
        );
        assert_eq!(
            shares[2],
            [
                0, 0, 0, 3, 248, 69, 64, 208, 235, 196, 230, 111, 50, 38, 81, 23, 14, 0, 154, 49,
                209, 137, 208, 235, 72, 24, 148, 9, 166, 67, 67, 234, 255, 115, 53, 251
            ]
        );
        let mut buffer = [0u8; 32];
        let result = Shamir::combine([shares[2], shares[1]], &mut buffer).unwrap();
        assert_eq!(result, secret);
    }

    #[test]
    fn test_shamir_field25519() {
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        let mut secret = [0u8; 32];
        rng.fill(&mut secret).unwrap();
        let mut output = [0u8; 204];
        let shares =
            ShamirWith::<Field25519>::split::<2, 3>(&secret, &mut rng, &mut output).unwrap();
        assert_eq!(
            shares[0],
            [
                0, 0, 0, 1, 135, 128, 97, 217, 169, 196, 109, 97, 51, 110, 135, 84, 62, 9, 159, 33,
                211, 194, 226, 192, 1, 29, 148, 18, 175, 92, 93, 186, 223, 92, 64, 100, 255, 185,
                144, 5, 108, 180, 103, 227, 33, 249, 180, 55, 133, 138, 84, 78, 248, 192, 49, 168,
                83, 96, 159, 150, 163, 210, 249, 205, 252, 103, 187, 90
            ]
        );
        assert_eq!(
            shares[1],
            [
                0, 0, 0, 2, 100, 158, 68, 60, 209, 3, 72, 87, 179, 24, 38, 179, 18, 125, 161, 55,
                64, 151, 206, 235, 216, 30, 12, 219, 180, 253, 10, 93, 16, 246, 69, 72, 69, 115,
                33, 11, 216, 104, 207, 198, 67, 242, 105, 111, 10, 21, 169, 156, 240, 129, 99, 80,
                167, 192, 62, 45, 71, 165, 243, 155, 249, 207, 118, 53
            ]
        );
        assert_eq!(
            shares[2],
            [
                0, 0, 0, 3, 65, 188, 39, 159, 248, 66, 34, 77, 51, 195, 196, 17, 231, 240, 163, 77,
                173, 107, 186, 22, 176, 32, 132, 163, 186, 158, 184, 255, 64, 143, 75, 44, 139, 44,
                178, 16, 68, 29, 55, 170, 101, 235, 30, 167, 143, 159, 253, 234, 232, 66, 149, 248,
                250, 32, 222, 195, 234, 119, 237, 105, 246, 55, 50, 16
            ]
        );
        let mut buffer = [0u8; 62];
        let result =
            ShamirWith::<Field25519>::combine([shares[2], shares[1]], &mut buffer).unwrap();
        assert_eq!(result.len(), 62);
        assert_eq!(result[..32], secret);
        assert_eq!(result[32..], [0u8; 30]);
    }

    #[test]
    fn test_shamir_wipes_secret_on_error() {
        let mut buffer = [0xffu8; 32];
        assert_eq!(
            Shamir::combine([&[0, 0, 0, 1], &[0, 0, 0, 0]], &mut buffer),
            Err(Error::Encoding)
        );
        assert_eq!(buffer, [0u8; 32]);
    }

    #[test]
    fn test_shamir_wipes_shares_on_error() {
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        let mut output = [0xffu8; 107];
        assert!(matches!(
            Shamir::split::<2, 3>(&[1u8; 32], &mut rng, &mut output),
            Err(Error::Misuse)
        ));
        assert_eq!(output, [0u8; 107]);
    }

    #[cfg(feature = "hazmat")]
    #[test]
    fn test_shamir_wipes_shares_on_rng_error() {
        let mut rng = crate::csprngs::TestVectorRng::from([0u8; 16].as_ref());
        let mut output = [0xffu8; 108];
        assert!(matches!(
            Shamir::split::<2, 3>(&[1u8; 32], &mut rng, &mut output),
            Err(Error::LimitExceeded)
        ));
        assert_eq!(output, [0u8; 108]);
    }
}
