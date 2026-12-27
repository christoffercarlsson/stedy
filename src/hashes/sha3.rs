use crate::{
    hashes::{Hasher, KeccakF1600, KeccakPermutation, Sponge},
    traits::{HashFunction, Sealed},
};

pub struct Sha3_224(Sha3<144, 28, KeccakF1600>);

impl Clone for Sha3_224 {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }

    fn clone_from(&mut self, source: &Self) {
        self.0.clone_from(&source.0);
    }
}

impl Sha3_224 {
    pub fn digest(message: &[u8], digest: &mut [u8; 28]) {
        Sha3::<144, 28, KeccakF1600>::digest(message, digest);
    }

    #[must_use]
    pub fn new() -> Self {
        Self(Sha3::<144, 28, KeccakF1600>::new())
    }

    pub fn update(&mut self, message: &[u8]) {
        self.0.update(message);
    }

    pub fn finalize_into(&mut self, digest: &mut [u8; 28]) {
        self.0.finalize_into(digest);
        *self = Self::new();
    }
}

impl Default for Sha3_224 {
    fn default() -> Self {
        Self::new()
    }
}

impl HashFunction for Sha3_224 {
    const ID: u16 = 0x0705;

    type Output = <Self as Hasher>::Output;

    fn new() -> Self {
        <Self as Hasher>::new()
    }

    fn update(&mut self, message: &[u8]) {
        <Self as Hasher>::update(self, message);
    }

    fn finalize_into(&mut self, digest: &mut Self::Output) {
        <Self as Hasher>::finalize_into(self, digest);
    }

    fn digest(message: &[u8], digest: &mut Self::Output) {
        <Self as Hasher>::digest(message, digest);
    }
}

impl Hasher for Sha3_224 {
    const BLOCK_SIZE: usize = 144;
    const OUTPUT_SIZE: usize = 28;

    type Block = [u8; 144];

    type Output = [u8; 28];

    fn new() -> Self {
        Self::new()
    }

    fn update(&mut self, message: &[u8]) {
        self.update(message);
    }

    fn finalize_into(&mut self, digest: &mut Self::Output) {
        self.finalize_into(digest);
    }

    fn digest(message: &[u8], digest: &mut Self::Output) {
        Self::digest(message, digest);
    }
}

pub struct Sha3_256(Sha3<136, 32, KeccakF1600>);

impl Clone for Sha3_256 {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }

    fn clone_from(&mut self, source: &Self) {
        self.0.clone_from(&source.0);
    }
}

impl Sha3_256 {
    pub fn digest(message: &[u8], digest: &mut [u8; 32]) {
        Sha3::<136, 32, KeccakF1600>::digest(message, digest);
    }

    #[must_use]
    pub fn new() -> Self {
        Self(Sha3::<136, 32, KeccakF1600>::new())
    }

    pub fn update(&mut self, message: &[u8]) {
        self.0.update(message);
    }

    pub fn finalize_into(&mut self, digest: &mut [u8; 32]) {
        self.0.finalize_into(digest);
        *self = Self::new();
    }
}

impl Default for Sha3_256 {
    fn default() -> Self {
        Self::new()
    }
}

impl HashFunction for Sha3_256 {
    const ID: u16 = 0x0706;

    type Output = <Self as Hasher>::Output;

    fn new() -> Self {
        <Self as Hasher>::new()
    }

    fn update(&mut self, message: &[u8]) {
        <Self as Hasher>::update(self, message);
    }

    fn finalize_into(&mut self, digest: &mut Self::Output) {
        <Self as Hasher>::finalize_into(self, digest);
    }

    fn digest(message: &[u8], digest: &mut Self::Output) {
        <Self as Hasher>::digest(message, digest);
    }
}

impl Hasher for Sha3_256 {
    const BLOCK_SIZE: usize = 136;
    const OUTPUT_SIZE: usize = 32;

    type Block = [u8; 136];

    type Output = [u8; 32];

    fn new() -> Self {
        Self::new()
    }

    fn update(&mut self, message: &[u8]) {
        self.update(message);
    }

    fn finalize_into(&mut self, digest: &mut Self::Output) {
        self.finalize_into(digest);
    }

    fn digest(message: &[u8], digest: &mut Self::Output) {
        Self::digest(message, digest);
    }
}

pub struct Sha3_384(Sha3<104, 48, KeccakF1600>);

impl Clone for Sha3_384 {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }

    fn clone_from(&mut self, source: &Self) {
        self.0.clone_from(&source.0);
    }
}

impl Sha3_384 {
    pub fn digest(message: &[u8], digest: &mut [u8; 48]) {
        Sha3::<104, 48, KeccakF1600>::digest(message, digest);
    }

    #[must_use]
    pub fn new() -> Self {
        Self(Sha3::<104, 48, KeccakF1600>::new())
    }

    pub fn update(&mut self, message: &[u8]) {
        self.0.update(message);
    }

    pub fn finalize_into(&mut self, digest: &mut [u8; 48]) {
        self.0.finalize_into(digest);
        *self = Self::new();
    }
}

impl Default for Sha3_384 {
    fn default() -> Self {
        Self::new()
    }
}

impl HashFunction for Sha3_384 {
    const ID: u16 = 0x0707;

    type Output = <Self as Hasher>::Output;

    fn new() -> Self {
        <Self as Hasher>::new()
    }

    fn update(&mut self, message: &[u8]) {
        <Self as Hasher>::update(self, message);
    }

    fn finalize_into(&mut self, digest: &mut Self::Output) {
        <Self as Hasher>::finalize_into(self, digest);
    }

    fn digest(message: &[u8], digest: &mut Self::Output) {
        <Self as Hasher>::digest(message, digest);
    }
}

impl Hasher for Sha3_384 {
    const BLOCK_SIZE: usize = 104;
    const OUTPUT_SIZE: usize = 48;

    type Block = [u8; 104];

    type Output = [u8; 48];

    fn new() -> Self {
        Self::new()
    }

    fn update(&mut self, message: &[u8]) {
        self.update(message);
    }

    fn finalize_into(&mut self, digest: &mut Self::Output) {
        self.finalize_into(digest);
    }

    fn digest(message: &[u8], digest: &mut Self::Output) {
        Self::digest(message, digest);
    }
}

pub struct Sha3_512(Sha3<72, 64, KeccakF1600>);

impl Clone for Sha3_512 {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }

    fn clone_from(&mut self, source: &Self) {
        self.0.clone_from(&source.0);
    }
}

impl Sha3_512 {
    pub fn digest(message: &[u8], digest: &mut [u8; 64]) {
        Sha3::<72, 64, KeccakF1600>::digest(message, digest);
    }

    #[must_use]
    pub fn new() -> Self {
        Self(Sha3::<72, 64, KeccakF1600>::new())
    }

    pub fn update(&mut self, message: &[u8]) {
        self.0.update(message);
    }

    pub fn finalize_into(&mut self, digest: &mut [u8; 64]) {
        self.0.finalize_into(digest);
        *self = Self::new();
    }
}

impl Default for Sha3_512 {
    fn default() -> Self {
        Self::new()
    }
}

impl HashFunction for Sha3_512 {
    const ID: u16 = 0x0708;

    type Output = <Self as Hasher>::Output;

    fn new() -> Self {
        <Self as Hasher>::new()
    }

    fn update(&mut self, message: &[u8]) {
        <Self as Hasher>::update(self, message);
    }

    fn finalize_into(&mut self, digest: &mut Self::Output) {
        <Self as Hasher>::finalize_into(self, digest);
    }

    fn digest(message: &[u8], digest: &mut Self::Output) {
        <Self as Hasher>::digest(message, digest);
    }
}

impl Hasher for Sha3_512 {
    const BLOCK_SIZE: usize = 72;
    const OUTPUT_SIZE: usize = 64;

    type Block = [u8; 72];

    type Output = [u8; 64];

    fn new() -> Self {
        Self::new()
    }

    fn update(&mut self, message: &[u8]) {
        self.update(message);
    }

    fn finalize_into(&mut self, digest: &mut Self::Output) {
        self.finalize_into(digest);
    }

    fn digest(message: &[u8], digest: &mut Self::Output) {
        Self::digest(message, digest);
    }
}

#[cfg(feature = "hazmat")]
pub struct Sha3_224With<P>(Sha3<144, 28, P>)
where
    P: KeccakPermutation;

#[cfg(feature = "hazmat")]
impl<P> Clone for Sha3_224With<P>
where
    P: KeccakPermutation,
{
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }

    fn clone_from(&mut self, source: &Self) {
        self.0.clone_from(&source.0);
    }
}

#[cfg(feature = "hazmat")]
impl<P> Sha3_224With<P>
where
    P: KeccakPermutation,
{
    pub fn digest(message: &[u8], digest: &mut [u8; 28]) {
        Sha3::<144, 28, P>::digest(message, digest);
    }

    #[must_use]
    pub fn new() -> Self {
        Self(Sha3::<144, 28, P>::new())
    }

    pub fn update(&mut self, message: &[u8]) {
        self.0.update(message);
    }

    pub fn finalize_into(&mut self, digest: &mut [u8; 28]) {
        self.0.finalize_into(digest);
        *self = Self::new();
    }
}

#[cfg(feature = "hazmat")]
impl<P> Default for Sha3_224With<P>
where
    P: KeccakPermutation,
{
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "hazmat")]
impl<P> HashFunction for Sha3_224With<P>
where
    P: KeccakPermutation,
{
    const ID: u16 = 0x0705;

    type Output = <Self as Hasher>::Output;

    fn new() -> Self {
        <Self as Hasher>::new()
    }

    fn update(&mut self, message: &[u8]) {
        <Self as Hasher>::update(self, message);
    }

    fn finalize_into(&mut self, digest: &mut Self::Output) {
        <Self as Hasher>::finalize_into(self, digest);
    }

    fn digest(message: &[u8], digest: &mut Self::Output) {
        <Self as Hasher>::digest(message, digest);
    }
}

#[cfg(feature = "hazmat")]
impl<P> Hasher for Sha3_224With<P>
where
    P: KeccakPermutation,
{
    const BLOCK_SIZE: usize = 144;
    const OUTPUT_SIZE: usize = 28;

    type Block = [u8; 144];

    type Output = [u8; 28];

    fn new() -> Self {
        Self::new()
    }

    fn update(&mut self, message: &[u8]) {
        self.update(message);
    }

    fn finalize_into(&mut self, digest: &mut Self::Output) {
        self.finalize_into(digest);
    }

    fn digest(message: &[u8], digest: &mut Self::Output) {
        Self::digest(message, digest);
    }
}

pub struct Sha3_256With<P>(Sha3<136, 32, P>)
where
    P: KeccakPermutation;

impl<P> Clone for Sha3_256With<P>
where
    P: KeccakPermutation,
{
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }

    fn clone_from(&mut self, source: &Self) {
        self.0.clone_from(&source.0);
    }
}

impl<P> Sha3_256With<P>
where
    P: KeccakPermutation,
{
    pub fn digest(message: &[u8], digest: &mut [u8; 32]) {
        Sha3::<136, 32, P>::digest(message, digest);
    }

    #[must_use]
    pub fn new() -> Self {
        Self(Sha3::<136, 32, P>::new())
    }

    pub fn update(&mut self, message: &[u8]) {
        self.0.update(message);
    }

    pub fn finalize_into(&mut self, digest: &mut [u8; 32]) {
        self.0.finalize_into(digest);
        *self = Self::new();
    }
}

impl<P> Default for Sha3_256With<P>
where
    P: KeccakPermutation,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<P> HashFunction for Sha3_256With<P>
where
    P: KeccakPermutation,
{
    const ID: u16 = 0x0706;

    type Output = <Self as Hasher>::Output;

    fn new() -> Self {
        <Self as Hasher>::new()
    }

    fn update(&mut self, message: &[u8]) {
        <Self as Hasher>::update(self, message);
    }

    fn finalize_into(&mut self, digest: &mut Self::Output) {
        <Self as Hasher>::finalize_into(self, digest);
    }

    fn digest(message: &[u8], digest: &mut Self::Output) {
        <Self as Hasher>::digest(message, digest);
    }
}

impl<P> Hasher for Sha3_256With<P>
where
    P: KeccakPermutation,
{
    const BLOCK_SIZE: usize = 136;
    const OUTPUT_SIZE: usize = 32;

    type Block = [u8; 136];

    type Output = [u8; 32];

    fn new() -> Self {
        Self::new()
    }

    fn update(&mut self, message: &[u8]) {
        self.update(message);
    }

    fn finalize_into(&mut self, digest: &mut Self::Output) {
        self.finalize_into(digest);
    }

    fn digest(message: &[u8], digest: &mut Self::Output) {
        Self::digest(message, digest);
    }
}

#[cfg(feature = "hazmat")]
pub struct Sha3_384With<P>(Sha3<104, 48, P>)
where
    P: KeccakPermutation;

#[cfg(feature = "hazmat")]
impl<P> Clone for Sha3_384With<P>
where
    P: KeccakPermutation,
{
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }

    fn clone_from(&mut self, source: &Self) {
        self.0.clone_from(&source.0);
    }
}

#[cfg(feature = "hazmat")]
impl<P> Sha3_384With<P>
where
    P: KeccakPermutation,
{
    pub fn digest(message: &[u8], digest: &mut [u8; 48]) {
        Sha3::<104, 48, P>::digest(message, digest);
    }

    #[must_use]
    pub fn new() -> Self {
        Self(Sha3::<104, 48, P>::new())
    }

    pub fn update(&mut self, message: &[u8]) {
        self.0.update(message);
    }

    pub fn finalize_into(&mut self, digest: &mut [u8; 48]) {
        self.0.finalize_into(digest);
        *self = Self::new();
    }
}

#[cfg(feature = "hazmat")]
impl<P> Default for Sha3_384With<P>
where
    P: KeccakPermutation,
{
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "hazmat")]
impl<P> HashFunction for Sha3_384With<P>
where
    P: KeccakPermutation,
{
    const ID: u16 = 0x0707;

    type Output = <Self as Hasher>::Output;

    fn new() -> Self {
        <Self as Hasher>::new()
    }

    fn update(&mut self, message: &[u8]) {
        <Self as Hasher>::update(self, message);
    }

    fn finalize_into(&mut self, digest: &mut Self::Output) {
        <Self as Hasher>::finalize_into(self, digest);
    }

    fn digest(message: &[u8], digest: &mut Self::Output) {
        <Self as Hasher>::digest(message, digest);
    }
}

#[cfg(feature = "hazmat")]
impl<P> Hasher for Sha3_384With<P>
where
    P: KeccakPermutation,
{
    const BLOCK_SIZE: usize = 104;
    const OUTPUT_SIZE: usize = 48;

    type Block = [u8; 104];

    type Output = [u8; 48];

    fn new() -> Self {
        Self::new()
    }

    fn update(&mut self, message: &[u8]) {
        self.update(message);
    }

    fn finalize_into(&mut self, digest: &mut Self::Output) {
        self.finalize_into(digest);
    }

    fn digest(message: &[u8], digest: &mut Self::Output) {
        Self::digest(message, digest);
    }
}

pub struct Sha3_512With<P>(Sha3<72, 64, P>)
where
    P: KeccakPermutation;

impl<P> Clone for Sha3_512With<P>
where
    P: KeccakPermutation,
{
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }

    fn clone_from(&mut self, source: &Self) {
        self.0.clone_from(&source.0);
    }
}

impl<P> Sha3_512With<P>
where
    P: KeccakPermutation,
{
    pub fn digest(message: &[u8], digest: &mut [u8; 64]) {
        Sha3::<72, 64, P>::digest(message, digest);
    }

    #[must_use]
    pub fn new() -> Self {
        Self(Sha3::<72, 64, P>::new())
    }

    pub fn update(&mut self, message: &[u8]) {
        self.0.update(message);
    }

    pub fn finalize_into(&mut self, digest: &mut [u8; 64]) {
        self.0.finalize_into(digest);
        *self = Self::new();
    }
}

impl<P> Default for Sha3_512With<P>
where
    P: KeccakPermutation,
{
    fn default() -> Self {
        Self::new()
    }
}

impl<P> HashFunction for Sha3_512With<P>
where
    P: KeccakPermutation,
{
    const ID: u16 = 0x0708;

    type Output = <Self as Hasher>::Output;

    fn new() -> Self {
        <Self as Hasher>::new()
    }

    fn update(&mut self, message: &[u8]) {
        <Self as Hasher>::update(self, message);
    }

    fn finalize_into(&mut self, digest: &mut Self::Output) {
        <Self as Hasher>::finalize_into(self, digest);
    }

    fn digest(message: &[u8], digest: &mut Self::Output) {
        <Self as Hasher>::digest(message, digest);
    }
}

impl<P> Hasher for Sha3_512With<P>
where
    P: KeccakPermutation,
{
    const BLOCK_SIZE: usize = 72;
    const OUTPUT_SIZE: usize = 64;

    type Block = [u8; 72];

    type Output = [u8; 64];

    fn new() -> Self {
        Self::new()
    }

    fn update(&mut self, message: &[u8]) {
        self.update(message);
    }

    fn finalize_into(&mut self, digest: &mut Self::Output) {
        self.finalize_into(digest);
    }

    fn digest(message: &[u8], digest: &mut Self::Output) {
        Self::digest(message, digest);
    }
}

struct Sha3<const RATE: usize, const N: usize, P>(Sponge<RATE, P>)
where
    P: KeccakPermutation;

impl<const RATE: usize, const N: usize, P> Clone for Sha3<RATE, N, P>
where
    P: KeccakPermutation,
{
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }

    fn clone_from(&mut self, source: &Self) {
        self.0.clone_from(&source.0);
    }
}

impl<const RATE: usize, const N: usize, P> Sha3<RATE, N, P>
where
    P: KeccakPermutation,
{
    const DOMAIN: u8 = 0x06;
    const WIDTH: usize = 200;

    pub(crate) fn digest(message: &[u8], digest: &mut [u8; N]) {
        let mut hasher = Self::new();
        hasher.update(message);
        hasher.finalize_into(digest);
    }

    pub(crate) fn new() -> Self {
        const {
            assert!(
                (N == 28 || N == 32 || N == 48 || N == 64) && RATE == Self::WIDTH - 2 * N,
                "SHA-3 digests are 28, 32, 48 or 64 bytes with the matching rate"
            );
        }
        Self(Sponge::<RATE, P>::new())
    }

    pub(crate) fn update(&mut self, message: &[u8]) {
        self.0.update(message);
    }

    pub(crate) fn finalize_into(&mut self, digest: &mut [u8; N]) {
        self.0.pad(Self::DOMAIN);
        self.0.squeeze(digest);
    }
}

impl Sealed for Sha3_224 {}

impl Sealed for Sha3_256 {}

impl Sealed for Sha3_384 {}

impl Sealed for Sha3_512 {}

#[cfg(feature = "hazmat")]
impl<P> Sealed for Sha3_224With<P> where P: KeccakPermutation {}

impl<P> Sealed for Sha3_256With<P> where P: KeccakPermutation {}

#[cfg(feature = "hazmat")]
impl<P> Sealed for Sha3_384With<P> where P: KeccakPermutation {}

impl<P> Sealed for Sha3_512With<P> where P: KeccakPermutation {}

#[cfg(test)]
mod tests {
    use {super::*, hex_literal::hex};

    // https://www.di-mgt.com.au/sha_testvectors.html

    #[test]
    fn test_sha3_224_0bits() {
        let mut digest = [0u8; 28];
        Sha3_224::digest(b"", &mut digest);
        assert_eq!(
            digest,
            hex!("6b4e03423667dbb7 3b6e15454f0eb1ab d4597f9a1b078e3f 5b5a6bc7")
        );
    }

    #[test]
    fn test_sha3_224_24bits() {
        let mut digest = [0u8; 28];
        Sha3_224::digest(b"abc", &mut digest);
        assert_eq!(
            digest,
            hex!("e642824c3f8cf24a d09234ee7d3c766f c9a3a5168d0c94ad 73b46fdf")
        );
    }

    #[test]
    fn test_sha3_224_448bits() {
        let mut digest = [0u8; 28];
        Sha3_224::digest(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            &mut digest,
        );
        assert_eq!(
            digest,
            hex!("8a24108b154ada21 c9fd5574494479ba 5c7e7ab76ef264ea d0fcce33")
        );
    }

    #[test]
    fn test_sha3_224_896bits() {
        let mut digest = [0u8; 28];
        Sha3_224::digest(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", &mut digest);
        assert_eq!(
            digest,
            hex!("543e6868e1666c1a 643630df77367ae5 a62a85070a51c14c bf665cbc")
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_sha3_224_1m() {
        let mut hasher = Sha3_224::new();
        for _ in 0..1000000 {
            hasher.update(b"a");
        }
        let mut digest = [0u8; 28];
        hasher.finalize_into(&mut digest);
        assert_eq!(
            digest,
            hex!("d69335b93325192e 516a912e6d19a15c b51c6ed5c15243e7 a7fd653c")
        );
    }

    #[test]
    fn test_sha3_256_0bits() {
        let mut digest = [0u8; 32];
        Sha3_256::digest(b"", &mut digest);
        assert_eq!(
            digest,
            hex!("a7ffc6f8bf1ed766 51c14756a061d662 f580ff4de43b49fa 82d80a4b80f8434a")
        );
    }

    #[test]
    fn test_sha3_256_24bits() {
        let mut digest = [0u8; 32];
        Sha3_256::digest(b"abc", &mut digest);
        assert_eq!(
            digest,
            hex!("3a985da74fe225b2 045c172d6bd390bd 855f086e3e9d525b 46bfe24511431532")
        );
    }

    #[test]
    fn test_sha3_256_448bits() {
        let mut digest = [0u8; 32];
        Sha3_256::digest(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            &mut digest,
        );
        assert_eq!(
            digest,
            hex!("41c0dba2a9d62408 49100376a8235e2c 82e1b9998a999e21 db32dd97496d3376")
        );
    }

    #[test]
    fn test_sha3_256_896bits() {
        let mut digest = [0u8; 32];
        Sha3_256::digest(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", &mut digest);
        assert_eq!(
            digest,
            hex!("916f6061fe879741 ca6469b43971dfdb 28b1a32dc36cb325 4e812be27aad1d18")
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_sha3_256_1m() {
        let mut hasher = Sha3_256::new();
        for _ in 0..1000000 {
            hasher.update(b"a");
        }
        let mut digest = [0u8; 32];
        hasher.finalize_into(&mut digest);
        assert_eq!(
            digest,
            hex!("5c8875ae474a3634 ba4fd55ec85bffd6 61f32aca75c6d699 d0cdcb6c115891c1")
        );
    }

    #[test]
    fn test_sha3_384_0bits() {
        let mut digest = [0u8; 48];
        Sha3_384::digest(b"", &mut digest);
        assert_eq!(
            digest,
            hex!(
                "0c63a75b845e4f7d 01107d852e4c2485 c51a50aaaa94fc61 995e71bbee983a2a c3713831264adb47 fb6bd1e058d5f004"
            )
        );
    }

    #[test]
    fn test_sha3_384_24bits() {
        let mut digest = [0u8; 48];
        Sha3_384::digest(b"abc", &mut digest);
        assert_eq!(
            digest,
            hex!(
                "ec01498288516fc9 26459f58e2c6ad8d f9b473cb0fc08c25 96da7cf0e49be4b2 98d88cea927ac7f5 39f1edf228376d25"
            )
        );
    }

    #[test]
    fn test_sha3_384_448bits() {
        let mut digest = [0u8; 48];
        Sha3_384::digest(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            &mut digest,
        );
        assert_eq!(
            digest,
            hex!(
                "991c665755eb3a4b 6bbdfb75c78a492e 8c56a22c5c4d7e42 9bfdbc32b9d4ad5a a04a1f076e62fea1 9eef51acd0657c22"
            )
        );
    }

    #[test]
    fn test_sha3_384_896bits() {
        let mut digest = [0u8; 48];
        Sha3_384::digest(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", &mut digest);
        assert_eq!(
            digest,
            hex!(
                "79407d3b5916b59c 3e30b09822974791 c313fb9ecc849e40 6f23592d04f625dc 8c709b98b43b3852 b337216179aa7fc7"
            )
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_sha3_384_1m() {
        let mut hasher = Sha3_384::new();
        for _ in 0..1000000 {
            hasher.update(b"a");
        }
        let mut digest = [0u8; 48];
        hasher.finalize_into(&mut digest);
        assert_eq!(
            digest,
            hex!(
                "eee9e24d78c18553 37983451df97c8ad 9eedf256c6334f8e 948d252d5e0e7684 7aa0774ddb90a842 190d2c558b4b8340"
            )
        );
    }

    #[test]
    fn test_sha3_512_0bits() {
        let mut digest = [0u8; 64];
        Sha3_512::digest(b"", &mut digest);
        assert_eq!(
            digest,
            hex!(
                "a69f73cca23a9ac5 c8b567dc185a756e 97c982164fe25859 e0d1dcc1475c80a6 15b2123af1f5f94c 11e3e9402c3ac558 f500199d95b6d3e3 01758586281dcd26"
            )
        );
    }

    #[test]
    fn test_sha3_512_24bits() {
        let mut digest = [0u8; 64];
        Sha3_512::digest(b"abc", &mut digest);
        assert_eq!(
            digest,
            hex!(
                "b751850b1a57168a 5693cd924b6b096e 08f621827444f70d 884f5d0240d2712e 10e116e9192af3c9 1a7ec57647e39340 57340b4cf408d5a5 6592f8274eec53f0"
            )
        );
    }

    #[test]
    fn test_sha3_512_448bits() {
        let mut digest = [0u8; 64];
        Sha3_512::digest(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            &mut digest,
        );
        assert_eq!(
            digest,
            hex!(
                "04a371e84ecfb5b8 b77cb48610fca818 2dd457ce6f326a0f d3d7ec2f1e91636d ee691fbe0c985302 ba1b0d8dc78c0863 46b533b49c030d99 a27daf1139d6e75e"
            )
        );
    }

    #[test]
    fn test_sha3_512_896bits() {
        let mut digest = [0u8; 64];
        Sha3_512::digest(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", &mut digest);
        assert_eq!(
            digest,
            hex!(
                "afebb2ef542e6579 c50cad06d2e578f9 f8dd6881d7dc824d 26360feebf18a4fa 73e3261122948efc fd492e74e82e2189 ed0fb440d187f382 270cb455f21dd185"
            )
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_sha3_512_1m() {
        let mut hasher = Sha3_512::new();
        for _ in 0..1000000 {
            hasher.update(b"a");
        }
        let mut digest = [0u8; 64];
        hasher.finalize_into(&mut digest);
        assert_eq!(
            digest,
            hex!(
                "3c3a876da14034ab 60627c077bb98f7e 120a2a5370212dff b3385a18d4f38859 ed311d0a9d5141ce 9cc5c66ee689b266 a8aa18ace8282a0e 0db596c90b0a7b87"
            )
        );
    }
}
