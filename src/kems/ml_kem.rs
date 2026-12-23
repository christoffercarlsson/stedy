#[cfg(feature = "hazmat")]
use crate::hashes::{KeccakPermutation, Sha3_256With, Sha3_512With, Shake128With, Shake256With};
use {
    crate::{
        Error,
        constant_time::{Choice, Choices},
        hashes::{Hasher, Sha3_256, Sha3_512, Shake128, Shake256, Xof, XofReader},
        memory::{Wiped, constant_time_eq, wipe},
        traits::{ByteArray, CryptoRng, Kem, Sealed},
    },
    core::marker::PhantomData,
};

pub struct MlKem512;

impl MlKem512 {
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 1632],
        public_key: &mut [u8; 800],
    ) -> Result<(), Error> {
        MlKem512Core::generate_key_pair(rng, private_key, public_key)?;
        Ok(())
    }

    pub fn key_pair(seed: &[u8; 64], private_key: &mut [u8; 1632], public_key: &mut [u8; 800]) {
        MlKem512Core::key_pair(seed, private_key, public_key);
    }

    pub fn public_key(private_key: &[u8; 1632], public_key: &mut [u8; 800]) {
        MlKem512Core::public_key(private_key, public_key);
    }

    pub fn encapsulate(
        public_key: &[u8; 800],
        rng: &mut impl CryptoRng,
        shared_secret: &mut [u8; 32],
        ciphertext: &mut [u8; 768],
    ) -> Result<(), Error> {
        MlKem512Core::encapsulate(public_key, rng, shared_secret, ciphertext)?;
        Ok(())
    }

    pub fn decapsulate(
        private_key: &[u8; 1632],
        ciphertext: &[u8; 768],
        shared_secret: &mut [u8; 32],
    ) -> Result<(), Error> {
        MlKem512Core::decapsulate(private_key, ciphertext, shared_secret)?;
        Ok(())
    }
}

impl Kem for MlKem512 {
    const ID: u16 = 0x0301;

    type Seed = [u8; 64];
    type PrivateKey = [u8; 1632];
    type PublicKey = [u8; 800];
    type Ciphertext = [u8; 768];
    type SharedSecret = [u8; 32];

    fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut Self::PrivateKey,
        public_key: &mut Self::PublicKey,
    ) -> Result<(), Error> {
        Self::generate_key_pair(rng, private_key, public_key)
    }

    fn key_pair(
        seed: &Self::Seed,
        private_key: &mut Self::PrivateKey,
        public_key: &mut Self::PublicKey,
    ) {
        Self::key_pair(seed, private_key, public_key);
    }

    fn public_key(private_key: &Self::PrivateKey, public_key: &mut Self::PublicKey) {
        Self::public_key(private_key, public_key);
    }

    fn encapsulate(
        public_key: &Self::PublicKey,
        rng: &mut impl CryptoRng,
        shared_secret: &mut Self::SharedSecret,
        ciphertext: &mut Self::Ciphertext,
    ) -> Result<(), Error> {
        Self::encapsulate(public_key, rng, shared_secret, ciphertext)
    }

    fn decapsulate(
        private_key: &Self::PrivateKey,
        ciphertext: &Self::Ciphertext,
        shared_secret: &mut Self::SharedSecret,
    ) -> Result<(), Error> {
        Self::decapsulate(private_key, ciphertext, shared_secret)
    }
}

pub struct MlKem768;

impl MlKem768 {
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 2400],
        public_key: &mut [u8; 1184],
    ) -> Result<(), Error> {
        MlKem768Core::generate_key_pair(rng, private_key, public_key)?;
        Ok(())
    }

    pub fn key_pair(seed: &[u8; 64], private_key: &mut [u8; 2400], public_key: &mut [u8; 1184]) {
        MlKem768Core::key_pair(seed, private_key, public_key);
    }

    pub fn public_key(private_key: &[u8; 2400], public_key: &mut [u8; 1184]) {
        MlKem768Core::public_key(private_key, public_key);
    }

    pub fn encapsulate(
        public_key: &[u8; 1184],
        rng: &mut impl CryptoRng,
        shared_secret: &mut [u8; 32],
        ciphertext: &mut [u8; 1088],
    ) -> Result<(), Error> {
        MlKem768Core::encapsulate(public_key, rng, shared_secret, ciphertext)?;
        Ok(())
    }

    pub fn decapsulate(
        private_key: &[u8; 2400],
        ciphertext: &[u8; 1088],
        shared_secret: &mut [u8; 32],
    ) -> Result<(), Error> {
        MlKem768Core::decapsulate(private_key, ciphertext, shared_secret)?;
        Ok(())
    }
}

impl Kem for MlKem768 {
    const ID: u16 = 0x0302;

    type Seed = [u8; 64];
    type PrivateKey = [u8; 2400];
    type PublicKey = [u8; 1184];
    type Ciphertext = [u8; 1088];
    type SharedSecret = [u8; 32];

    fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut Self::PrivateKey,
        public_key: &mut Self::PublicKey,
    ) -> Result<(), Error> {
        Self::generate_key_pair(rng, private_key, public_key)
    }

    fn key_pair(
        seed: &Self::Seed,
        private_key: &mut Self::PrivateKey,
        public_key: &mut Self::PublicKey,
    ) {
        Self::key_pair(seed, private_key, public_key);
    }

    fn public_key(private_key: &Self::PrivateKey, public_key: &mut Self::PublicKey) {
        Self::public_key(private_key, public_key);
    }

    fn encapsulate(
        public_key: &Self::PublicKey,
        rng: &mut impl CryptoRng,
        shared_secret: &mut Self::SharedSecret,
        ciphertext: &mut Self::Ciphertext,
    ) -> Result<(), Error> {
        Self::encapsulate(public_key, rng, shared_secret, ciphertext)
    }

    fn decapsulate(
        private_key: &Self::PrivateKey,
        ciphertext: &Self::Ciphertext,
        shared_secret: &mut Self::SharedSecret,
    ) -> Result<(), Error> {
        Self::decapsulate(private_key, ciphertext, shared_secret)
    }
}

#[cfg(feature = "hazmat")]
pub struct MlKem512With<P>(PhantomData<P>);

#[cfg(feature = "hazmat")]
impl<P> MlKem512With<P>
where
    P: KeccakPermutation,
{
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 1632],
        public_key: &mut [u8; 800],
    ) -> Result<(), Error> {
        MlKem512WithCore::<P>::generate_key_pair(rng, private_key, public_key)?;
        Ok(())
    }

    pub fn key_pair(seed: &[u8; 64], private_key: &mut [u8; 1632], public_key: &mut [u8; 800]) {
        MlKem512WithCore::<P>::key_pair(seed, private_key, public_key);
    }

    pub fn public_key(private_key: &[u8; 1632], public_key: &mut [u8; 800]) {
        MlKem512WithCore::<P>::public_key(private_key, public_key);
    }

    pub fn encapsulate(
        public_key: &[u8; 800],
        rng: &mut impl CryptoRng,
        shared_secret: &mut [u8; 32],
        ciphertext: &mut [u8; 768],
    ) -> Result<(), Error> {
        MlKem512WithCore::<P>::encapsulate(public_key, rng, shared_secret, ciphertext)?;
        Ok(())
    }

    pub fn decapsulate(
        private_key: &[u8; 1632],
        ciphertext: &[u8; 768],
        shared_secret: &mut [u8; 32],
    ) -> Result<(), Error> {
        MlKem512WithCore::<P>::decapsulate(private_key, ciphertext, shared_secret)?;
        Ok(())
    }
}

#[cfg(feature = "hazmat")]
impl<P> Kem for MlKem512With<P>
where
    P: KeccakPermutation,
{
    const ID: u16 = 0x0301;

    type Seed = [u8; 64];
    type PrivateKey = [u8; 1632];
    type PublicKey = [u8; 800];
    type Ciphertext = [u8; 768];
    type SharedSecret = [u8; 32];

    fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut Self::PrivateKey,
        public_key: &mut Self::PublicKey,
    ) -> Result<(), Error> {
        Self::generate_key_pair(rng, private_key, public_key)
    }

    fn key_pair(
        seed: &Self::Seed,
        private_key: &mut Self::PrivateKey,
        public_key: &mut Self::PublicKey,
    ) {
        Self::key_pair(seed, private_key, public_key);
    }

    fn public_key(private_key: &Self::PrivateKey, public_key: &mut Self::PublicKey) {
        Self::public_key(private_key, public_key);
    }

    fn encapsulate(
        public_key: &Self::PublicKey,
        rng: &mut impl CryptoRng,
        shared_secret: &mut Self::SharedSecret,
        ciphertext: &mut Self::Ciphertext,
    ) -> Result<(), Error> {
        Self::encapsulate(public_key, rng, shared_secret, ciphertext)
    }

    fn decapsulate(
        private_key: &Self::PrivateKey,
        ciphertext: &Self::Ciphertext,
        shared_secret: &mut Self::SharedSecret,
    ) -> Result<(), Error> {
        Self::decapsulate(private_key, ciphertext, shared_secret)
    }
}

#[cfg(feature = "hazmat")]
pub struct MlKem768With<P>(PhantomData<P>);

#[cfg(feature = "hazmat")]
impl<P> MlKem768With<P>
where
    P: KeccakPermutation,
{
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 2400],
        public_key: &mut [u8; 1184],
    ) -> Result<(), Error> {
        MlKem768WithCore::<P>::generate_key_pair(rng, private_key, public_key)?;
        Ok(())
    }

    pub fn key_pair(seed: &[u8; 64], private_key: &mut [u8; 2400], public_key: &mut [u8; 1184]) {
        MlKem768WithCore::<P>::key_pair(seed, private_key, public_key);
    }

    pub fn public_key(private_key: &[u8; 2400], public_key: &mut [u8; 1184]) {
        MlKem768WithCore::<P>::public_key(private_key, public_key);
    }

    pub fn encapsulate(
        public_key: &[u8; 1184],
        rng: &mut impl CryptoRng,
        shared_secret: &mut [u8; 32],
        ciphertext: &mut [u8; 1088],
    ) -> Result<(), Error> {
        MlKem768WithCore::<P>::encapsulate(public_key, rng, shared_secret, ciphertext)?;
        Ok(())
    }

    pub fn decapsulate(
        private_key: &[u8; 2400],
        ciphertext: &[u8; 1088],
        shared_secret: &mut [u8; 32],
    ) -> Result<(), Error> {
        MlKem768WithCore::<P>::decapsulate(private_key, ciphertext, shared_secret)?;
        Ok(())
    }
}

#[cfg(feature = "hazmat")]
impl<P> Kem for MlKem768With<P>
where
    P: KeccakPermutation,
{
    const ID: u16 = 0x0302;

    type Seed = [u8; 64];
    type PrivateKey = [u8; 2400];
    type PublicKey = [u8; 1184];
    type Ciphertext = [u8; 1088];
    type SharedSecret = [u8; 32];

    fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut Self::PrivateKey,
        public_key: &mut Self::PublicKey,
    ) -> Result<(), Error> {
        Self::generate_key_pair(rng, private_key, public_key)
    }

    fn key_pair(
        seed: &Self::Seed,
        private_key: &mut Self::PrivateKey,
        public_key: &mut Self::PublicKey,
    ) {
        Self::key_pair(seed, private_key, public_key);
    }

    fn public_key(private_key: &Self::PrivateKey, public_key: &mut Self::PublicKey) {
        Self::public_key(private_key, public_key);
    }

    fn encapsulate(
        public_key: &Self::PublicKey,
        rng: &mut impl CryptoRng,
        shared_secret: &mut Self::SharedSecret,
        ciphertext: &mut Self::Ciphertext,
    ) -> Result<(), Error> {
        Self::encapsulate(public_key, rng, shared_secret, ciphertext)
    }

    fn decapsulate(
        private_key: &Self::PrivateKey,
        ciphertext: &Self::Ciphertext,
        shared_secret: &mut Self::SharedSecret,
    ) -> Result<(), Error> {
        Self::decapsulate(private_key, ciphertext, shared_secret)
    }
}

pub struct MlKem1024;

impl MlKem1024 {
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 3168],
        public_key: &mut [u8; 1568],
    ) -> Result<(), Error> {
        MlKem1024Core::generate_key_pair(rng, private_key, public_key)?;
        Ok(())
    }

    pub fn key_pair(seed: &[u8; 64], private_key: &mut [u8; 3168], public_key: &mut [u8; 1568]) {
        MlKem1024Core::key_pair(seed, private_key, public_key);
    }

    pub fn public_key(private_key: &[u8; 3168], public_key: &mut [u8; 1568]) {
        MlKem1024Core::public_key(private_key, public_key);
    }

    pub fn encapsulate(
        public_key: &[u8; 1568],
        rng: &mut impl CryptoRng,
        shared_secret: &mut [u8; 32],
        ciphertext: &mut [u8; 1568],
    ) -> Result<(), Error> {
        MlKem1024Core::encapsulate(public_key, rng, shared_secret, ciphertext)?;
        Ok(())
    }

    pub fn decapsulate(
        private_key: &[u8; 3168],
        ciphertext: &[u8; 1568],
        shared_secret: &mut [u8; 32],
    ) -> Result<(), Error> {
        MlKem1024Core::decapsulate(private_key, ciphertext, shared_secret)?;
        Ok(())
    }
}

impl Kem for MlKem1024 {
    const ID: u16 = 0x0303;

    type Seed = [u8; 64];
    type PrivateKey = [u8; 3168];
    type PublicKey = [u8; 1568];
    type Ciphertext = [u8; 1568];
    type SharedSecret = [u8; 32];

    fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut Self::PrivateKey,
        public_key: &mut Self::PublicKey,
    ) -> Result<(), Error> {
        Self::generate_key_pair(rng, private_key, public_key)
    }

    fn key_pair(
        seed: &Self::Seed,
        private_key: &mut Self::PrivateKey,
        public_key: &mut Self::PublicKey,
    ) {
        Self::key_pair(seed, private_key, public_key);
    }

    fn public_key(private_key: &Self::PrivateKey, public_key: &mut Self::PublicKey) {
        Self::public_key(private_key, public_key);
    }

    fn encapsulate(
        public_key: &Self::PublicKey,
        rng: &mut impl CryptoRng,
        shared_secret: &mut Self::SharedSecret,
        ciphertext: &mut Self::Ciphertext,
    ) -> Result<(), Error> {
        Self::encapsulate(public_key, rng, shared_secret, ciphertext)
    }

    fn decapsulate(
        private_key: &Self::PrivateKey,
        ciphertext: &Self::Ciphertext,
        shared_secret: &mut Self::SharedSecret,
    ) -> Result<(), Error> {
        Self::decapsulate(private_key, ciphertext, shared_secret)
    }
}

#[cfg(feature = "hazmat")]
pub struct MlKem1024With<P>(PhantomData<P>);

#[cfg(feature = "hazmat")]
impl<P> MlKem1024With<P>
where
    P: KeccakPermutation,
{
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut [u8; 3168],
        public_key: &mut [u8; 1568],
    ) -> Result<(), Error> {
        MlKem1024WithCore::<P>::generate_key_pair(rng, private_key, public_key)?;
        Ok(())
    }

    pub fn key_pair(seed: &[u8; 64], private_key: &mut [u8; 3168], public_key: &mut [u8; 1568]) {
        MlKem1024WithCore::<P>::key_pair(seed, private_key, public_key);
    }

    pub fn public_key(private_key: &[u8; 3168], public_key: &mut [u8; 1568]) {
        MlKem1024WithCore::<P>::public_key(private_key, public_key);
    }

    pub fn encapsulate(
        public_key: &[u8; 1568],
        rng: &mut impl CryptoRng,
        shared_secret: &mut [u8; 32],
        ciphertext: &mut [u8; 1568],
    ) -> Result<(), Error> {
        MlKem1024WithCore::<P>::encapsulate(public_key, rng, shared_secret, ciphertext)?;
        Ok(())
    }

    pub fn decapsulate(
        private_key: &[u8; 3168],
        ciphertext: &[u8; 1568],
        shared_secret: &mut [u8; 32],
    ) -> Result<(), Error> {
        MlKem1024WithCore::<P>::decapsulate(private_key, ciphertext, shared_secret)?;
        Ok(())
    }
}

#[cfg(feature = "hazmat")]
impl<P> Kem for MlKem1024With<P>
where
    P: KeccakPermutation,
{
    const ID: u16 = 0x0303;

    type Seed = [u8; 64];
    type PrivateKey = [u8; 3168];
    type PublicKey = [u8; 1568];
    type Ciphertext = [u8; 1568];
    type SharedSecret = [u8; 32];

    fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut Self::PrivateKey,
        public_key: &mut Self::PublicKey,
    ) -> Result<(), Error> {
        Self::generate_key_pair(rng, private_key, public_key)
    }

    fn key_pair(
        seed: &Self::Seed,
        private_key: &mut Self::PrivateKey,
        public_key: &mut Self::PublicKey,
    ) {
        Self::key_pair(seed, private_key, public_key);
    }

    fn public_key(private_key: &Self::PrivateKey, public_key: &mut Self::PublicKey) {
        Self::public_key(private_key, public_key);
    }

    fn encapsulate(
        public_key: &Self::PublicKey,
        rng: &mut impl CryptoRng,
        shared_secret: &mut Self::SharedSecret,
        ciphertext: &mut Self::Ciphertext,
    ) -> Result<(), Error> {
        Self::encapsulate(public_key, rng, shared_secret, ciphertext)
    }

    fn decapsulate(
        private_key: &Self::PrivateKey,
        ciphertext: &Self::Ciphertext,
        shared_secret: &mut Self::SharedSecret,
    ) -> Result<(), Error> {
        Self::decapsulate(private_key, ciphertext, shared_secret)
    }
}

pub trait MlKemParams<const K: usize> {
    const ETA1: usize;
    const ETA2: usize;
    const DU: usize;
    const DV: usize;

    type Seed: ByteArray;
    type SharedSecret: ByteArray;
    type PrivateKey: ByteArray;
    type PublicKey: ByteArray;
    type Ciphertext: ByteArray;
}

struct MlKem512Params;
pub struct MlKem768Params;
struct MlKem1024Params;

impl MlKemParams<2> for MlKem512Params {
    const ETA1: usize = 3;
    const ETA2: usize = 2;
    const DU: usize = 10;
    const DV: usize = 4;

    type Seed = [u8; 64];
    type SharedSecret = [u8; 32];
    type PrivateKey = [u8; 1632];
    type PublicKey = [u8; 800];
    type Ciphertext = [u8; 768];
}

impl MlKemParams<3> for MlKem768Params {
    const ETA1: usize = 2;
    const ETA2: usize = 2;
    const DU: usize = 10;
    const DV: usize = 4;

    type Seed = [u8; 64];
    type SharedSecret = [u8; 32];
    type PrivateKey = [u8; 2400];
    type PublicKey = [u8; 1184];
    type Ciphertext = [u8; 1088];
}

impl MlKemParams<4> for MlKem1024Params {
    const ETA1: usize = 2;
    const ETA2: usize = 2;
    const DU: usize = 11;
    const DV: usize = 5;

    type Seed = [u8; 64];
    type SharedSecret = [u8; 32];
    type PrivateKey = [u8; 3168];
    type PublicKey = [u8; 1568];
    type Ciphertext = [u8; 1568];
}

type MlKem512Core = MlKem<2, MlKem512Params, MlKemNtt, Sha3_512, Sha3_256, Shake128, Shake256>;

type MlKem768Core = MlKem<3, MlKem768Params, MlKemNtt, Sha3_512, Sha3_256, Shake128, Shake256>;

type MlKem1024Core = MlKem<4, MlKem1024Params, MlKemNtt, Sha3_512, Sha3_256, Shake128, Shake256>;

#[cfg(feature = "hazmat")]
type MlKem512WithCore<P> = MlKem<
    2,
    MlKem512Params,
    MlKemNtt,
    Sha3_512With<P>,
    Sha3_256With<P>,
    Shake128With<P>,
    Shake256With<P>,
>;

#[cfg(feature = "hazmat")]
type MlKem768WithCore<P> = MlKem<
    3,
    MlKem768Params,
    MlKemNtt,
    Sha3_512With<P>,
    Sha3_256With<P>,
    Shake128With<P>,
    Shake256With<P>,
>;

#[cfg(feature = "hazmat")]
type MlKem1024WithCore<P> = MlKem<
    4,
    MlKem1024Params,
    MlKemNtt,
    Sha3_512With<P>,
    Sha3_256With<P>,
    Shake128With<P>,
    Shake256With<P>,
>;

pub trait MlKemArithmetic {
    fn reduce_poly(f: &mut [i16; 256]) {
        MlKemNtt::reduce_poly(f);
    }

    fn ntt(f: &mut [i16; 256]);

    fn inverse_ntt(f: &mut [i16; 256]);

    fn multiply_ntt(f: &[i16; 256], g: &[i16; 256], h: &mut [i16; 256]);

    fn multiply_accumulate_ntt<const K: usize>(
        row: &[[i16; 256]; K],
        v: &[[i16; 256]; K],
        h: &mut [i16; 256],
    ) {
        let mut product = Wiped::new([0i16; 256]);
        *h = [0; 256];
        for (f, g) in row.iter().zip(v) {
            Self::multiply_ntt(f, g, &mut product);
            for (h, &product) in h.iter_mut().zip(product.iter()) {
                *h += product;
            }
        }
        Self::reduce_poly(h);
    }
}

pub struct MlKemNtt;

impl MlKemArithmetic for MlKemNtt {
    fn reduce_poly(f: &mut [i16; 256]) {
        let negative = Choices::nonzero(|i| {
            f[i] = Self::barrett_reduce(f[i]);
            f[i] >> 15
        });
        negative.assign_with(f, |a| a + Self::Q);
    }

    // Algorithm 9
    fn ntt(f: &mut [i16; 256]) {
        Self::ntt_layer::<128>(f, &Self::ZETAS[1..2]);
        Self::ntt_layer::<64>(f, &Self::ZETAS[2..4]);
        Self::ntt_layer::<32>(f, &Self::ZETAS[4..8]);
        Self::ntt_layer::<16>(f, &Self::ZETAS[8..16]);
        Self::ntt_layer::<8>(f, &Self::ZETAS[16..32]);
        Self::ntt_layer::<4>(f, &Self::ZETAS[32..64]);
        Self::ntt_layer::<2>(f, &Self::ZETAS[64..128]);
        Self::reduce_poly(f);
    }

    // Algorithm 10
    fn inverse_ntt(f: &mut [i16; 256]) {
        Self::inverse_ntt_layer::<2>(f, &Self::ZETAS[64..128]);
        Self::inverse_ntt_layer::<4>(f, &Self::ZETAS[32..64]);
        Self::inverse_ntt_layer::<8>(f, &Self::ZETAS[16..32]);
        Self::inverse_ntt_layer::<16>(f, &Self::ZETAS[8..16]);
        Self::inverse_ntt_layer::<32>(f, &Self::ZETAS[4..8]);
        Self::inverse_ntt_layer::<64>(f, &Self::ZETAS[2..4]);
        Self::inverse_ntt_layer::<128>(f, &Self::ZETAS[1..2]);
        for a in f.iter_mut() {
            *a = Self::montgomery_multiply(*a, 512);
        }
        Self::reduce_poly(f);
    }

    // Algorithm 11
    fn multiply_ntt(f: &[i16; 256], g: &[i16; 256], h: &mut [i16; 256]) {
        let (f, _) = f.as_chunks::<2>();
        let (g, _) = g.as_chunks::<2>();
        let (pairs, _) = h.as_chunks_mut::<2>();
        for (((&[a0, a1], &[b0, b1]), [c0, c1]), gamma) in
            f.iter().zip(g).zip(pairs).zip(Self::GAMMAS)
        {
            (*c0, *c1) = Self::base_case_multiply(a0, a1, b0, b1, gamma);
        }
        Self::reduce_poly(h);
    }

    fn multiply_accumulate_ntt<const K: usize>(
        row: &[[i16; 256]; K],
        v: &[[i16; 256]; K],
        h: &mut [i16; 256],
    ) {
        let (pairs, _) = h.as_chunks_mut::<2>();
        for (i, ([c0, c1], gamma)) in pairs.iter_mut().zip(Self::GAMMAS).enumerate() {
            let mut sum0 = 0i32;
            let mut sum1 = 0i32;
            for (f, g) in row.iter().zip(v) {
                let (a0, a1) = (i32::from(f[2 * i]), i32::from(f[2 * i + 1]));
                let (b0, b1) = (i32::from(g[2 * i]), i32::from(g[2 * i + 1]));
                let b1_gamma = i32::from(Self::montgomery_multiply(g[2 * i + 1], gamma));
                sum0 += a0 * b0 + a1 * b1_gamma;
                sum1 += a0 * b1 + a1 * b0;
            }
            *c0 = Self::montgomery_multiply(Self::montgomery_reduce(sum0), 1353);
            *c1 = Self::montgomery_multiply(Self::montgomery_reduce(sum1), 1353);
        }
        Self::reduce_poly(h);
    }
}

impl MlKemNtt {
    const Q: i16 = 3329;
    const BARRETT_MULTIPLIER: i32 = 20159;
    const ZETAS: [i16; 128] = {
        let mut zetas = [0i16; 128];
        let mut i = 0;
        while i < 128 {
            zetas[i] = Self::zeta_power(Self::bit_rev7(i));
            i += 1;
        }
        zetas
    };
    const GAMMAS: [i16; 128] = {
        let mut gammas = [0i16; 128];
        let mut i = 0;
        while i < 128 {
            gammas[i] = Self::zeta_power(2 * Self::bit_rev7(i) + 1);
            i += 1;
        }
        gammas
    };

    fn ntt_layer<const LEN: usize>(f: &mut [i16; 256], zetas: &[i16]) {
        let (halves, _) = f.as_chunks_mut::<LEN>();
        let (blocks, _) = halves.as_chunks_mut::<2>();
        for ([lower, upper], &zeta) in blocks.iter_mut().zip(zetas) {
            for (a, b) in lower.iter_mut().zip(upper.iter_mut()) {
                let t = Self::montgomery_multiply(zeta, *b);
                *b = *a - t;
                *a += t;
            }
        }
    }

    fn inverse_ntt_layer<const LEN: usize>(f: &mut [i16; 256], zetas: &[i16]) {
        let (halves, _) = f.as_chunks_mut::<LEN>();
        let (blocks, _) = halves.as_chunks_mut::<2>();
        for ([lower, upper], &zeta) in blocks.iter_mut().zip(zetas.iter().rev()) {
            for (a, b) in lower.iter_mut().zip(upper.iter_mut()) {
                let t = *a;
                *a = Self::barrett_reduce(t + *b);
                *b = Self::montgomery_multiply(zeta, *b - t);
            }
        }
    }

    // Algorithm 12
    const fn base_case_multiply(a0: i16, a1: i16, b0: i16, b1: i16, gamma: i16) -> (i16, i16) {
        let b1_gamma = Self::montgomery_multiply(b1, gamma);
        let c0 = Self::montgomery_reduce(a0 as i32 * b0 as i32 + a1 as i32 * b1_gamma as i32);
        let c1 = Self::montgomery_reduce(a0 as i32 * b1 as i32 + a1 as i32 * b0 as i32);
        (
            Self::montgomery_multiply(c0, 1353),
            Self::montgomery_multiply(c1, 1353),
        )
    }

    const fn montgomery_reduce(a: i32) -> i16 {
        let t = (a as i16).wrapping_mul(-3327);
        ((a - t as i32 * Self::Q as i32) >> 16) as i16
    }

    const fn montgomery_multiply(a: i16, b: i16) -> i16 {
        Self::montgomery_reduce(a as i32 * b as i32)
    }

    const fn zeta_power(exponent: usize) -> i16 {
        let mut power = (1 << 16) % Self::Q as u32;
        let mut k = 0;
        while k < exponent {
            power = power * 17 % Self::Q as u32;
            k += 1;
        }
        power as i16
    }

    const fn bit_rev7(i: usize) -> usize {
        (i as u8).reverse_bits() as usize >> 1
    }

    const fn barrett_reduce(a: i16) -> i16 {
        let t = ((Self::BARRETT_MULTIPLIER * a as i32 + (1 << 25)) >> 26) as i16;
        a.wrapping_sub(t.wrapping_mul(Self::Q))
    }
}

pub struct MlKem<const K: usize, P, A, G, H, X, F>
where
    P: MlKemParams<K>,
    A: MlKemArithmetic,
    G: Hasher<Output = [u8; 64], Block = [u8; 72]>,
    H: Hasher<Output = [u8; 32], Block = [u8; 136]>,
    X: Xof<Block = [u8; 168]>,
    F: Xof<Block = [u8; 136]>,
{
    _marker: PhantomData<(P, A, G, H, X, F)>,
}

impl<const K: usize, P, A, G, H, X, F> MlKem<K, P, A, G, H, X, F>
where
    P: MlKemParams<K>,
    A: MlKemArithmetic,
    G: Hasher<Output = [u8; 64], Block = [u8; 72]>,
    H: Hasher<Output = [u8; 32], Block = [u8; 136]>,
    X: Xof<Block = [u8; 168]>,
    F: Xof<Block = [u8; 136]>,
{
    pub fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut P::PrivateKey,
        public_key: &mut P::PublicKey,
    ) -> Result<(), Error> {
        let mut seed = Wiped::new(P::Seed::new());
        rng.fill(seed.as_mut())
            .inspect_err(|_| wipe(private_key.as_mut()))?;
        Self::key_pair(&seed, private_key, public_key);
        Ok(())
    }

    pub fn key_pair(
        seed: &P::Seed,
        private_key: &mut P::PrivateKey,
        public_key: &mut P::PublicKey,
    ) {
        let (d, z) = seed.as_ref().split_at(32);
        Self::key_gen_internal(d, z, public_key.as_mut(), private_key.as_mut());
    }

    pub fn public_key(private_key: &P::PrivateKey, public_key: &mut P::PublicKey) {
        let (_, rest) = private_key.as_ref().split_at(384 * K);
        let (ek, _) = rest.split_at(384 * K + 32);
        public_key.as_mut().copy_from_slice(ek);
    }

    pub fn encapsulate(
        public_key: &P::PublicKey,
        rng: &mut impl CryptoRng,
        shared_secret: &mut P::SharedSecret,
        ciphertext: &mut P::Ciphertext,
    ) -> Result<(), Error> {
        if !Self::encapsulation_key_check(public_key.as_ref()) {
            wipe(shared_secret.as_mut());
            return Err(Error::InvalidKey);
        }
        let mut m = Wiped::new([0u8; 32]);
        rng.fill(m.as_mut())
            .inspect_err(|_| wipe(shared_secret.as_mut()))?;
        Self::encaps_internal(
            public_key.as_ref(),
            m.as_ref(),
            shared_secret.as_mut(),
            ciphertext.as_mut(),
        );
        Ok(())
    }

    pub fn decapsulate(
        private_key: &P::PrivateKey,
        ciphertext: &P::Ciphertext,
        shared_secret: &mut P::SharedSecret,
    ) -> Result<(), Error> {
        if !Self::decapsulation_key_check(private_key.as_ref()) {
            wipe(shared_secret.as_mut());
            return Err(Error::InvalidKey);
        }
        Self::decaps_internal(
            private_key.as_ref(),
            ciphertext.as_ref(),
            shared_secret.as_mut(),
        );
        Ok(())
    }
}

impl<const K: usize, P, A, G, H, X, F> MlKem<K, P, A, G, H, X, F>
where
    P: MlKemParams<K>,
    A: MlKemArithmetic,
    G: Hasher<Output = [u8; 64], Block = [u8; 72]>,
    H: Hasher<Output = [u8; 32], Block = [u8; 136]>,
    X: Xof<Block = [u8; 168]>,
    F: Xof<Block = [u8; 136]>,
{
    // Algorithm 5
    fn byte_encode(d: usize, f: &[i16; 256], bytes: &mut [u8]) {
        let mut f = Wiped::new(*f);
        A::reduce_poly(&mut f);
        let (groups, _) = f.as_chunks::<8>();
        for (group, chunk) in groups.iter().zip(bytes.chunks_exact_mut(d)) {
            let packed = group
                .iter()
                .enumerate()
                .fold(0u128, |packed, (i, &a)| packed | ((a as u128) << (i * d)));
            chunk.copy_from_slice(&packed.to_le_bytes()[..d]);
        }
    }

    // Algorithm 6
    fn byte_decode(d: usize, bytes: &[u8], f: &mut [i16; 256]) {
        let mask = (1u128 << d) - 1;
        let (groups, _) = f.as_chunks_mut::<8>();
        let mut packed = Wiped::new([0u8; 16]);
        for (group, chunk) in groups.iter_mut().zip(bytes.chunks_exact(d)) {
            packed[..d].copy_from_slice(chunk);
            let packed = u128::from_le_bytes(*packed);
            for (i, a) in group.iter_mut().enumerate() {
                *a = ((packed >> (i * d)) & mask) as i16;
            }
        }
        if d == 12 {
            let above = Choices::less_than(|_| (MlKemNtt::Q - 1) as u16, |i| f[i] as u16);
            above.assign_with(f, |x| x - MlKemNtt::Q);
        }
    }

    fn compress(d: usize, f: &mut [i16; 256]) {
        A::reduce_poly(f);
        let numerator = |x: i16| (i32::from(x) << d) + i32::from(MlKemNtt::Q) / 2;
        let mut quotient = Wiped::new([0i32; 256]);
        let negative = Choices::nonzero(|i| {
            let numerator = numerator(f[i]);
            quotient[i] =
                ((i64::from(numerator) * i64::from(MlKemNtt::BARRETT_MULTIPLIER)) >> 26) as i32;
            (numerator - quotient[i] * i32::from(MlKemNtt::Q)) >> 31
        });
        negative.assign_with(&mut quotient, |q| q - 1);
        for (x, &q) in f.iter_mut().zip(quotient.iter()) {
            *x = (q & ((1 << d) - 1)) as i16;
        }
    }

    fn decompress(d: usize, y: i16) -> i16 {
        ((MlKemNtt::Q as u32 * y as u32 + (1 << (d - 1))) >> d) as i16
    }

    // Algorithm 7
    fn sample_ntt(rho: &[u8], j: u8, i: u8) -> [i16; 256] {
        let mut xof = X::new();
        xof.update(rho);
        xof.update(&[j, i]);
        let mut reader = xof.finalize_xof();
        let mut a = [0i16; 256];
        let mut j = 0;
        while j < 256 {
            let mut block = [[0u8; 3]; 56];
            reader.read(block.as_flattened_mut());
            for c in block {
                let d1 = i16::from(c[0]) + 256 * i16::from(c[1] % 16);
                let d2 = i16::from(c[1] / 16) + 16 * i16::from(c[2]);
                if d1 < MlKemNtt::Q && j < 256 {
                    a[j] = d1;
                    j += 1;
                }
                if d2 < MlKemNtt::Q && j < 256 {
                    a[j] = d2;
                    j += 1;
                }
            }
        }
        a
    }

    // Algorithm 8
    fn sample_poly_cbd(eta: usize, bytes: &[u8], f: &mut [i16; 256]) {
        Self::byte_decode(2 * eta, &bytes[..64 * eta], f);
        let mask = (1 << eta) - 1;
        for a in f.iter_mut() {
            let x = (*a & mask).count_ones() as i16;
            let y = ((*a >> eta) & mask).count_ones() as i16;
            *a = x - y;
        }
    }

    // Algorithm 13
    fn k_pke_key_gen(d: &[u8], ek_pke: &mut [u8], dk_pke: &mut [u8]) {
        let mut s = Wiped::new([[0i16; 256]; K]);
        let mut row = [[0i16; 256]; K];
        let mut seeds = Wiped::new([0u8; 64]);
        Self::g(d, &[K as u8], &mut seeds);
        let (rho, sigma) = seeds.split_at(32);
        let mut n = 0;
        for poly in s.iter_mut() {
            Self::sample_poly(P::ETA1, sigma, &mut n, poly);
            A::reduce_poly(poly);
            A::ntt(poly);
        }
        let (t_bytes, rho_bytes) = ek_pke.split_at_mut(384 * K);
        let (t_bytes, _) = t_bytes.as_chunks_mut::<384>();
        for (i, bytes) in t_bytes.iter_mut().enumerate() {
            for (j, a) in row.iter_mut().enumerate() {
                *a = Self::sample_ntt(rho, j as u8, i as u8);
            }
            let mut t = [0i16; 256];
            A::multiply_accumulate_ntt(&row, &s, &mut t);
            let mut e = Wiped::new([0i16; 256]);
            Self::sample_poly(P::ETA1, sigma, &mut n, &mut e);
            A::reduce_poly(&mut e);
            A::ntt(&mut e);
            Self::add_poly(&mut t, &e);
            Self::byte_encode(12, &t, bytes);
        }
        rho_bytes.copy_from_slice(rho);
        let (s_bytes, _) = dk_pke.as_chunks_mut::<384>();
        for (s, bytes) in s.iter().zip(s_bytes) {
            Self::byte_encode(12, s, bytes);
        }
    }

    // Algorithm 14
    #[allow(clippy::chunks_exact_to_as_chunks)]
    fn k_pke_encrypt(ek_pke: &[u8], m: &[u8], r: &[u8], c: &mut [u8]) {
        let mut y = Wiped::new([[0i16; 256]; K]);
        let mut row = [[0i16; 256]; K];
        let mut n = 0;
        let (t_bytes, rho) = ek_pke.split_at(384 * K);
        let (t_bytes, _) = t_bytes.as_chunks::<384>();
        for poly in y.iter_mut() {
            Self::sample_poly(P::ETA1, r, &mut n, poly);
            A::reduce_poly(poly);
            A::ntt(poly);
        }
        let (c1, c2) = c.split_at_mut(32 * P::DU * K);
        for (i, bytes) in c1.chunks_exact_mut(32 * P::DU).enumerate() {
            for (j, a) in row.iter_mut().enumerate() {
                *a = Self::sample_ntt(rho, i as u8, j as u8);
            }
            let mut u = Wiped::new([0i16; 256]);
            A::multiply_accumulate_ntt(&row, &y, &mut u);
            A::inverse_ntt(&mut u);
            let mut e1 = Wiped::new([0i16; 256]);
            Self::sample_poly(P::ETA2, r, &mut n, &mut e1);
            Self::add_poly(&mut u, &e1);
            Self::compress(P::DU, &mut u);
            Self::byte_encode(P::DU, &u, bytes);
        }
        let mut e2 = Wiped::new([0i16; 256]);
        Self::sample_poly(P::ETA2, r, &mut n, &mut e2);
        let mut mu = Wiped::new([0i16; 256]);
        Self::byte_decode(1, m, &mut mu);
        for x in mu.iter_mut() {
            *x = Self::decompress(1, *x);
        }
        for (t, bytes) in row.iter_mut().zip(t_bytes) {
            Self::byte_decode(12, bytes, t);
        }
        let mut v = Wiped::new([0i16; 256]);
        A::multiply_accumulate_ntt(&row, &y, &mut v);
        A::inverse_ntt(&mut v);
        Self::add_poly(&mut v, &e2);
        Self::add_poly(&mut v, &mu);
        Self::compress(P::DV, &mut v);
        Self::byte_encode(P::DV, &v, c2);
    }

    // Algorithm 15
    #[allow(clippy::chunks_exact_to_as_chunks)]
    fn k_pke_decrypt(dk_pke: &[u8], c: &[u8], m: &mut [u8; 32]) {
        let mut s = Wiped::new([[0i16; 256]; K]);
        let mut u = [[0i16; 256]; K];
        let (c1, c2) = c.split_at(32 * P::DU * K);
        let (s_chunks, _) = dk_pke.as_chunks::<384>();
        for (j, (u_bytes, s_bytes)) in c1.chunks_exact(32 * P::DU).zip(s_chunks).enumerate() {
            let u = &mut u[j];
            Self::byte_decode(P::DU, u_bytes, u);
            for x in u.iter_mut() {
                *x = Self::decompress(P::DU, *x);
            }
            A::ntt(u);
            Self::byte_decode(12, s_bytes, &mut s[j]);
        }
        let mut w = Wiped::new([0i16; 256]);
        A::multiply_accumulate_ntt(&s, &u, &mut w);
        A::inverse_ntt(&mut w);
        let mut v = [0i16; 256];
        Self::byte_decode(P::DV, c2, &mut v);
        for x in &mut v {
            *x = Self::decompress(P::DV, *x);
        }
        for (w, v) in w.iter_mut().zip(&v) {
            *w = *v - *w;
        }
        Self::compress(1, &mut w);
        Self::byte_encode(1, &w, m.as_mut());
    }

    // Algorithm 16
    fn key_gen_internal(d: &[u8], z: &[u8], ek: &mut [u8], dk: &mut [u8]) {
        let (dk_pke, rest) = dk.split_at_mut(384 * K);
        Self::k_pke_key_gen(d, ek, dk_pke);
        let (ek_bytes, rest) = rest.split_at_mut(384 * K + 32);
        ek_bytes.copy_from_slice(ek);
        let (hash, z_bytes) = rest.split_at_mut(32);
        let mut h = [0u8; 32];
        H::digest(ek, &mut h);
        hash.copy_from_slice(&h);
        z_bytes.copy_from_slice(z);
    }

    // Algorithm 17
    pub(crate) fn encaps_internal(ek: &[u8], m: &[u8], key: &mut [u8], c: &mut [u8]) {
        let mut h = [0u8; 32];
        H::digest(ek, &mut h);
        let mut derived = Wiped::new([0u8; 64]);
        Self::g(m, &h, &mut derived);
        let (k, r) = derived.split_at(32);
        key.copy_from_slice(k);
        Self::k_pke_encrypt(ek, m, r, c);
    }

    // Algorithm 18
    pub(crate) fn decaps_internal(dk: &[u8], c: &[u8], key: &mut [u8]) {
        let (dk_pke, rest) = dk.split_at(384 * K);
        let (ek_pke, rest) = rest.split_at(384 * K + 32);
        let (h, z) = rest.split_at(32);
        let mut m = Wiped::new([0u8; 32]);
        Self::k_pke_decrypt(dk_pke, c, &mut m);
        let mut derived = Wiped::new([0u8; 64]);
        Self::g(m.as_ref(), h, &mut derived);
        let (k, r) = derived.split_at(32);
        let mut k_bar = Wiped::new([0u8; 32]);
        Self::j(z, c, &mut k_bar);
        let mut c_prime = Wiped::new(P::Ciphertext::new());
        Self::k_pke_encrypt(ek_pke, m.as_ref(), r, c_prime.as_mut());
        let reject = !Choice::eq_slice(c, c_prime.as_ref());
        key.copy_from_slice(k);
        reject.assign(key, k_bar.as_ref());
    }

    // Section 7.2
    pub(crate) fn encapsulation_key_check(ek: &[u8]) -> bool {
        let (t_bytes, _) = ek[..384 * K].as_chunks::<384>();
        let mut f = [0i16; 256];
        let mut test = [0u8; 384];
        let mut valid = Choice::TRUE;
        for bytes in t_bytes {
            Self::byte_decode(12, bytes, &mut f);
            Self::byte_encode(12, &f, &mut test);
            valid &= Choice::eq_slice(&test, bytes);
        }
        valid.to_bool()
    }

    // Section 7.3
    fn decapsulation_key_check(dk: &[u8]) -> bool {
        let (_, rest) = dk.split_at(384 * K);
        let (ek, rest) = rest.split_at(384 * K + 32);
        let (h, _) = rest.split_at(32);
        let mut computed = [0u8; 32];
        H::digest(ek, &mut computed);
        constant_time_eq(&computed, h)
    }

    fn sample_poly(eta: usize, seed: &[u8], n: &mut u8, f: &mut [i16; 256]) {
        let mut bytes = Wiped::new([0u8; 192]);
        Self::prf(eta, seed, *n, &mut bytes);
        Self::sample_poly_cbd(eta, bytes.as_ref(), f);
        *n += 1;
    }

    fn g(a: &[u8], b: &[u8], output: &mut [u8; 64]) {
        let mut hasher = G::new();
        hasher.update(a);
        hasher.update(b);
        hasher.finalize_into(output);
    }

    fn j(z: &[u8], c: &[u8], output: &mut [u8; 32]) {
        let mut xof = F::new();
        xof.update(z);
        xof.update(c);
        xof.finalize_into(output);
    }

    fn prf(eta: usize, s: &[u8], b: u8, output: &mut [u8; 192]) {
        let mut xof = F::new();
        xof.update(s);
        xof.update(&[b]);
        xof.finalize_into(&mut output[..64 * eta]);
    }

    fn add_poly(f: &mut [i16; 256], g: &[i16; 256]) {
        for (a, b) in f.iter_mut().zip(g) {
            *a += *b;
        }
    }
}

impl Sealed for MlKem512 {}

impl Sealed for MlKem768 {}

impl Sealed for MlKem1024 {}

#[cfg(feature = "hazmat")]
impl<P> Sealed for MlKem512With<P> where P: KeccakPermutation {}

#[cfg(feature = "hazmat")]
impl<P> Sealed for MlKem768With<P> where P: KeccakPermutation {}

#[cfg(feature = "hazmat")]
impl<P> Sealed for MlKem1024With<P> where P: KeccakPermutation {}

#[cfg(test)]
mod tests {
    use {super::*, crate::csprngs::ChaCha20Rng, hex_literal::hex};

    #[test]
    fn test_ml_kem_512() {
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        let mut private_key = [0u8; 1632];
        let mut public_key = [0u8; 800];
        MlKem512::generate_key_pair(&mut rng, &mut private_key, &mut public_key).unwrap();
        let mut computed = [0u8; 32];
        Sha3_256::digest(private_key.as_ref(), &mut computed);
        assert_eq!(
            computed,
            hex!("2e00df480767274d608997eba92e6b4133c91f9c9de6d6aa2f38cc2946072164")
        );
        let mut computed = [0u8; 32];
        Sha3_256::digest(&public_key, &mut computed);
        assert_eq!(
            computed,
            hex!("9cb1db280beef5d046de6918f079fdeddd8d8a14cd736227499443dd3383531a")
        );
        let mut computed = [0u8; 800];
        MlKem512::public_key(&private_key, &mut computed);
        assert_eq!(computed, public_key);
        let mut shared_secret = [0u8; 32];
        let mut ciphertext = [0u8; 768];
        MlKem512::encapsulate(&public_key, &mut rng, &mut shared_secret, &mut ciphertext).unwrap();
        let mut computed = [0u8; 32];
        Sha3_256::digest(&ciphertext, &mut computed);
        assert_eq!(
            computed,
            hex!("4e3dd0337f60f24fb4a9c05542f35192439cf4cb15bbf2d7fbf7851d5d4d951b")
        );
        assert_eq!(
            shared_secret.as_ref(),
            &hex!("18759f7277a7e58985ef91f1bb7a9d4299305f1424c93ff4ee9a7e507e57d7b8")
        );
        let mut decapsulated = [0u8; 32];
        MlKem512::decapsulate(&private_key, &ciphertext, &mut decapsulated).unwrap();
        assert_eq!(decapsulated.as_ref(), shared_secret.as_ref());
    }

    #[test]
    fn test_ml_kem_768() {
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        let mut private_key = [0u8; 2400];
        let mut public_key = [0u8; 1184];
        MlKem768::generate_key_pair(&mut rng, &mut private_key, &mut public_key).unwrap();
        let mut computed = [0u8; 32];
        Sha3_256::digest(private_key.as_ref(), &mut computed);
        assert_eq!(
            computed,
            hex!("43dd6e168692b2d7dffc7fa8da478ef1dd0513daf99773e54a688386723ae5d3")
        );
        let mut computed = [0u8; 32];
        Sha3_256::digest(&public_key, &mut computed);
        assert_eq!(
            computed,
            hex!("24683eb57011480d8aa9b3113d4d648121886705d4fdd7f509f1284726e0d838")
        );
        let mut computed = [0u8; 1184];
        MlKem768::public_key(&private_key, &mut computed);
        assert_eq!(computed, public_key);
        let mut shared_secret = [0u8; 32];
        let mut ciphertext = [0u8; 1088];
        MlKem768::encapsulate(&public_key, &mut rng, &mut shared_secret, &mut ciphertext).unwrap();
        let mut computed = [0u8; 32];
        Sha3_256::digest(&ciphertext, &mut computed);
        assert_eq!(
            computed,
            hex!("1e5e9e88b62706772b406fd023a4c73612fe9501a425860eb2f929af7104d456")
        );
        assert_eq!(
            shared_secret.as_ref(),
            &hex!("fadfbadbd2436efd17ac74eee9c24ce60ef678649fcb5b4d94eeaee70ef232c5")
        );
        let mut decapsulated = [0u8; 32];
        MlKem768::decapsulate(&private_key, &ciphertext, &mut decapsulated).unwrap();
        assert_eq!(decapsulated.as_ref(), shared_secret.as_ref());
    }

    #[test]
    fn test_ml_kem_1024() {
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        let mut private_key = [0u8; 3168];
        let mut public_key = [0u8; 1568];
        MlKem1024::generate_key_pair(&mut rng, &mut private_key, &mut public_key).unwrap();
        let mut computed = [0u8; 32];
        Sha3_256::digest(private_key.as_ref(), &mut computed);
        assert_eq!(
            computed,
            hex!("a0a8b06a25e3ca02e39cb1655f63ca8ab4f4f0e12e8a74db175a5f5c9601cb79")
        );
        let mut computed = [0u8; 32];
        Sha3_256::digest(&public_key, &mut computed);
        assert_eq!(
            computed,
            hex!("77367d9beacbd301c1cdfec9fa052a01aa021c0f94a6e5f344f538152413951e")
        );
        let mut computed = [0u8; 1568];
        MlKem1024::public_key(&private_key, &mut computed);
        assert_eq!(computed, public_key);
        let mut shared_secret = [0u8; 32];
        let mut ciphertext = [0u8; 1568];
        MlKem1024::encapsulate(&public_key, &mut rng, &mut shared_secret, &mut ciphertext).unwrap();
        let mut computed = [0u8; 32];
        Sha3_256::digest(&ciphertext, &mut computed);
        assert_eq!(
            computed,
            hex!("6ad48c5b9c85b882b967f6feb1d0b27e3329cfb071b52935e7812cd43af3aaf3")
        );
        assert_eq!(
            shared_secret.as_ref(),
            &hex!("599974ca29cd42594d2afa8996f7bc5a172b8fac930e7238b7ac813d9d098d74")
        );
        let mut decapsulated = [0u8; 32];
        MlKem1024::decapsulate(&private_key, &ciphertext, &mut decapsulated).unwrap();
        assert_eq!(decapsulated.as_ref(), shared_secret.as_ref());
    }

    #[cfg(feature = "hazmat")]
    #[test]
    fn test_ml_kem_wipes_secrets_on_rng_error() {
        let mut rng = crate::csprngs::TestVectorRng::from([0u8; 16].as_ref());
        let mut private_key = [0xffu8; 2400];
        let mut public_key = [0u8; 1184];
        assert_eq!(
            MlKem768::generate_key_pair(&mut rng, &mut private_key, &mut public_key),
            Err(Error::LimitExceeded)
        );
        assert_eq!(private_key, [0u8; 2400]);
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        MlKem768::generate_key_pair(&mut rng, &mut private_key, &mut public_key).unwrap();
        let mut shared_secret = [0xffu8; 32];
        let mut ciphertext = [0u8; 1088];
        let mut empty = crate::csprngs::TestVectorRng::from([0u8; 16].as_ref());
        assert_eq!(
            MlKem768::encapsulate(&public_key, &mut empty, &mut shared_secret, &mut ciphertext),
            Err(Error::LimitExceeded)
        );
        assert_eq!(shared_secret, [0u8; 32]);
    }

    #[test]
    fn test_ml_kem_wipes_shared_secret_on_invalid_key() {
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        let mut ciphertext = [0u8; 1088];
        let mut shared_secret = [0xffu8; 32];
        assert_eq!(
            MlKem768::encapsulate(
                &[0xffu8; 1184],
                &mut rng,
                &mut shared_secret,
                &mut ciphertext
            ),
            Err(Error::InvalidKey)
        );
        assert_eq!(shared_secret, [0u8; 32]);
        let mut shared_secret = [0xffu8; 32];
        assert_eq!(
            MlKem768::decapsulate(&[0xffu8; 2400], &ciphertext, &mut shared_secret),
            Err(Error::InvalidKey)
        );
        assert_eq!(shared_secret, [0u8; 32]);
    }
}
