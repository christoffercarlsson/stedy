use crate::{ciphers::SeekableStreamCipher, memory::Wipe};

pub trait Authenticator<C>
where
    C: SeekableStreamCipher,
{
    type Key: Default + Wipe;
    type Output;

    fn key(schedule: &C::Schedule, key: &mut Self::Key);

    fn new(cipher: &mut C, key: &Self::Key) -> Self;

    fn tag(&mut self, ciphertext: &[u8], aad: Option<&[u8]>, tag: &mut Self::Output);

    fn verify(&mut self, ciphertext: &[u8], aad: Option<&[u8]>, tag: &Self::Output) -> bool;
}
