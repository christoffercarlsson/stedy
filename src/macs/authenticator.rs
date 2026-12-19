use crate::ciphers::SeekableStreamCipher;

pub trait Authenticator<C>
where
    C: SeekableStreamCipher,
{
    type Output;

    fn new(cipher: &mut C) -> Self;

    fn tag(self, ciphertext: &[u8], aad: Option<&[u8]>, tag: &mut Self::Output);

    fn verify(self, ciphertext: &[u8], aad: Option<&[u8]>, tag: &Self::Output) -> bool;
}
