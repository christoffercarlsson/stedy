use {
    crate::{
        Error, ciphers::SeekableStreamCipher, constant_time::increment, macs::Authenticator,
        memory::wipe, traits::CryptoRng,
    },
    core::marker::PhantomData,
};

pub struct Aead<C, M>
where
    C: SeekableStreamCipher,
    M: Authenticator<C>,
{
    _marker: PhantomData<(C, M)>,
}

impl<C, M> Aead<C, M>
where
    C: SeekableStreamCipher,
    M: Authenticator<C>,
{
    pub fn encrypt(
        key: &C::Key,
        nonce: &C::Nonce,
        aad: Option<&[u8]>,
        message: &mut [u8],
        tag: &mut M::Output,
    ) -> Result<(), Error> {
        let mut cipher = C::new(key, nonce);
        let mut mac = M::new(&mut cipher);
        cipher.apply_keystream(message)?;
        mac.tag(message, aad, tag);
        Ok(())
    }

    pub fn decrypt(
        key: &C::Key,
        nonce: &C::Nonce,
        aad: Option<&[u8]>,
        message: &mut [u8],
        tag: &M::Output,
    ) -> Result<(), Error> {
        let mut cipher = C::new(key, nonce);
        let mut mac = M::new(&mut cipher);
        if !mac.verify(message, aad, tag) {
            return Err(Error::Decryption);
        }
        cipher.apply_keystream(message)
    }

    pub fn generate_key(rng: &mut impl CryptoRng, key: &mut C::Key) -> Result<(), Error> {
        rng.fill(key.as_mut()).inspect_err(|_| wipe(key.as_mut()))
    }

    pub fn increment_nonce(nonce: &mut C::Nonce) -> Result<(), Error> {
        increment(nonce.as_mut())
    }
}
