use crate::{
    Error,
    ciphers::SeekableStreamCipher,
    constant_time::increment,
    macs::Authenticator,
    memory::{Wipe, wipe},
    traits::CryptoRng,
};

pub struct Aead<C, M>
where
    C: SeekableStreamCipher,
    M: Authenticator<C>,
{
    schedule: C::Schedule,
    key: M::Key,
}

impl<C, M> Drop for Aead<C, M>
where
    C: SeekableStreamCipher,
    M: Authenticator<C>,
{
    fn drop(&mut self) {
        self.schedule.wipe();
        self.key.wipe();
    }
}

impl<C, M> Aead<C, M>
where
    C: SeekableStreamCipher,
    M: Authenticator<C>,
{
    #[inline(never)]
    pub fn new(key: &C::Key) -> Self {
        let mut aead = Self {
            schedule: C::Schedule::default(),
            key: M::Key::default(),
        };
        C::schedule(key, &mut aead.schedule);
        M::key(&aead.schedule, &mut aead.key);
        core::mem::replace(
            &mut aead,
            Self {
                schedule: C::Schedule::default(),
                key: M::Key::default(),
            },
        )
    }

    pub fn encrypt(
        &self,
        nonce: &C::Nonce,
        aad: Option<&[u8]>,
        message: &mut [u8],
        tag: &mut M::Output,
    ) -> Result<(), Error> {
        let mut cipher = C::with_schedule(&self.schedule, nonce);
        let mut mac = M::new(&mut cipher, &self.key);
        cipher.apply_keystream(message)?;
        mac.tag(message, aad, tag);
        Ok(())
    }

    pub fn decrypt(
        &self,
        nonce: &C::Nonce,
        aad: Option<&[u8]>,
        message: &mut [u8],
        tag: &M::Output,
    ) -> Result<(), Error> {
        let mut cipher = C::with_schedule(&self.schedule, nonce);
        let mut mac = M::new(&mut cipher, &self.key);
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
