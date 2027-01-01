use crate::{
    Error,
    ciphers::SeekableStreamCipher,
    ct::increment,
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

#[cfg(test)]
mod tests {
    use crate::{
        Error,
        aeads::{ChaCha20Poly1305, XChaCha20Poly1305},
        csprngs::ChaCha20Rng,
        traits::{self, ByteArray},
    };

    #[cfg(feature = "aes")]
    use crate::aeads::{Aes128Gcm, Aes256Gcm};

    struct Scheme;

    impl Scheme {
        fn reuses_one_key_for_many_messages<A: traits::Aead>() {
            let mut key = A::Key::new();
            key.as_mut().fill(7);
            let cipher = A::new(&key);
            for i in 0..3u8 {
                let mut nonce = A::Nonce::new();
                nonce.as_mut().fill(i);
                let mut message = [i; 40];
                let mut tag = A::Tag::new();
                cipher
                    .encrypt(&nonce, Some(b"aad"), &mut message, &mut tag)
                    .unwrap();
                let mut expected = [i; 40];
                let mut expected_tag = A::Tag::new();
                A::new(&key)
                    .encrypt(&nonce, Some(b"aad"), &mut expected, &mut expected_tag)
                    .unwrap();
                assert_eq!(message, expected);
                assert_eq!(tag.as_ref(), expected_tag.as_ref());
                cipher
                    .decrypt(&nonce, Some(b"aad"), &mut message, &tag)
                    .unwrap();
                assert_eq!(message, [i; 40]);
            }
        }

        fn generates_key<A: traits::Aead>() {
            let mut expected = A::Key::new();
            ChaCha20Rng::from(&[0u8; 96])
                .fill(expected.as_mut())
                .unwrap();
            let mut key = A::Key::new();
            A::generate_key(&mut ChaCha20Rng::from(&[0u8; 96]), &mut key).unwrap();
            assert_eq!(key.as_ref(), expected.as_ref());
        }

        fn increments_nonce<A: traits::Aead>() {
            let mut nonce = A::Nonce::new();
            nonce.as_mut().fill(42);
            assert_eq!(A::increment_nonce(&mut nonce), Ok(()));
            let mut expected = A::Nonce::new();
            expected.as_mut().fill(42);
            expected[A::Nonce::SIZE - 1] = 43;
            assert_eq!(nonce.as_ref(), expected.as_ref());
            nonce.as_mut().fill(255);
            assert_eq!(A::increment_nonce(&mut nonce), Err(Error::LimitExceeded));
            assert_eq!(nonce.as_ref(), A::Nonce::new().as_ref());
        }
    }

    #[test]
    fn test_aead_reuses_one_key_for_many_messages() {
        Scheme::reuses_one_key_for_many_messages::<ChaCha20Poly1305>();
        Scheme::reuses_one_key_for_many_messages::<XChaCha20Poly1305>();
        #[cfg(feature = "aes")]
        Scheme::reuses_one_key_for_many_messages::<Aes128Gcm>();
        #[cfg(feature = "aes")]
        Scheme::reuses_one_key_for_many_messages::<Aes256Gcm>();
    }

    #[test]
    fn test_aead_generate_key() {
        Scheme::generates_key::<ChaCha20Poly1305>();
        Scheme::generates_key::<XChaCha20Poly1305>();
        #[cfg(feature = "aes")]
        Scheme::generates_key::<Aes128Gcm>();
        #[cfg(feature = "aes")]
        Scheme::generates_key::<Aes256Gcm>();
    }

    #[test]
    fn test_aead_increment_nonce() {
        Scheme::increments_nonce::<ChaCha20Poly1305>();
        Scheme::increments_nonce::<XChaCha20Poly1305>();
        #[cfg(feature = "aes")]
        Scheme::increments_nonce::<Aes128Gcm>();
        #[cfg(feature = "aes")]
        Scheme::increments_nonce::<Aes256Gcm>();
    }
}
