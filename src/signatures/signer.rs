use crate::{Error, traits::SignatureScheme};

pub struct Signer<'a, T>
where
    T: SignatureScheme,
{
    private_key: &'a T::PrivateKey,
}

impl<'a, T> Signer<'a, T>
where
    T: SignatureScheme,
{
    pub const fn new(private_key: &'a T::PrivateKey) -> Self {
        Self { private_key }
    }

    pub fn public_key(&self, public_key: &mut T::PublicKey) -> Result<(), Error> {
        T::public_key(self.private_key, public_key)
    }

    pub fn sign(&self, message: &[u8], signature: &mut T::Signature) -> Result<(), Error> {
        T::sign(self.private_key, message, signature)
    }

    pub fn verify(
        public_key: &T::PublicKey,
        message: &[u8],
        signature: &T::Signature,
    ) -> Result<(), Error> {
        T::verify(public_key, message, signature)
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{
            csprngs::ChaCha20Rng,
            signatures::{Ed25519, MlDsa44, P256},
            traits::ByteArray,
        },
    };

    #[test]
    fn test_signer_ed25519() {
        test_signer::<Ed25519>();
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_signer_p256() {
        test_signer::<P256>();
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn test_signer_ml_dsa_44() {
        test_signer::<MlDsa44>();
    }

    fn test_signer<T: SignatureScheme>() {
        let mut rng = ChaCha20Rng::from(&[7u8; 96]);
        let mut private_key = T::PrivateKey::new();
        let mut public_key = T::PublicKey::new();
        T::generate_key_pair(&mut rng, &mut private_key, &mut public_key).unwrap();
        let signer = Signer::<T>::new(&private_key);
        let message = b"message";
        let mut computed = T::PublicKey::new();
        signer.public_key(&mut computed).unwrap();
        assert_eq!(computed.as_ref(), public_key.as_ref());
        let mut signature = T::Signature::new();
        signer.sign(message, &mut signature).unwrap();
        Signer::<T>::verify(&public_key, message, &signature).unwrap();
    }
}
