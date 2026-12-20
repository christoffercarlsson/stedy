use {
    crate::{
        Error,
        elliptic_curves::EllipticCurve,
        memory::{Wiped, wipe},
        traits::CryptoRng,
    },
    core::marker::PhantomData,
};

pub struct Ecdh<C>
where
    C: EllipticCurve,
{
    _marker: PhantomData<C>,
}

impl<C> Ecdh<C>
where
    C: EllipticCurve,
{
    pub(crate) fn generate_key_pair(
        rng: &mut impl CryptoRng,
        private_key: &mut C::ScalarBytes,
        public_key: &mut C::PointBytes,
    ) -> Result<(), Error> {
        loop {
            rng.fill(private_key.as_mut())
                .inspect_err(|_| wipe(private_key.as_mut()))?;
            if Self::public_key(private_key, public_key).is_ok() {
                return Ok(());
            }
        }
    }

    pub(crate) fn public_key(
        private_key: &C::ScalarBytes,
        public_key: &mut C::PointBytes,
    ) -> Result<(), Error> {
        let scalar = C::scalar_from_bytes(private_key)?;
        let point = C::scalar_mult_base(&scalar);
        *public_key = C::point_to_bytes(&point);
        Ok(())
    }

    pub(crate) fn key_exchange(
        private_key: &C::ScalarBytes,
        public_key: &C::PointBytes,
        shared_secret: &mut C::SharedSecretBytes,
    ) -> Result<(), Error> {
        Self::scalar_mult(private_key, public_key, shared_secret)
            .inspect_err(|_| wipe(shared_secret.as_mut()))
    }

    fn scalar_mult(
        private_key: &C::ScalarBytes,
        public_key: &C::PointBytes,
        shared_secret: &mut C::SharedSecretBytes,
    ) -> Result<(), Error> {
        let scalar = C::scalar_from_bytes(private_key)?;
        let point = C::point_from_bytes(public_key)?;
        let product = Wiped::new(C::scalar_mult(&scalar, &point)?);
        *shared_secret = C::shared_secret_bytes(&product);
        Ok(())
    }
}
