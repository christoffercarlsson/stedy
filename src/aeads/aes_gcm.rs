use crate::{
    Error,
    aeads::Aead,
    ciphers::AesCtr,
    macs::GHash,
    traits::{self, CryptoRng, Sealed},
};

pub struct Aes128Gcm(Aes128GcmCore);

impl Aes128Gcm {
    #[must_use]
    pub const fn is_accelerated() -> bool {
        AesCtr::<16>::is_accelerated()
    }

    #[must_use]
    pub fn new(key: &[u8; 16]) -> Self {
        Self(Aes128GcmCore::new(key))
    }

    pub fn encrypt(
        &self,
        nonce: &[u8; 12],
        aad: Option<&[u8]>,
        message: &mut [u8],
        tag: &mut [u8; 16],
    ) -> Result<(), Error> {
        self.0.encrypt(nonce, aad, message, tag)
    }

    pub fn decrypt(
        &self,
        nonce: &[u8; 12],
        aad: Option<&[u8]>,
        message: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), Error> {
        self.0.decrypt(nonce, aad, message, tag)
    }

    pub fn generate_key(rng: &mut impl CryptoRng, key: &mut [u8; 16]) -> Result<(), Error> {
        Aes128GcmCore::generate_key(rng, key)?;
        Ok(())
    }

    pub fn increment_nonce(nonce: &mut [u8; 12]) -> Result<(), Error> {
        Aes128GcmCore::increment_nonce(nonce)
    }
}

impl traits::Aead for Aes128Gcm {
    const ID: u16 = 0x0101;

    type Key = [u8; 16];
    type Nonce = [u8; 12];
    type Tag = [u8; 16];

    fn new(key: &Self::Key) -> Self {
        Self::new(key)
    }

    fn encrypt(
        &self,
        nonce: &Self::Nonce,
        aad: Option<&[u8]>,
        message: &mut [u8],
        tag: &mut Self::Tag,
    ) -> Result<(), Error> {
        self.encrypt(nonce, aad, message, tag)
    }

    fn decrypt(
        &self,
        nonce: &Self::Nonce,
        aad: Option<&[u8]>,
        message: &mut [u8],
        tag: &Self::Tag,
    ) -> Result<(), Error> {
        self.decrypt(nonce, aad, message, tag)
    }

    fn generate_key(rng: &mut impl CryptoRng, key: &mut Self::Key) -> Result<(), Error> {
        Self::generate_key(rng, key)
    }

    fn increment_nonce(nonce: &mut Self::Nonce) -> Result<(), Error> {
        Self::increment_nonce(nonce)
    }
}

pub struct Aes256Gcm(Aes256GcmCore);

impl Aes256Gcm {
    #[must_use]
    pub const fn is_accelerated() -> bool {
        AesCtr::<32>::is_accelerated()
    }

    #[must_use]
    pub fn new(key: &[u8; 32]) -> Self {
        Self(Aes256GcmCore::new(key))
    }

    pub fn encrypt(
        &self,
        nonce: &[u8; 12],
        aad: Option<&[u8]>,
        message: &mut [u8],
        tag: &mut [u8; 16],
    ) -> Result<(), Error> {
        self.0.encrypt(nonce, aad, message, tag)
    }

    pub fn decrypt(
        &self,
        nonce: &[u8; 12],
        aad: Option<&[u8]>,
        message: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), Error> {
        self.0.decrypt(nonce, aad, message, tag)
    }

    pub fn generate_key(rng: &mut impl CryptoRng, key: &mut [u8; 32]) -> Result<(), Error> {
        Aes256GcmCore::generate_key(rng, key)?;
        Ok(())
    }

    pub fn increment_nonce(nonce: &mut [u8; 12]) -> Result<(), Error> {
        Aes256GcmCore::increment_nonce(nonce)
    }
}

impl traits::Aead for Aes256Gcm {
    const ID: u16 = 0x0102;

    type Key = [u8; 32];
    type Nonce = [u8; 12];
    type Tag = [u8; 16];

    fn new(key: &Self::Key) -> Self {
        Self::new(key)
    }

    fn encrypt(
        &self,
        nonce: &Self::Nonce,
        aad: Option<&[u8]>,
        message: &mut [u8],
        tag: &mut Self::Tag,
    ) -> Result<(), Error> {
        self.encrypt(nonce, aad, message, tag)
    }

    fn decrypt(
        &self,
        nonce: &Self::Nonce,
        aad: Option<&[u8]>,
        message: &mut [u8],
        tag: &Self::Tag,
    ) -> Result<(), Error> {
        self.decrypt(nonce, aad, message, tag)
    }

    fn generate_key(rng: &mut impl CryptoRng, key: &mut Self::Key) -> Result<(), Error> {
        Self::generate_key(rng, key)
    }

    fn increment_nonce(nonce: &mut Self::Nonce) -> Result<(), Error> {
        Self::increment_nonce(nonce)
    }
}

impl Sealed for Aes128Gcm {}

impl Sealed for Aes256Gcm {}

type Aes128GcmCore = Aead<AesCtr<16>, GHash>;

type Aes256GcmCore = Aead<AesCtr<32>, GHash>;

#[cfg(test)]
mod tests {
    use {super::*, crate::Error, crate::csprngs::ChaCha20Rng, hex_literal::hex};

    // https://csrc.nist.rip/groups/ST/toolkit/BCM/documents/proposedmodes/gcm/gcm-spec.pdf

    #[test]
    fn test_aes128gcm_case1() {
        let key = [0u8; 16];
        let nonce = [0u8; 12];
        let message: &mut [u8] = &mut [];
        let mut tag = [0u8; 16];
        Aes128Gcm::new(&key)
            .encrypt(&nonce, None, message, &mut tag)
            .unwrap();
        let decrypted = Aes128Gcm::new(&key).decrypt(&nonce, None, message, &tag);
        assert_eq!(decrypted, Ok(()));
        assert_eq!(tag, hex!("58e2fccefa7e3061367f1d57a4e7455a"));
    }

    #[test]
    fn test_aes128gcm_case2() {
        let plaintext = [0u8; 16];
        let key = [0u8; 16];
        let nonce = [0u8; 12];
        let mut message = plaintext;
        let mut tag = [0u8; 16];
        Aes128Gcm::new(&key)
            .encrypt(&nonce, None, &mut message, &mut tag)
            .unwrap();
        assert_eq!(message, hex!("0388dace60b6a392f328c2b971b2fe78"));
        let decrypted = Aes128Gcm::new(&key).decrypt(&nonce, None, &mut message, &tag);
        assert_eq!(decrypted, Ok(()));
        assert_eq!(message, plaintext);
        assert_eq!(tag, hex!("ab6e47d42cec13bdf53a67b21257bddf"));
    }

    #[test]
    fn test_aes128gcm_case3() {
        let plaintext = hex!(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255"
        );
        let key = hex!("feffe9928665731c6d6a8f9467308308");
        let nonce = hex!("cafebabefacedbaddecaf888");
        let mut message = plaintext;
        let mut tag = [0u8; 16];
        Aes128Gcm::new(&key)
            .encrypt(&nonce, None, &mut message, &mut tag)
            .unwrap();
        assert_eq!(
            message,
            hex!(
                "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985"
            )
        );
        let decrypted = Aes128Gcm::new(&key).decrypt(&nonce, None, &mut message, &tag);
        assert_eq!(decrypted, Ok(()));
        assert_eq!(message, plaintext);
        assert_eq!(tag, hex!("4d5c2af327cd64a62cf35abd2ba6fab4"));
    }

    #[test]
    fn test_aes128gcm_case4() {
        let plaintext = hex!(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
        );
        let key = hex!("feffe9928665731c6d6a8f9467308308");
        let nonce = hex!("cafebabefacedbaddecaf888");
        let aad = hex!("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let mut message = plaintext;
        let mut tag = [0u8; 16];
        Aes128Gcm::new(&key)
            .encrypt(&nonce, Some(&aad), &mut message, &mut tag)
            .unwrap();
        assert_eq!(
            message,
            hex!(
                "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
            )
        );
        let decrypted = Aes128Gcm::new(&key).decrypt(&nonce, Some(&aad), &mut message, &tag);
        assert_eq!(decrypted, Ok(()));
        assert_eq!(message, plaintext);
        assert_eq!(tag, hex!("5bc94fbc3221a5db94fae95ae7121a47"));
    }

    #[test]
    fn test_aes256gcm_case13() {
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let message: &mut [u8] = &mut [];
        let mut tag = [0u8; 16];
        Aes256Gcm::new(&key)
            .encrypt(&nonce, None, message, &mut tag)
            .unwrap();
        let decrypted = Aes256Gcm::new(&key).decrypt(&nonce, None, message, &tag);
        assert_eq!(decrypted, Ok(()));
        assert_eq!(tag, hex!("530f8afbc74536b9a963b4f1c4cb738b"));
    }

    #[test]
    fn test_aes256gcm_case14() {
        let plaintext = [0u8; 16];
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let mut message = plaintext;
        let mut tag = [0u8; 16];
        Aes256Gcm::new(&key)
            .encrypt(&nonce, None, &mut message, &mut tag)
            .unwrap();
        assert_eq!(message, hex!("cea7403d4d606b6e074ec5d3baf39d18"));
        let decrypted = Aes256Gcm::new(&key).decrypt(&nonce, None, &mut message, &tag);
        assert_eq!(decrypted, Ok(()));
        assert_eq!(message, plaintext);
        assert_eq!(tag, hex!("d0d1c8a799996bf0265b98b5d48ab919"));
    }

    #[test]
    fn test_aes256gcm_case15() {
        let plaintext = hex!(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255"
        );
        let key = hex!("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
        let nonce = hex!("cafebabefacedbaddecaf888");
        let mut message = plaintext;
        let mut tag = [0u8; 16];
        Aes256Gcm::new(&key)
            .encrypt(&nonce, None, &mut message, &mut tag)
            .unwrap();
        assert_eq!(
            message,
            hex!(
                "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad"
            )
        );
        let decrypted = Aes256Gcm::new(&key).decrypt(&nonce, None, &mut message, &tag);
        assert_eq!(decrypted, Ok(()));
        assert_eq!(message, plaintext);
        assert_eq!(tag, hex!("b094dac5d93471bdec1a502270e3cc6c"));
    }

    #[test]
    fn test_aes256gcm_case16() {
        let plaintext = hex!(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"
        );
        let key = hex!("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
        let nonce = hex!("cafebabefacedbaddecaf888");
        let aad = hex!("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let mut message = plaintext;
        let mut tag = [0u8; 16];
        Aes256Gcm::new(&key)
            .encrypt(&nonce, Some(&aad), &mut message, &mut tag)
            .unwrap();
        assert_eq!(
            message,
            hex!(
                "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
            )
        );
        let decrypted = Aes256Gcm::new(&key).decrypt(&nonce, Some(&aad), &mut message, &tag);
        assert_eq!(decrypted, Ok(()));
        assert_eq!(message, plaintext);
        assert_eq!(tag, hex!("76fc6ece0f4e1768cddf8853bb2d551b"));
    }

    #[test]
    fn test_aes128gcm_generate_key() {
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        let mut key = [0u8; 16];
        Aes128Gcm::generate_key(&mut rng, &mut key).unwrap();
        assert_eq!(
            key,
            [
                189, 98, 126, 118, 130, 133, 147, 107, 179, 195, 232, 245, 105, 149, 156, 11
            ]
        );
    }

    #[test]
    fn test_aes256gcm_generate_key() {
        let mut rng = ChaCha20Rng::from(&[0u8; 96]);
        let mut key = [0u8; 32];
        Aes256Gcm::generate_key(&mut rng, &mut key).unwrap();
        assert_eq!(
            key,
            [
                189, 98, 126, 118, 130, 133, 147, 107, 179, 195, 232, 245, 105, 149, 156, 11, 102,
                238, 246, 149, 42, 27, 28, 74, 169, 187, 175, 23, 175, 195, 58, 204
            ]
        );
    }

    #[test]
    fn test_aes128gcm_increment_nonce() {
        let mut nonce = [42u8; 12];
        let incremented = Aes128Gcm::increment_nonce(&mut nonce);
        assert_eq!(incremented, Ok(()));
        assert_eq!(nonce, [42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 43]);
        let mut nonce = [255u8; 12];
        let incremented = Aes128Gcm::increment_nonce(&mut nonce);
        assert_eq!(incremented, Err(Error::LimitExceeded));
        assert_eq!(nonce, [0u8; 12]);
    }

    #[test]
    fn test_aes256gcm_increment_nonce() {
        let mut nonce = [42u8; 12];
        let incremented = Aes256Gcm::increment_nonce(&mut nonce);
        assert_eq!(incremented, Ok(()));
        assert_eq!(nonce, [42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 42, 43]);
        let mut nonce = [255u8; 12];
        let incremented = Aes256Gcm::increment_nonce(&mut nonce);
        assert_eq!(incremented, Err(Error::LimitExceeded));
        assert_eq!(nonce, [0u8; 12]);
    }

    #[test]
    fn test_aes128gcm_reuses_one_key_for_many_messages() {
        let cipher = Aes128Gcm::new(&[7u8; 16]);
        for i in 0..3u8 {
            let nonce = [i; 12];
            let mut message = [i; 40];
            let mut tag = [0u8; 16];
            cipher
                .encrypt(&nonce, Some(b"aad"), &mut message, &mut tag)
                .unwrap();
            let mut expected = [i; 40];
            let mut expected_tag = [0u8; 16];
            Aes128Gcm::new(&[7u8; 16])
                .encrypt(&nonce, Some(b"aad"), &mut expected, &mut expected_tag)
                .unwrap();
            assert_eq!(message, expected);
            assert_eq!(tag, expected_tag);
            cipher
                .decrypt(&nonce, Some(b"aad"), &mut message, &tag)
                .unwrap();
            assert_eq!(message, [i; 40]);
        }
    }

    #[test]
    fn test_aes256gcm_reuses_one_key_for_many_messages() {
        let cipher = Aes256Gcm::new(&[7u8; 32]);
        for i in 0..3u8 {
            let nonce = [i; 12];
            let mut message = [i; 40];
            let mut tag = [0u8; 16];
            cipher
                .encrypt(&nonce, Some(b"aad"), &mut message, &mut tag)
                .unwrap();
            let mut expected = [i; 40];
            let mut expected_tag = [0u8; 16];
            Aes256Gcm::new(&[7u8; 32])
                .encrypt(&nonce, Some(b"aad"), &mut expected, &mut expected_tag)
                .unwrap();
            assert_eq!(message, expected);
            assert_eq!(tag, expected_tag);
            cipher
                .decrypt(&nonce, Some(b"aad"), &mut message, &tag)
                .unwrap();
            assert_eq!(message, [i; 40]);
        }
    }
}
