use {
    crate::{
        Error,
        ciphers::{ChaCha20, SeekableStreamCipher, XChaCha20, XSalsa20},
        macs::Authenticator,
        memory::{Block, Wipe, Wiped, constant_time_eq},
    },
    field::Poly1305FieldElement,
};

pub struct Poly1305 {
    a: Poly1305FieldElement,
    r: Poly1305FieldElement,
    s: Poly1305FieldElement,
    block: Block<{ Self::BLOCK_SIZE }>,
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        self.a.wipe();
        self.r.wipe();
        self.s.wipe();
    }
}

impl Poly1305 {
    pub fn new(key: &[u8; 32]) -> Self {
        let (halves, _) = key.as_chunks::<16>();
        let mut r = Poly1305FieldElement::from(&halves[0]);
        r &= &Poly1305FieldElement::R;
        Self {
            a: Poly1305FieldElement::ZERO,
            r,
            s: Poly1305FieldElement::from(&halves[1]),
            block: Block::<{ Self::BLOCK_SIZE }>::new(),
        }
    }

    pub fn update(&mut self, message: &[u8]) {
        self.block.blocks(message, |block| {
            let n = Self::read_block(block);
            Self::process_element(&mut self.a, &self.r, &n);
        });
    }

    pub fn finalize_into(&mut self, code: &mut [u8; 16]) {
        let remaining = self.block.remaining();
        if !remaining.is_empty() {
            let n = Self::read_block(remaining);
            Self::process_element(&mut self.a, &self.r, &n);
        }
        self.a.canonical();
        self.a.add_truncating(&self.s);
        *code = (&self.a).into();
        self.a.wipe();
        self.r.wipe();
        self.s.wipe();
        self.block.clear();
    }

    pub fn verify(&mut self, code: &[u8; 16]) -> Result<(), Error> {
        let mut computed = Wiped::new([0u8; 16]);
        self.finalize_into(&mut computed);
        if constant_time_eq(computed.as_ref(), code) {
            Ok(())
        } else {
            Err(Error::Verification)
        }
    }
}

impl Authenticator<ChaCha20> for Poly1305 {
    type Key = [u8; 0];
    type Output = [u8; 16];

    fn key(_schedule: &[u8; 32], _key: &mut Self::Key) {}

    fn new(cipher: &mut ChaCha20, _key: &Self::Key) -> Self {
        Self::create_mac(cipher)
    }

    fn tag(&mut self, ciphertext: &[u8], aad: Option<&[u8]>, tag: &mut Self::Output) {
        self.calculate_tag(ciphertext, aad);
        self.finalize_into(tag);
    }

    fn verify(&mut self, ciphertext: &[u8], aad: Option<&[u8]>, tag: &Self::Output) -> bool {
        self.calculate_tag(ciphertext, aad);
        Poly1305::verify(self, tag).is_ok()
    }
}

impl Authenticator<XChaCha20> for Poly1305 {
    type Key = [u8; 0];
    type Output = [u8; 16];

    fn key(_schedule: &[u8; 32], _key: &mut Self::Key) {}

    fn new(cipher: &mut XChaCha20, _key: &Self::Key) -> Self {
        Self::create_mac(cipher)
    }

    fn tag(&mut self, ciphertext: &[u8], aad: Option<&[u8]>, tag: &mut Self::Output) {
        self.calculate_tag(ciphertext, aad);
        self.finalize_into(tag);
    }

    fn verify(&mut self, ciphertext: &[u8], aad: Option<&[u8]>, tag: &Self::Output) -> bool {
        self.calculate_tag(ciphertext, aad);
        Poly1305::verify(self, tag).is_ok()
    }
}

impl Authenticator<XSalsa20> for Poly1305 {
    type Key = [u8; 0];
    type Output = [u8; 16];

    fn key(_schedule: &[u8; 32], _key: &mut Self::Key) {}

    fn new(cipher: &mut XSalsa20, _key: &Self::Key) -> Self {
        let mut key = Wiped::new([0u8; 32]);
        cipher
            .apply_keystream(key.as_mut())
            .expect("the first keystream block is always available");
        Self::new(&key)
    }

    fn tag(&mut self, ciphertext: &[u8], _aad: Option<&[u8]>, tag: &mut Self::Output) {
        self.update(ciphertext);
        self.finalize_into(tag);
    }

    fn verify(&mut self, ciphertext: &[u8], _aad: Option<&[u8]>, tag: &Self::Output) -> bool {
        self.update(ciphertext);
        Poly1305::verify(self, tag).is_ok()
    }
}

impl Poly1305 {
    const BLOCK_SIZE: usize = 16;

    fn read_block(block: &[u8]) -> Poly1305FieldElement {
        let mut bytes = Wiped::new([0u8; 17]);
        bytes[..block.len()].copy_from_slice(block);
        bytes[block.len()] = 1;
        Poly1305FieldElement::from(&*bytes)
    }

    fn process_element(
        a: &mut Poly1305FieldElement,
        r: &Poly1305FieldElement,
        n: &Poly1305FieldElement,
    ) {
        *a += n;
        *a *= r;
    }

    fn create_mac<C>(cipher: &mut C) -> Self
    where
        C: SeekableStreamCipher<Key = [u8; 32]>,
    {
        let mut key = Wiped::new([0u8; 32]);
        cipher
            .apply_keystream(key.as_mut())
            .expect("the first keystream block is always available");
        cipher.seek(1);
        Self::new(&key)
    }

    fn calculate_tag(&mut self, ciphertext: &[u8], aad: Option<&[u8]>) {
        let aad = aad.unwrap_or_default();
        self.update_padded(aad);
        self.update_padded(ciphertext);
        self.update(&(aad.len() as u64).to_le_bytes());
        self.update(&(ciphertext.len() as u64).to_le_bytes());
    }

    fn update_padded(&mut self, message: &[u8]) {
        self.update(message);
        let padding = [0u8; Self::BLOCK_SIZE];
        let padding_size =
            (Self::BLOCK_SIZE - (message.len() % Self::BLOCK_SIZE)) % Self::BLOCK_SIZE;
        self.update(&padding[..padding_size]);
    }
}

#[cfg_attr(target_pointer_width = "32", path = "poly1305/field32.rs")]
#[cfg_attr(target_pointer_width = "64", path = "poly1305/field64.rs")]
mod field;

#[cfg(test)]
mod tests {
    use {super::*, hex_literal::hex};

    // https://datatracker.ietf.org/doc/html/rfc7539#section-2.5.2

    #[test]
    fn test_poly1305() {
        let key = hex!("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        let message = hex!("43727970746f6772617068696320466f72756d2052657365617263682047726f7570");
        let tag = hex!("a8061dc1305136c6c22b8baf0c0127a9");
        let mut mac = Poly1305::new(&key);
        mac.update(&message);
        let mut computed = [0u8; 16];
        mac.finalize_into(&mut computed);
        assert_eq!(computed, tag);
    }

    // https://datatracker.ietf.org/doc/html/rfc8439#appendix-A.3

    #[test]
    fn test_poly1305_s_overflow() {
        let key = hex!("02000000000000000000000000000000ffffffffffffffffffffffffffffffff");
        let message = hex!("02000000000000000000000000000000");
        let tag = hex!("03000000000000000000000000000000");
        let mut mac = Poly1305::new(&key);
        mac.update(&message);
        let mut computed = [0u8; 16];
        mac.finalize_into(&mut computed);
        assert_eq!(computed, tag);
    }

    #[test]
    fn test_poly1305_sum_above_prime() {
        let key = hex!("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        let message = hex!("00000000000000000000000000000000");
        let tag = hex!("faffff13fbffff13fbffff13fbffff13");
        let mut mac = Poly1305::new(&key);
        mac.update(&message);
        let mut computed = [0u8; 16];
        mac.finalize_into(&mut computed);
        assert_eq!(computed, tag);
    }
}
