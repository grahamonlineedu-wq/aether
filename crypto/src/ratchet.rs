use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Error, Debug)]
pub enum RatchetError {
    #[error("Encryption failed")]
    EncryptError,
    #[error("Decryption failed")]
    DecryptError,
    #[error("DH operation failed")]
    DhError,
    #[error("Key derivation failed")]
    KdfError,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct SymmetricRatchet {
    chain_key: [u8; 32],
}

impl SymmetricRatchet {
    fn new(initial_ck: [u8; 32]) -> Self {
        Self {
            chain_key: initial_ck,
        }
    }

    fn next(&mut self) -> Result<[u8; 32], RatchetError> {
        let hk = Hkdf::<Sha256>::new(None, &self.chain_key);
        let mut new_ck = [0u8; 32];
        let mut mk = [0u8; 32];

        hk.expand(b"AETHER_CK", &mut new_ck)
            .map_err(|_| RatchetError::KdfError)?;
        hk.expand(b"AETHER_MK", &mut mk)
            .map_err(|_| RatchetError::KdfError)?;

        self.chain_key = new_ck;
        Ok(mk)
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct DhRatchet {
    our_secret: StaticSecret,
    our_public: PublicKey,
    their_public: Option<PublicKey>,
}

impl DhRatchet {
    fn new() -> Self {
        let our_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let our_public = PublicKey::from(&our_secret);
        Self {
            our_secret,
            our_public,
            their_public: None,
        }
    }

    fn new_with_keypair(secret: StaticSecret, public: PublicKey) -> Self {
        Self {
            our_secret: secret,
            our_public: public,
            their_public: None,
        }
    }

    fn step(
        &mut self,
        their_public: PublicKey,
        root_key: &mut [u8; 32],
    ) -> Result<[u8; 32], RatchetError> {
        self.their_public = Some(their_public);
        let dh_output = self.our_secret.diffie_hellman(&their_public);

        let hk = Hkdf::<Sha256>::new(Some(root_key), dh_output.as_bytes());
        let mut new_rk = [0u8; 32];
        let mut new_ck = [0u8; 32];

        hk.expand(b"AETHER_RK", &mut new_rk)
            .map_err(|_| RatchetError::KdfError)?;
        hk.expand(b"AETHER_CK", &mut new_ck)
            .map_err(|_| RatchetError::KdfError)?;

        *root_key = new_rk;

        self.our_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        self.our_public = PublicKey::from(&self.our_secret);

        Ok(new_ck)
    }
}

pub struct DoubleRatchet {
    root_key: [u8; 32],
    dh_ratchet: DhRatchet,
    sending_chain: Option<SymmetricRatchet>,
    receiving_chain: Option<SymmetricRatchet>,
    send_count: u32,
    recv_count: u32,
    prev_send_count: u32,
}

impl DoubleRatchet {
    pub fn new(shared_secret: [u8; 32]) -> Self {
        Self {
            root_key: shared_secret,
            dh_ratchet: DhRatchet::new(),
            sending_chain: None,
            receiving_chain: None,
            send_count: 0,
            recv_count: 0,
            prev_send_count: 0,
        }
    }

    pub fn new_with_ephemeral(
        shared_secret: [u8; 32],
        ek_secret: StaticSecret,
        ek_public: PublicKey,
    ) -> Self {
        Self {
            root_key: shared_secret,
            dh_ratchet: DhRatchet::new_with_keypair(ek_secret, ek_public),
            sending_chain: None,
            receiving_chain: None,
            send_count: 0,
            recv_count: 0,
            prev_send_count: 0,
        }
    }

    pub fn public_key(&self) -> PublicKey {
        self.dh_ratchet.our_public
    }

    pub fn dh_ratchet(&mut self, their_public: PublicKey) -> Result<(), RatchetError> {
        let recv_ck = self.dh_ratchet.step(their_public, &mut self.root_key)?;
        self.receiving_chain = Some(SymmetricRatchet::new(recv_ck));

        let send_ck = self.dh_ratchet.step(their_public, &mut self.root_key)?;
        self.sending_chain = Some(SymmetricRatchet::new(send_ck));

        self.prev_send_count = self.send_count;
        self.send_count = 0;
        self.recv_count = 0;
        Ok(())
    }

    pub fn encrypt(&mut self, plaintext: &[u8], ad: &[u8]) -> Result<(Vec<u8>, Header), RatchetError> {
        let mk = self
            .sending_chain
            .as_mut()
            .ok_or(RatchetError::EncryptError)?
            .next()?;

        let cipher = Aes256Gcm::new_from_slice(&mk).map_err(|_| RatchetError::EncryptError)?;

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[8..].copy_from_slice(&self.send_count.to_be_bytes());
        let nonce = Nonce::from_slice(&nonce_bytes);

        let payload = Payload {
            msg: plaintext,
            aad: ad,
        };
        let ciphertext = cipher
            .encrypt(nonce, payload)
            .map_err(|_| RatchetError::EncryptError)?;

        let header = Header {
            dh_public: self.dh_ratchet.our_public,
            prev_chain_count: self.prev_send_count,
            message_num: self.send_count,
        };

        self.send_count += 1;
        Ok((ciphertext, header))
    }

    pub fn decrypt(
        &mut self,
        ciphertext: &[u8],
        header: &Header,
        ad: &[u8],
    ) -> Result<Vec<u8>, RatchetError> {
        if self.dh_ratchet.their_public != Some(header.dh_public) {
            self.dh_ratchet(header.dh_public)?;
        }

        let mk = self
            .receiving_chain
            .as_mut()
            .ok_or(RatchetError::DecryptError)?
            .next()?;

        let cipher = Aes256Gcm::new_from_slice(&mk).map_err(|_| RatchetError::DecryptError)?;

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[8..].copy_from_slice(&header.message_num.to_be_bytes());
        let nonce = Nonce::from_slice(&nonce_bytes);

        let payload = Payload {
            msg: ciphertext,
            aad: ad,
        };
        let plaintext = cipher
            .decrypt(nonce, payload)
            .map_err(|_| RatchetError::DecryptError)?;

        self.recv_count += 1;
        Ok(plaintext)
    }
}

pub struct Header {
    pub dh_public: PublicKey,
    pub prev_chain_count: u32,
    pub message_num: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_double_ratchet_exchange() {
        let shared_secret = [42u8; 32];
        let mut alice = DoubleRatchet::new(shared_secret);
        let mut bob = DoubleRatchet::new(shared_secret);

        bob.dh_ratchet(alice.public_key()).unwrap();
        alice.dh_ratchet(bob.public_key()).unwrap();

        let (ct1, h1) = alice.encrypt(b"Hello Bob", b"AD").unwrap();
        let pt1 = bob.decrypt(&ct1, &h1, b"AD").unwrap();
        assert_eq!(pt1, b"Hello Bob");

        let (ct2, h2) = bob.encrypt(b"Hello Alice", b"AD").unwrap();
        let pt2 = alice.decrypt(&ct2, &h2, b"AD").unwrap();
        assert_eq!(pt2, b"Hello Alice");

        let (ct3, h3) = alice.encrypt(b"How are you?", b"AD").unwrap();
        let pt3 = bob.decrypt(&ct3, &h3, b"AD").unwrap();
        assert_eq!(pt3, b"How are you?");
    }

    #[test]
    fn test_forward_secrecy() {
        let mut alice = DoubleRatchet::new([1u8; 32]);
        let mut bob = DoubleRatchet::new([1u8; 32]);
        bob.dh_ratchet(alice.public_key()).unwrap();
        alice.dh_ratchet(bob.public_key()).unwrap();

        let (ct1, h1) = alice.encrypt(b"msg1", b"").unwrap();
        let _ = alice.encrypt(b"msg2", b"").unwrap();

        bob.decrypt(&ct1, &h1, b"").unwrap();
        assert!(bob.decrypt(&ct1, &h1, b"").is_err());
    }
}
