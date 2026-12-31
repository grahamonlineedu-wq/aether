use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::state::{SessionState, SkippedMessageKey};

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
    #[error("Chain not initialized")]
    ChainError,
}

pub struct SymmetricRatchet {
    chain_key: [u8; 32],
}

impl SymmetricRatchet {
    pub fn new(initial_ck: [u8; 32]) -> Self {
        Self {
            chain_key: initial_ck,
        }
    }

    pub fn chain_key(&self) -> [u8; 32] {
        self.chain_key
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

    fn dh(&self, their_public: PublicKey, root_key: &[u8; 32]) -> Result<([u8; 32], [u8; 32]), RatchetError> {
        let dh_output = self.our_secret.diffie_hellman(&their_public);
        let hk = Hkdf::<Sha256>::new(Some(root_key), dh_output.as_bytes());
        let mut new_rk = [0u8; 32];
        let mut new_ck = [0u8; 32];
        hk.expand(b"AETHER_RK", &mut new_rk)
            .map_err(|_| RatchetError::KdfError)?;
        hk.expand(b"AETHER_CK", &mut new_ck)
            .map_err(|_| RatchetError::KdfError)?;
        Ok((new_rk, new_ck))
    }

    fn rotate(&mut self) {
        self.our_secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        self.our_public = PublicKey::from(&self.our_secret);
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
    skipped_keys: Vec<SkippedMessageKey>,
    max_skip: u32,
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
            skipped_keys: Vec::new(),
            max_skip: 1000,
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
            skipped_keys: Vec::new(),
            max_skip: 1000,
        }
    }

    pub fn new_responder(
        shared_secret: [u8; 32],
        spk_secret: StaticSecret,
        spk_public: PublicKey,
        their_ek: PublicKey,
    ) -> Result<Self, RatchetError> {
        let dh = DhRatchet::new_with_keypair(spk_secret, spk_public);
        let (new_rk, recv_ck) = dh.dh(their_ek, &shared_secret)?;
        
        Ok(Self {
            root_key: new_rk,
            dh_ratchet: DhRatchet {
                our_secret: dh.our_secret.clone(),
                our_public: dh.our_public,
                their_public: Some(their_ek),
            },
            sending_chain: None,
            receiving_chain: Some(SymmetricRatchet::new(recv_ck)),
            send_count: 0,
            recv_count: 0,
            prev_send_count: 0,
            skipped_keys: Vec::new(),
            max_skip: 1000,
        })
    }

    pub fn public_key(&self) -> PublicKey {
        self.dh_ratchet.our_public
    }

    pub fn dh_ratchet(&mut self, their_public: PublicKey) -> Result<(), RatchetError> {
        if self.dh_ratchet.their_public == Some(their_public) {
            return Ok(());
        }

        let (rk_intermediate, recv_ck) = self.dh_ratchet.dh(their_public, &self.root_key)?;
        self.receiving_chain = Some(SymmetricRatchet::new(recv_ck));

        self.dh_ratchet.rotate();

        let (new_rk, send_ck) = self.dh_ratchet.dh(their_public, &rk_intermediate)?;
        self.root_key = new_rk;
        self.sending_chain = Some(SymmetricRatchet::new(send_ck));
        self.dh_ratchet.their_public = Some(their_public);

        self.prev_send_count = self.send_count;
        self.send_count = 0;
        self.recv_count = 0;
        Ok(())
    }

    pub fn init_sending_chain(&mut self, their_public: PublicKey) -> Result<(), RatchetError> {
        let (new_rk, send_ck) = self.dh_ratchet.dh(their_public, &self.root_key)?;
        self.root_key = new_rk;
        self.sending_chain = Some(SymmetricRatchet::new(send_ck));
        self.dh_ratchet.their_public = Some(their_public);
        self.send_count = 0;
        Ok(())
    }

    pub fn encrypt(&mut self, plaintext: &[u8], ad: &[u8]) -> Result<(Vec<u8>, Header), RatchetError> {
        let mk = self
            .sending_chain
            .as_mut()
            .ok_or(RatchetError::ChainError)?
            .next()?;

        let cipher = Aes256Gcm::new_from_slice(&mk).map_err(|_| RatchetError::EncryptError)?;
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[8..].copy_from_slice(&self.send_count.to_be_bytes());
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, Payload { msg: plaintext, aad: ad })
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

        let plaintext = cipher
            .decrypt(nonce, Payload { msg: ciphertext, aad: ad })
            .map_err(|_| RatchetError::DecryptError)?;

        self.recv_count += 1;
        Ok(plaintext)
    }

    pub fn to_state(&self, session_id: String, remote_identity: PublicKey) -> SessionState {
        SessionState {
            session_id,
            remote_identity: remote_identity.to_bytes(),
            root_key: self.root_key,
            dh_our_secret: self.dh_ratchet.our_secret.to_bytes(),
            dh_our_public: self.dh_ratchet.our_public.to_bytes(),
            dh_their_public: self.dh_ratchet.their_public.map(|p| p.to_bytes()),
            sending_chain_key: self.sending_chain.as_ref().map(|c| c.chain_key()),
            receiving_chain_key: self.receiving_chain.as_ref().map(|c| c.chain_key()),
            send_count: self.send_count,
            recv_count: self.recv_count,
            prev_send_count: self.prev_send_count,
            skipped_keys: self.skipped_keys.clone(),
            max_skip: self.max_skip,
        }
    }

    pub fn from_state(state: SessionState) -> Result<Self, RatchetError> {
        let our_secret = StaticSecret::from(state.dh_our_secret);
        let our_public = PublicKey::from(state.dh_our_public);
        let their_public = state.dh_their_public.map(PublicKey::from);

        Ok(Self {
            root_key: state.root_key,
            dh_ratchet: DhRatchet {
                our_secret,
                our_public,
                their_public,
            },
            sending_chain: state.sending_chain_key.map(SymmetricRatchet::new),
            receiving_chain: state.receiving_chain_key.map(SymmetricRatchet::new),
            send_count: state.send_count,
            recv_count: state.recv_count,
            prev_send_count: state.prev_send_count,
            skipped_keys: state.skipped_keys,
            max_skip: state.max_skip,
        })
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

        alice.init_sending_chain(bob.public_key()).unwrap();
        bob.dh_ratchet(alice.public_key()).unwrap();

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
        
        alice.init_sending_chain(bob.public_key()).unwrap();
        bob.dh_ratchet(alice.public_key()).unwrap();

        let (ct1, h1) = alice.encrypt(b"msg1", b"").unwrap();
        let _ = alice.encrypt(b"msg2", b"").unwrap();

        bob.decrypt(&ct1, &h1, b"").unwrap();
        assert!(bob.decrypt(&ct1, &h1, b"").is_err());
    }

    #[test]
    fn test_state_serialization() {
        let ratchet = DoubleRatchet::new([7u8; 32]);
        let state = ratchet.to_state("test".to_string(), PublicKey::from([8u8; 32]));
        let _restored = DoubleRatchet::from_state(state).unwrap();
    }
}
