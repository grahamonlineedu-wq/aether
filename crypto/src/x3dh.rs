use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
use sha2::Sha256;
use hkdf::Hkdf;
use crate::keys::IdentityKeyPair;
use crate::session::PreKeyBundle;

#[derive(Debug, Error)]
pub enum X3DHError {
    #[error("key agreement failed")]
    KeyAgreementFailed,
    #[error("invalid bundle")]
    InvalidBundle,
}

pub struct X3DH {
    identity: IdentityKeyPair,
}

impl X3DH {
    pub fn new(identity: IdentityKeyPair) -> Self {
        Self { identity }
    }

    pub fn initiate(
        &self,
        ephemeral: &StaticSecret,
        remote_bundle: &PreKeyBundle,
    ) -> Result<[u8; 32], X3DHError> {
        let ik_a = self.identity.x25519_secret();
        let ek_a = ephemeral;
        
        let ik_b = PublicKey::from(remote_bundle.identity_key);
        let spk_b = PublicKey::from(remote_bundle.signed_prekey);
        
        let dh1 = ik_a.diffie_hellman(&spk_b);
        let dh2 = ek_a.diffie_hellman(&ik_b);
        let dh3 = ek_a.diffie_hellman(&spk_b);
        
        let mut dh4_bytes = [0u8; 32];
        if let Some(opk) = remote_bundle.one_time_prekey {
            let opk_b = PublicKey::from(opk);
            let dh4 = ek_a.diffie_hellman(&opk_b);
            dh4_bytes = *dh4.as_bytes();
        }
        
        let mut ikm = Vec::new();
        ikm.extend_from_slice(dh1.as_bytes());
        ikm.extend_from_slice(dh2.as_bytes());
        ikm.extend_from_slice(dh3.as_bytes());
        ikm.extend_from_slice(&dh4_bytes);
        
        let hk = Hkdf::<Sha256>::new(None, &ikm);
        let mut sk = [0u8; 32];
        hk.expand(b"Aether-X3DH", &mut sk)
            .map_err(|_| X3DHError::KeyAgreementFailed)?;
        
        Ok(sk)
    }
}
