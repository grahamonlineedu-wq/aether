use thiserror::Error;
use x25519_dalek::PublicKey;

use crate::{
    keys::{EphemeralKey, IdentityKey, OneTimePreKey, SignedPreKey},
    ratchet::{DoubleRatchet, Header, RatchetError},
    x3dh::{X3DH, X3DHError},
};

#[derive(Error, Debug)]
pub enum SessionError {
    #[error("X3DH failed: {0}")]
    X3DH(#[from] X3DHError),
    #[error("Ratchet failed: {0}")]
    Ratchet(#[from] RatchetError),
    #[error("Session not initialized")]
    NotInitialized,
}

pub struct PreKeyBundle {
    pub identity_key: PublicKey,
    pub signed_pre_key: PublicKey,
    pub signed_pre_key_signature: [u8; 64],
    pub one_time_pre_key: Option<PublicKey>,
}

pub struct Session {
    ratchet: DoubleRatchet,
    #[allow(dead_code)]
    is_initiator: bool,
}

impl Session {
    pub fn new_initiator(
        our_ik: &IdentityKey,
        their_bundle: &PreKeyBundle,
    ) -> Result<(Self, EphemeralKey), SessionError> {
        let ek = EphemeralKey::new();
        
        let sk = X3DH::agree_alice(
            our_ik,
            &ek,
            &their_bundle.identity_key,
            &their_bundle.signed_pre_key,
            their_bundle.one_time_pre_key.as_ref(),
        )?;

        let mut ratchet = DoubleRatchet::new_with_ephemeral(
            sk,
            ek.secret.clone(),
            ek.public,
        );
        
        ratchet.init_sending_chain(their_bundle.signed_pre_key)?;

        Ok((
            Self {
                ratchet,
                is_initiator: true,
            },
            ek,
        ))
    }

    /// FIXED: Bob must do full DH ratchet on init to get sending_chain ready
    pub fn new_responder(
        our_ik: &IdentityKey,
        our_spk: &SignedPreKey,
        our_opk: Option<&OneTimePreKey>,
        their_ik: &PublicKey,
        their_ek: &PublicKey,
    ) -> Result<Self, SessionError> {
        let sk = X3DH::agree_bob(our_ik, our_spk, our_opk, their_ik, their_ek)?;

        // Start with SPK as Bob's ratchet key
        let mut ratchet = DoubleRatchet::new_with_ephemeral(
            sk,
            our_spk.secret.clone(),
            our_spk.public,
        );

        // CRITICAL: Do full DH ratchet step with Alice's EK
        // This creates BOTH receiving and sending chains and rotates Bob to B1
        ratchet.dh_ratchet(*their_ek)?;

        Ok(Self {
            ratchet,
            is_initiator: false,
        })
    }

    pub fn encrypt(&mut self, plaintext: &[u8], ad: &[u8]) -> Result<(Vec<u8>, Vec<u8>), SessionError> {
        let (ciphertext, header) = self.ratchet.encrypt(plaintext, ad)?;
        let mut header_bytes = Vec::with_capacity(40);
        header_bytes.extend_from_slice(header.dh_public.as_bytes());
        header_bytes.extend_from_slice(&header.prev_chain_count.to_be_bytes());
        header_bytes.extend_from_slice(&header.message_num.to_be_bytes());
        Ok((ciphertext, header_bytes))
    }

    pub fn decrypt(
        &mut self,
        ciphertext: &[u8],
        header_bytes: &[u8],
        ad: &[u8],
    ) -> Result<Vec<u8>, SessionError> {
        if header_bytes.len() != 40 {
            return Err(SessionError::Ratchet(RatchetError::DecryptError));
        }

        let dh_pub_bytes: [u8; 32] = header_bytes[0..32].try_into().unwrap();
        let dh_public = PublicKey::from(dh_pub_bytes);
        
        let prev_count = u32::from_be_bytes(header_bytes[32..36].try_into().unwrap());
        let msg_num = u32::from_be_bytes(header_bytes[36..40].try_into().unwrap());

        let header = Header {
            dh_public,
            prev_chain_count: prev_count,
            message_num: msg_num,
        };

        Ok(self.ratchet.decrypt(ciphertext, &header, ad)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::*;

    #[test]
    fn test_full_session() {
        let bob_ik = IdentityKey::new();
        let bob_spk = SignedPreKey::new(&bob_ik);
        let bob_opk = OneTimePreKey::new(1);
        
        let bundle = PreKeyBundle {
            identity_key: bob_ik.public,
            signed_pre_key: bob_spk.public,
            signed_pre_key_signature: bob_spk.signature,
            one_time_pre_key: Some(bob_opk.public),
        };

        let alice_ik = IdentityKey::new();
        let (mut alice_session, alice_ek) = Session::new_initiator(&alice_ik, &bundle).unwrap();

        let mut bob_session = Session::new_responder(
            &bob_ik,
            &bob_spk,
            Some(&bob_opk),
            &alice_ik.public,
            &alice_ek.public,
        ).unwrap();

        let (ct, hdr) = alice_session.encrypt(b"hello bob", b"chat1").unwrap();
        let pt = bob_session.decrypt(&ct, &hdr, b"chat1").unwrap();
        assert_eq!(pt, b"hello bob");

        let (ct2, hdr2) = bob_session.encrypt(b"hello alice", b"chat1").unwrap();
        let pt2 = alice_session.decrypt(&ct2, &hdr2, b"chat1").unwrap();
        assert_eq!(pt2, b"hello alice");
    }
}
