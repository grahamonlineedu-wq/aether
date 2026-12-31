use thiserror::Error;
use x25519_dalek::PublicKey;

use crate::{
    keys::{EphemeralKey, IdentityKey, SignedPreKey},
    ratchet::{DoubleRatchet, Header, RatchetError},
    storage::{Storage, StorageError},
    x3dh::{X3DH, X3DHError},
};

#[derive(Error, Debug)]
pub enum SessionError {
    #[error("X3DH failed: {0}")]
    X3DH(#[from] X3DHError),
    #[error("Ratchet failed: {0}")]
    Ratchet(#[from] RatchetError),
    #[error("Storage failed: {0}")]
    Storage(#[from] StorageError),
    #[error("Session already exists")]
    SessionExists,
    #[error("No session found")]
    SessionNotFound,
}

pub struct PreKeyBundle {
    pub identity_key: PublicKey,
    pub signed_prekey: PublicKey,
    pub signed_prekey_signature: [u8; 64],
    pub one_time_prekey: Option<PublicKey>,
}

pub struct Session {
    session_id: String,
    remote_identity: PublicKey,
    ratchet: DoubleRatchet,
    storage: Storage,
}

impl Session {
    pub fn new_initiator(
        storage: Storage,
        session_id: String,
        identity: &IdentityKey,
        ephemeral: &EphemeralKey,
        bundle: PreKeyBundle,
    ) -> Result<Self, SessionError> {
        let shared_secret = X3DH::initiate_send(
            &identity.secret,
            &ephemeral.secret,
            bundle.identity_key,
            bundle.signed_prekey,
            bundle.one_time_prekey,
        )?;

        let mut ratchet = DoubleRatchet::new_with_ephemeral(
            shared_secret,
            ephemeral.secret.clone(),
            ephemeral.public,
        );
        ratchet.init_sending_chain(bundle.signed_prekey)?;

        let session = Self {
            session_id: session_id.clone(),
            remote_identity: bundle.identity_key,
            ratchet,
            storage,
        };
        session.save()?;
        Ok(session)
    }

    pub fn new_responder(
        storage: Storage,
        session_id: String,
        identity: &IdentityKey,
        signed_prekey: &SignedPreKey,
        ephemeral: PublicKey,
        remote_identity: PublicKey,
    ) -> Result<Self, SessionError> {
        let shared_secret = X3DH::initiate_recv(
            &identity.secret,
            &signed_prekey.secret,
            remote_identity,
            ephemeral,
        )?;

        let ratchet = DoubleRatchet::new_responder(
            shared_secret,
            signed_prekey.secret.clone(),
            signed_prekey.public,
            ephemeral,
        )?;

        let session = Self {
            session_id: session_id.clone(),
            remote_identity,
            ratchet,
            storage,
        };
        session.save()?;
        Ok(session)
    }

    pub fn load(storage: Storage, session_id: String) -> Result<Self, SessionError> {
        let state = storage.load_session(&session_id)?;
        let ratchet = DoubleRatchet::from_state(state.clone()).map_err(|_| SessionError::SessionNotFound)?;
        let remote_identity = PublicKey::from(state.remote_identity);
        Ok(Self {
            session_id,
            remote_identity,
            ratchet,
            storage,
        })
    }

    pub fn save(&self) -> Result<(), SessionError> {
        let state = self.ratchet.to_state(self.session_id.clone(), self.remote_identity);
        self.storage.store_session(&state)?;
        Ok(())
    }

    pub fn encrypt(&mut self, plaintext: &[u8], ad: &[u8]) -> Result<(Vec<u8>, Header), SessionError> {
        let result = self.ratchet.encrypt(plaintext, ad)?;
        self.save()?;
        Ok(result)
    }

    pub fn decrypt(
        &mut self,
        ciphertext: &[u8],
        header: &Header,
        ad: &[u8],
    ) -> Result<Vec<u8>, SessionError> {
        let result = self.ratchet.decrypt(ciphertext, header, ad)?;
        self.save()?;
        Ok(result)
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn remote_identity(&self) -> PublicKey {
        self.remote_identity
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::SignedPreKey;

    #[test]
    fn test_session_persistence() {
        let storage = Storage::new(":memory:").unwrap();
        let alice_ik = IdentityKey::new();
        let alice_ek = EphemeralKey::new();
        let bob_ik = IdentityKey::new();
        let bob_spk = SignedPreKey::new(&bob_ik);

        let bundle = PreKeyBundle {
            identity_key: bob_ik.public,
            signed_prekey: bob_spk.public,
            signed_prekey_signature: bob_spk.signature,
            one_time_prekey: None,
        };

        let mut alice = Session::new_initiator(
            storage,
            "alice_bob".to_string(),
            &alice_ik,
            &alice_ek,
            bundle,
        )
        .unwrap();

        let (_ct, _header) = alice.encrypt(b"hello", b"").unwrap();
    }
}
