use thiserror::Error;
use rand::RngCore;
use zeroize::Zeroize;

#[derive(Debug, Error)]
pub enum SessionError {
    #[error("invalid prekey bundle")]
    InvalidPreKeyBundle,
    #[error("session not initialized")]
    NotInitialized,
    #[error("decryption failed")]
    DecryptionFailed,
    #[error("invalid state transition")]
    InvalidState,
}

#[derive(Debug, Clone, Zeroize)]
#[zeroize(drop)]
pub struct PreKeyBundle {
    pub identity_key: [u8; 32],
    pub signed_prekey: [u8; 32],
    pub prekey_signature: [u8; 64],
    pub one_time_prekey: Option<[u8; 32]>,
}

impl PreKeyBundle {
    pub fn new(
        identity_key: [u8; 32],
        signed_prekey: [u8; 32],
        prekey_signature: [u8; 64],
        one_time_prekey: Option<[u8; 32]>,
    ) -> Self {
        Self {
            identity_key,
            signed_prekey,
            prekey_signature,
            one_time_prekey,
        }
    }
}

#[derive(Debug)]
pub struct Session {
    session_id: [u8; 16],
    state: SessionState,
    root_key: [u8; 32],
    chain_key_send: Option<[u8; 32]>,
    chain_key_recv: Option<[u8; 32]>,
}

#[derive(Debug)]
enum SessionState {
    Uninitialized,
    Initialized { remote_bundle: PreKeyBundle },
    Established,
}

impl Session {
    pub fn new() -> Self {
        let mut session_id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut session_id);
        Self {
            session_id,
            state: SessionState::Uninitialized,
            root_key: [0u8; 32],
            chain_key_send: None,
            chain_key_recv: None,
        }
    }

    pub fn init_with_bundle(&mut self, bundle: PreKeyBundle) -> Result<(), SessionError> {
        if bundle.prekey_signature.len() != 64 {
            return Err(SessionError::InvalidPreKeyBundle);
        }
        self.state = SessionState::Initialized {
            remote_bundle: bundle,
        };
        Ok(())
    }

    pub fn establish(&mut self, shared_secret: [u8; 32]) -> Result<(), SessionError> {
        match &self.state {
            SessionState::Initialized { .. } => {
                self.root_key = shared_secret;
                self.state = SessionState::Established;
                Ok(())
            }
            _ => Err(SessionError::InvalidState),
        }
    }

    pub fn is_established(&self) -> bool {
        matches!(self.state, SessionState::Established)
    }

    pub fn session_id(&self) -> &[u8; 16] {
        &self.session_id
    }
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}
