use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Serialize, Deserialize, Clone)]
pub struct SkippedMessageKey {
    pub dh_public: [u8; 32],
    pub msg_num: u32,
    #[serde(with = "serde_bytes")]
    pub message_key: [u8; 32],
}

#[derive(Serialize, Deserialize, Clone)]
pub struct SessionState {
    pub session_id: String,
    pub remote_identity: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub root_key: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub dh_our_secret: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub dh_our_public: [u8; 32],
    pub dh_their_public: Option<[u8; 32]>,
    pub sending_chain_key: Option<[u8; 32]>,
    pub receiving_chain_key: Option<[u8; 32]>,
    pub send_count: u32,
    pub recv_count: u32,
    pub prev_send_count: u32,
    pub skipped_keys: Vec<SkippedMessageKey>,
    pub max_skip: u32,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct IdentityState {
    #[serde(with = "serde_bytes")]
    pub identity_secret: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub identity_public: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub signed_prekey_secret: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub signed_prekey_public: [u8; 32],
    #[serde(with = "serde_bytes")]
    pub signed_prekey_signature: [u8; 64],
    pub one_time_prekeys: HashMap<u32, Vec<u8>>,
}
