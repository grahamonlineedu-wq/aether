use rusqlite::{params, Connection};
use thiserror::Error;

use crate::state::{IdentityState, SessionState};

#[derive(Error, Debug)]
pub enum StorageError {
    #[error("Database error: {0}")]
    Database(#[from] rusqlite::Error),
    #[error("Serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("Session not found")]
    SessionNotFound,
    #[error("Identity not found")]
    IdentityNotFound,
}

pub struct Storage {
    conn: Connection,
}

impl Storage {
    pub fn new(path: &str) -> Result<Self, StorageError> {
        let conn = Connection::open(path)?;
        conn.execute(
            "CREATE TABLE IF NOT EXISTS identity (
                id INTEGER PRIMARY KEY,
                data BLOB NOT NULL
            )",
            [],
        )?;
        conn.execute(
            "CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                remote_identity BLOB NOT NULL,
                data BLOB NOT NULL
            )",
            [],
        )?;
        Ok(Self { conn })
    }

    pub fn store_identity(&self, identity: &IdentityState) -> Result<(), StorageError> {
        let data = serde_json::to_vec(identity)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO identity (id, data) VALUES (1, ?1)",
            params![data],
        )?;
        Ok(())
    }

    pub fn load_identity(&self) -> Result<IdentityState, StorageError> {
        let data: Vec<u8> = self.conn.query_row(
            "SELECT data FROM identity WHERE id = 1",
            [],
            |row| row.get(0),
        ).map_err(|_| StorageError::IdentityNotFound)?;
        Ok(serde_json::from_slice(&data)?)
    }

    pub fn store_session(&self, state: &SessionState) -> Result<(), StorageError> {
        let data = serde_json::to_vec(state)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO sessions (session_id, remote_identity, data) 
             VALUES (?1, ?2, ?3)",
            params![&state.session_id, &state.remote_identity, data],
        )?;
        Ok(())
    }

    pub fn load_session(&self, session_id: &str) -> Result<SessionState, StorageError> {
        let data: Vec<u8> = self.conn.query_row(
            "SELECT data FROM sessions WHERE session_id = ?1",
            params![session_id],
            |row| row.get(0),
        ).map_err(|_| StorageError::SessionNotFound)?;
        Ok(serde_json::from_slice(&data)?)
    }

    pub fn delete_session(&self, session_id: &str) -> Result<(), StorageError> {
        self.conn.execute(
            "DELETE FROM sessions WHERE session_id = ?1",
            params![session_id],
        )?;
        Ok(())
    }

    pub fn list_sessions(&self) -> Result<Vec<String>, StorageError> {
        let mut stmt = self.conn.prepare("SELECT session_id FROM sessions")?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        let mut ids = Vec::new();
        for id in rows {
            ids.push(id?);
        }
        Ok(ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::IdentityState;
    use std::collections::HashMap;

    #[test]
    fn test_storage_init() {
        let _storage = Storage::new(":memory:").unwrap();
    }

    #[test]
    fn test_identity_roundtrip() {
        let storage = Storage::new(":memory:").unwrap();
        let identity = IdentityState {
            identity_secret: [1u8; 32],
            identity_public: [2u8; 32],
            signed_prekey_secret: [3u8; 32],
            signed_prekey_public: [4u8; 32],
            signed_prekey_signature: [5u8; 64],
            one_time_prekeys: HashMap::new(),
        };
        storage.store_identity(&identity).unwrap();
        let loaded = storage.load_identity().unwrap();
        assert_eq!(loaded.identity_secret, identity.identity_secret);
    }
}
