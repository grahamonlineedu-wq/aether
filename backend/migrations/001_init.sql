-- aether/backend/migrations/001_init.sql
-- SQLite dev version of ScyllaDB schema from blueprint page 2

-- Users Identity Registry  
CREATE TABLE IF NOT EXISTS users (
  user_id TEXT PRIMARY KEY,           -- uuid stored as text
  username TEXT UNIQUE NOT NULL,
  public_identity_key TEXT NOT NULL,  -- base64 X25519 key
  created_at INTEGER NOT NULL         -- unix timestamp
);

-- Zero-Knowledge Encrypted Message Queue
CREATE TABLE IF NOT EXISTS encrypted_messages (
  recipient_id TEXT NOT NULL,
  message_id TEXT NOT NULL,
  sender_id TEXT NOT NULL,
  nonce TEXT NOT NULL,               -- base64 nonce for AES-GCM
  ciphertext TEXT NOT NULL,          -- base64 ciphertext
  created_at INTEGER NOT NULL,       -- unix timestamp
  PRIMARY KEY (recipient_id, created_at, message_id)
);

-- Index for fast lookup of undelivered messages
CREATE INDEX IF NOT EXISTS idx_recipient_created
ON encrypted_messages(recipient_id, created_at);
