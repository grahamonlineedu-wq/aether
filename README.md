# PROJECT AETHER

**Post-Quantum End-to-End Encrypted Communication System**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![rust](https://img.shields.io/badge/rust-1.75+-orange.svg)](https://www.rust-lang.org/)
[![Phase](https://img.shields.io/badge/Phase-1%20Crypto%20Core-blue.svg)](https://github.com/grahamonlineedu-v)

AETHER is a decentralized, sovereign, end-to-end encrypted communication protocol built from first principles. Zero trust. Zero backdoors. Zero metadata leakage.

## Core Principles

| Principle | Implementation |
| --- | --- |
| **Sovereignty** | You own your identity keys. No central authority can ban you. |
| **Zero-Knowledge** | Server stores only encrypted blobs. Cannot read messages or metadata. |
| **Forward Secrecy** | Double Ratchet: compromise reveals only future messages, not past. |
| **Post-Quantum Ready** | X3DH + Kyber hybrid planned Phase 4. |

## Architecture
Flutter Client (E2E Encrypted) <--> Axum Gateway (Stateless) <--> ScyllaDB (Encrypted Blobs)
                                           |
                                    X3DH + Double Ratchet

## Project Structure

This is a Rust workspace for mobile + server development.
aether/
├── backend/    # Axum WebSocket server - stateless message relay
├── crypto/     # Core crypto lib: X3DH, Double Ratchet, HKDF
├── client-cli/ # Termux CLI for testing E2E flow
├── migrations/ # SQL schema - SQLite for dev, ScyllaDB for prod
└── docs/       # Technical blueprint + threat model
## Tech Stack
Rust, Axum, Tokio, ScyllaDB, X25519-Dalek, AES-256-GCM

## Development Roadmap

| Phase | Timeline | Status |
| --- | --- | --- |
| **Phase 1: Crypto Core** | Weeks 1-4 | In Progress |
| **Phase 2: Backend + P2P** | Weeks 5-8 | Planned |
| **Phase 3: Flutter Client** | Weeks 9-14 | Planned |
| **Phase 4: Hardening + Audit** | Weeks 15-20 | Planned |

## Building from Source

```bash
git clone https://github.com/grahamonlineedu-v/aether
cd aether
cargo test --lib  # Verify crypto core

**Save in nano:** `Ctrl+O`, `Enter`, `Ctrl+X`

#### **Step 2: Commit the conflict resolution**

```bash
git add README.md
git commit -m "fix: resolve README merge conflict

- Remove banking system template 
- Lock README to PROJECT AETHER chat system
- Clean conflict markers"
git push origin main
# aether
