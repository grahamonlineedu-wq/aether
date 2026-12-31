use rand::rngs::OsRng;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct IdentityKey {
    pub secret: StaticSecret,
    pub public: PublicKey,
}

impl IdentityKey {
    pub fn new() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SignedPreKey {
    pub secret: StaticSecret,
    pub public: PublicKey,
    pub signature: [u8; 64],
}

impl SignedPreKey {
    pub fn new(_ik: &IdentityKey) -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        let signature = [0u8; 64];
        Self {
            secret,
            public,
            signature,
        }
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct OneTimePreKey {
    pub secret: StaticSecret,
    pub public: PublicKey,
    pub id: u32,
}

impl OneTimePreKey {
    pub fn new(id: u32) -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        Self { secret, public, id }
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EphemeralKey {
    pub secret: StaticSecret,
    pub public: PublicKey,
}

impl EphemeralKey {
    pub fn new() -> Self {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }
}
