use rand::RngCore;
use ed25519_dalek::{SigningKey, VerifyingKey, Signature, Signer};
use x25519_dalek::{StaticSecret, PublicKey};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct IdentityKeyPair {
    signing_key: SigningKey,
    x25519_secret: StaticSecret,
}

impl IdentityKeyPair {
    pub fn generate() -> Self {
        let mut csprng = rand::thread_rng();
        let signing_key = SigningKey::generate(&mut csprng);
        let mut secret_bytes = [0u8; 32];
        csprng.fill_bytes(&mut secret_bytes);
        let x25519_secret = StaticSecret::from(secret_bytes);
        Self {
            signing_key,
            x25519_secret,
        }
    }

    pub fn public_ed25519(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn public_x25519(&self) -> PublicKey {
        PublicKey::from(&self.x25519_secret)
    }

    pub fn sign(&self, msg: &[u8]) -> Signature {
        self.signing_key.sign(msg)
    }

    pub fn x25519_secret(&self) -> &StaticSecret {
        &self.x25519_secret
    }
}

pub struct SignedPreKey {
    keypair: StaticSecret,
    public: PublicKey,
    signature: Signature,
}

impl SignedPreKey {
    pub fn new(identity: &IdentityKeyPair) -> Self {
        let keypair = StaticSecret::random_from_rng(rand::thread_rng());
        let public = PublicKey::from(&keypair);
        let signature = identity.sign(public.as_bytes());
        Self {
            keypair,
            public,
            signature,
        }
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    pub fn signature(&self) -> &Signature {
        &self.signature
    }

    pub fn secret(&self) -> &StaticSecret {
        &self.keypair
    }
}

pub struct OneTimePreKey {
    keypair: StaticSecret,
    public: PublicKey,
    id: u32,
}

impl OneTimePreKey {
    pub fn new(id: u32) -> Self {
        let keypair = StaticSecret::random_from_rng(rand::thread_rng());
        let public = PublicKey::from(&keypair);
        Self { keypair, public, id }
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    pub fn secret(&self) -> &StaticSecret {
        &self.keypair
    }

    pub fn id(&self) -> u32 {
        self.id
    }
}
