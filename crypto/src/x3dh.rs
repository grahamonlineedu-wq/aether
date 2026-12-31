use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;
use x25519_dalek::PublicKey;

use crate::keys::{EphemeralKey, IdentityKey, OneTimePreKey, SignedPreKey};

#[derive(Error, Debug)]
pub enum X3DHError {
    #[error("DH operation failed")]
    DhError,
}

pub struct X3DH;

impl X3DH {
    pub fn agree_alice(
        ik_a: &IdentityKey,
        ek_a: &EphemeralKey,
        ik_b: &PublicKey,
        spk_b: &PublicKey,
        opk_b: Option<&PublicKey>,
    ) -> Result<[u8; 32], X3DHError> {
        let dh1 = ik_a.secret.diffie_hellman(spk_b);
        let dh2 = ek_a.secret.diffie_hellman(ik_b);
        let dh3 = ek_a.secret.diffie_hellman(spk_b);

        let kshared = if let Some(opk) = opk_b {
            let dh4 = ek_a.secret.diffie_hellman(opk);
            [
                dh1.as_bytes().as_slice(),
                dh2.as_bytes().as_slice(),
                dh3.as_bytes().as_slice(),
                dh4.as_bytes().as_slice(),
            ]
            .concat()
        } else {
            [
                dh1.as_bytes().as_slice(),
                dh2.as_bytes().as_slice(),
                dh3.as_bytes().as_slice(),
            ]
            .concat()
        };

        let hk = Hkdf::<Sha256>::new(None, &kshared);
        let mut sk = [0u8; 32];
        hk.expand(b"AETHER_X3DH", &mut sk)
            .map_err(|_| X3DHError::DhError)?;
        Ok(sk)
    }

    pub fn agree_bob(
        ik_b: &IdentityKey,
        spk_b: &SignedPreKey,
        opk_b: Option<&OneTimePreKey>,
        ik_a: &PublicKey,
        ek_a: &PublicKey,
    ) -> Result<[u8; 32], X3DHError> {
        let dh1 = spk_b.secret.diffie_hellman(ik_a);
        let dh2 = ik_b.secret.diffie_hellman(ek_a);
        let dh3 = spk_b.secret.diffie_hellman(ek_a);

        let kshared = if let Some(opk) = opk_b {
            let dh4 = opk.secret.diffie_hellman(ek_a);
            [
                dh1.as_bytes().as_slice(),
                dh2.as_bytes().as_slice(),
                dh3.as_bytes().as_slice(),
                dh4.as_bytes().as_slice(),
            ]
            .concat()
        } else {
            [
                dh1.as_bytes().as_slice(),
                dh2.as_bytes().as_slice(),
                dh3.as_bytes().as_slice(),
            ]
            .concat()
        };

        let hk = Hkdf::<Sha256>::new(None, &kshared);
        let mut sk = [0u8; 32];
        hk.expand(b"AETHER_X3DH", &mut sk)
            .map_err(|_| X3DHError::DhError)?;
        Ok(sk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::*;

    #[test]
    fn test_x3dh_key_agreement() {
        let alice_ik = IdentityKey::new();
        let bob_ik = IdentityKey::new();
        let bob_spk = SignedPreKey::new(&bob_ik);
        let bob_opk = OneTimePreKey::new(1);
        let alice_ek = EphemeralKey::new();

        let sk_alice = X3DH::agree_alice(
            &alice_ik,
            &alice_ek,
            &bob_ik.public,
            &bob_spk.public,
            Some(&bob_opk.public),
        )
        .unwrap();

        let sk_bob = X3DH::agree_bob(
            &bob_ik,
            &bob_spk,
            Some(&bob_opk),
            &alice_ik.public,
            &alice_ek.public,
        )
        .unwrap();

        assert_eq!(sk_alice, sk_bob, "X3DH failed: keys don't match");
    }
}
