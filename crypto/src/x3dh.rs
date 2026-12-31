use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Error, Debug)]
pub enum X3DHError {
    #[error("DH computation failed")]
    DhError,
    #[error("KDF failed")]
    KdfError,
}

pub struct X3DH;

impl X3DH {
    pub fn initiate_send(
        ik_secret: &StaticSecret,
        ek_secret: &StaticSecret,
        ik_remote: PublicKey,
        spk_remote: PublicKey,
        opk_remote: Option<PublicKey>,
    ) -> Result<[u8; 32], X3DHError> {
        // DH1 = DH(IK_A, SPK_B)
        let dh1 = ik_secret.diffie_hellman(&spk_remote);
        
        // DH2 = DH(EK_A, IK_B)
        let dh2 = ek_secret.diffie_hellman(&ik_remote);
        
        // DH3 = DH(EK_A, SPK_B)
        let dh3 = ek_secret.diffie_hellman(&spk_remote);
        
        // DH4 = DH(EK_A, OPK_B) if present
        let mut key_material = Vec::new();
        key_material.extend_from_slice(dh1.as_bytes());
        key_material.extend_from_slice(dh2.as_bytes());
        key_material.extend_from_slice(dh3.as_bytes());
        
        if let Some(opk) = opk_remote {
            let dh4 = ek_secret.diffie_hellman(&opk);
            key_material.extend_from_slice(dh4.as_bytes());
        }
        
        // SK = KDF(DH1 || DH2 || DH3 || DH4)
        let hk = Hkdf::<Sha256>::new(None, &key_material);
        let mut sk = [0u8; 32];
        hk.expand(b"AETHER_X3DH", &mut sk)
            .map_err(|_| X3DHError::KdfError)?;
        
        Ok(sk)
    }

    pub fn initiate_recv(
        ik_secret: &StaticSecret,
        spk_secret: &StaticSecret,
        ik_remote: PublicKey,
        ek_remote: PublicKey,
    ) -> Result<[u8; 32], X3DHError> {
        // DH1 = DH(SPK_B, IK_A)
        let dh1 = spk_secret.diffie_hellman(&ik_remote);
        
        // DH2 = DH(IK_B, EK_A)
        let dh2 = ik_secret.diffie_hellman(&ek_remote);
        
        // DH3 = DH(SPK_B, EK_A)
        let dh3 = spk_secret.diffie_hellman(&ek_remote);
        
        // Note: DH4 handled by sender if OPK was used
        let mut key_material = Vec::new();
        key_material.extend_from_slice(dh1.as_bytes());
        key_material.extend_from_slice(dh2.as_bytes());
        key_material.extend_from_slice(dh3.as_bytes());
        
        // SK = KDF(DH1 || DH2 || DH3)
        let hk = Hkdf::<Sha256>::new(None, &key_material);
        let mut sk = [0u8; 32];
        hk.expand(b"AETHER_X3DH", &mut sk)
            .map_err(|_| X3DHError::KdfError)?;
        
        Ok(sk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{EphemeralKey, IdentityKey, SignedPreKey};

    #[test]
    fn test_x3dh_key_agreement() {
        let alice_ik = IdentityKey::new();
        let alice_ek = EphemeralKey::new();
        let bob_ik = IdentityKey::new();
        let bob_spk = SignedPreKey::new(&bob_ik);

        let sk_alice = X3DH::initiate_send(
            &alice_ik.secret,
            &alice_ek.secret,
            bob_ik.public,
            bob_spk.public,
            None,
        )
        .unwrap();

        let sk_bob = X3DH::initiate_recv(
            &bob_ik.secret,
            &bob_spk.secret,
            alice_ik.public,
            alice_ek.public,
        )
        .unwrap();

        assert_eq!(sk_alice, sk_bob);
    }
}
