use aether_crypto::{Session, PreKeyBundle, IdentityKeyPair, SignedPreKey, OneTimePreKey, X3DH};
use x25519_dalek::StaticSecret;

fn main() {
    println!("=== Aether Crypto Test ===");
    
    let alice_identity = IdentityKeyPair::generate();
    let bob_identity = IdentityKeyPair::generate();
    
    let bob_spk = SignedPreKey::new(&bob_identity);
    let bob_opk = OneTimePreKey::new(1);
    
    let bob_bundle = PreKeyBundle::new(
        bob_identity.public_x25519().to_bytes(),
        bob_spk.public_key().to_bytes(),
        bob_spk.signature().to_bytes(),
        Some(bob_opk.public_key().to_bytes()),
    );
    
    let mut alice_session = Session::new();
    alice_session.init_with_bundle(bob_bundle.clone()).unwrap();
    
    let alice_ephemeral = StaticSecret::random_from_rng(rand::thread_rng());
    let x3dh = X3DH::new(alice_identity);
    let shared_secret = x3dh.initiate(&alice_ephemeral, &bob_bundle).unwrap();
    
    alice_session.establish(shared_secret).unwrap();
    println!("Alice session established: {}", alice_session.is_established());
    println!("Session ID: {:?}", alice_session.session_id());
}
