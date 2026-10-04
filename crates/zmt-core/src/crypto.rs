use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::KeyInit;
use ed25519_dalek::{Keypair, PublicKey, Signature, Signer, Verifier};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::rand::SystemRandom;

use anyhow::Result;

pub struct IdentityKeypair {
    pub keypair: Keypair,
}

impl IdentityKeypair {
    pub fn generate() -> Self {
        // generate secret bytes and construct keypair deterministically via SecretKey
        let mut rng = OsRng;
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let secret = ed25519_dalek::SecretKey::from_bytes(&seed).expect("valid seed");
        let public = ed25519_dalek::PublicKey::from(&secret);
        let keypair = Keypair { secret, public };
        Self { keypair }
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let kp = Keypair::from_bytes(b).map_err(|e| anyhow::anyhow!(e))?;
        Ok(Self { keypair: kp })
    }

    pub fn to_bytes(&self) -> [u8; 64] {
        self.keypair.to_bytes()
    }

    pub fn public(&self) -> PublicKey {
        self.keypair.public
    }

    pub fn sign(&self, msg: &[u8]) -> Signature {
        self.keypair.sign(msg)
    }

    pub fn verify(pk: &PublicKey, msg: &[u8], sig: &Signature) -> Result<()> {
        pk.verify(msg, sig).map_err(|e| anyhow::anyhow!(e))
    }
}

pub struct EphemeralKeypair {
    pub secret: EphemeralPrivateKey,
    pub public: [u8; 32],
}

impl EphemeralKeypair {
    pub fn generate() -> Self {
        let rng = SystemRandom::new();
        let secret = EphemeralPrivateKey::generate(&X25519, &rng).expect("generate eph key");
        let pubkey = secret.compute_public_key().expect("compute pub");
        let mut pubbytes = [0u8; 32];
        pubbytes.copy_from_slice(pubkey.as_ref());
        EphemeralKeypair { secret, public: pubbytes }
    }
}

pub fn x25519_shared(our_secret: EphemeralPrivateKey, their_public: &[u8; 32]) -> [u8; 32] {
    // consume our_secret and compute shared via ring::agreement
    let peer_pub = UnparsedPublicKey::new(&X25519, their_public.as_ref());
    let mut out = [0u8; 32];
    ring::agreement::agree_ephemeral(
        our_secret,
        &peer_pub,
        (),
        |shared| {
            out.copy_from_slice(shared);
            Ok(())
        },
    ).expect("agree failed");
    out
}

pub struct EpochKeys {
    pub tx_key: [u8; 32],
    pub rx_key: [u8; 32],
}

impl EpochKeys {
pub fn from_shared(shared: &[u8], initiator_pk: &[u8], responder_pk: &[u8]) -> Result<Self> {
        use sha2::Digest;
        let salt = Sha256::digest([initiator_pk, responder_pk].concat());
        let hk = Hkdf::<Sha256>::new(Some(&salt), shared);
        let mut tx = [0u8; 32];
        let mut rx = [0u8; 32];
        hk.expand(b"tx", &mut tx).map_err(|e| anyhow::anyhow!(e))?;
        hk.expand(b"rx", &mut rx).map_err(|e| anyhow::anyhow!(e))?;
        Ok(Self { tx_key: tx, rx_key: rx })
    }

    pub fn aead_from_key(key: &[u8; 32]) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(key.into())
    }
}
