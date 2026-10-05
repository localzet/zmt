// SPDX-FileCopyrightText: 2026 Ivan Zorin <creator@localzet.com> (Localzet contributions)
// SPDX-License-Identifier: AGPL-3.0
use chacha20poly1305::aead::KeyInit;
use chacha20poly1305::ChaCha20Poly1305;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519};
use ring::rand::SystemRandom;
use sha2::Sha256;

use anyhow::Result;

pub struct IdentityKeypair {
    pub keypair: SigningKey,
}

impl IdentityKeypair {
    pub fn generate() -> Self {
        // generate secret bytes and construct keypair deterministically via SecretKey
        let mut rng = OsRng;
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let keypair = SigningKey::from_bytes(&seed);
        Self { keypair }
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let bytes: &[u8; 64] = b
            .try_into()
            .map_err(|_| anyhow::anyhow!("identity key must be 64 bytes"))?;
        let kp = SigningKey::from_keypair_bytes(bytes)?;
        Ok(Self { keypair: kp })
    }

    pub fn to_bytes(&self) -> [u8; 64] {
        self.keypair.to_keypair_bytes()
    }

    pub fn public(&self) -> VerifyingKey {
        self.keypair.verifying_key()
    }

    pub fn sign(&self, msg: &[u8]) -> Signature {
        self.keypair.sign(msg)
    }

    pub fn verify(pk: &VerifyingKey, msg: &[u8], sig: &Signature) -> Result<()> {
        pk.verify_strict(msg, sig).map_err(|e| anyhow::anyhow!(e))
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
        EphemeralKeypair {
            secret,
            public: pubbytes,
        }
    }
}

pub fn x25519_shared(our_secret: EphemeralPrivateKey, their_public: &[u8; 32]) -> Result<[u8; 32]> {
    let peer_pub = UnparsedPublicKey::new(&X25519, their_public.as_ref());
    ring::agreement::agree_ephemeral(our_secret, &peer_pub, |shared| {
        let mut output = [0u8; 32];
        output.copy_from_slice(shared);
        output
    })
    .map_err(|_| anyhow::anyhow!("Invalid X25519 peer public key"))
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
        Ok(Self {
            tx_key: tx,
            rx_key: rx,
        })
    }

    pub fn aead_from_key(key: &[u8; 32]) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(key.into())
    }
}
