// SPDX-FileCopyrightText: 2026 Ivan Zorin <creator@localzet.com> (Localzet contributions)
// SPDX-License-Identifier: AGPL-3.0
use crate::crypto::*;
use ed25519_dalek::Signature;

pub const PROTOCOL_VERSION: u16 = 0x0100;

#[derive(Debug, Clone)]
pub struct HandshakeInit {
    pub protocol_version: u16,
    pub initiator_pubkey: [u8; 32],
    pub initiator_ephkey: [u8; 32],
    pub signature: [u8; 64],
}

#[derive(Debug, Clone)]
pub struct HandshakeResp {
    pub responder_pubkey: [u8; 32],
    pub responder_ephkey: [u8; 32],
    pub signature: [u8; 64],
}

impl HandshakeInit {
    pub fn serialize(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(2 + 32 + 32 + 64);
        v.extend_from_slice(&self.protocol_version.to_be_bytes());
        v.extend_from_slice(&self.initiator_pubkey);
        v.extend_from_slice(&self.initiator_ephkey);
        v.extend_from_slice(&self.signature);
        v
    }

    pub fn sign(initiator: &IdentityKeypair, eph_pub: &[u8; 32]) -> Self {
        let mut buf = Vec::new();
        buf.extend_from_slice(eph_pub);
        buf.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        let sig = initiator.sign(&buf);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&sig.to_bytes());
        Self {
            protocol_version: PROTOCOL_VERSION,
            initiator_pubkey: initiator.public().to_bytes(),
            initiator_ephkey: *eph_pub,
            signature,
        }
    }

    pub fn verify(&self) -> anyhow::Result<()> {
        if self.protocol_version != PROTOCOL_VERSION {
            anyhow::bail!("Unsupported handshake protocol version");
        }
        let pk = ed25519_dalek::VerifyingKey::from_bytes(&self.initiator_pubkey)?;
        let sig = Signature::from_bytes(&self.signature);
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.initiator_ephkey);
        buf.extend_from_slice(&self.protocol_version.to_be_bytes());
        IdentityKeypair::verify(&pk, &buf, &sig)
    }
}

impl HandshakeResp {
    pub fn serialize(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(32 + 32 + 64);
        v.extend_from_slice(&self.responder_pubkey);
        v.extend_from_slice(&self.responder_ephkey);
        v.extend_from_slice(&self.signature);
        v
    }

    pub fn sign(responder: &IdentityKeypair, eph_r: &[u8; 32], eph_i: &[u8; 32]) -> Self {
        let mut buf = Vec::new();
        buf.extend_from_slice(eph_r);
        buf.extend_from_slice(eph_i);
        let sig = responder.sign(&buf);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&sig.to_bytes());
        Self {
            responder_pubkey: responder.public().to_bytes(),
            responder_ephkey: *eph_r,
            signature,
        }
    }

    pub fn verify(&self, eph_i: &[u8; 32]) -> anyhow::Result<()> {
        let pk = ed25519_dalek::VerifyingKey::from_bytes(&self.responder_pubkey)?;
        let sig = Signature::from_bytes(&self.signature);
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.responder_ephkey);
        buf.extend_from_slice(eph_i);
        IdentityKeypair::verify(&pk, &buf, &sig)
    }
}

pub fn initiator_handshake(
    initiator: &IdentityKeypair,
    initiator_eph: EphemeralKeypair,
    responder_pubkey: &[u8; 32],
    resp_eph: &[u8; 32],
) -> anyhow::Result<EpochKeys> {
    // compute shared (consumes initiator_eph)
    let shared = x25519_shared(initiator_eph.secret, resp_eph)?;
    let epoch = EpochKeys::from_shared(&shared, &initiator.public().to_bytes(), responder_pubkey)?;
    Ok(epoch)
}

pub fn responder_handshake(
    responder: &IdentityKeypair,
    responder_eph: EphemeralKeypair,
    initiator_pubkey: &[u8; 32],
    init_eph: &[u8; 32],
) -> anyhow::Result<EpochKeys> {
    let shared = x25519_shared(responder_eph.secret, init_eph)?;
    let epoch = EpochKeys::from_shared(&shared, initiator_pubkey, &responder.public().to_bytes())?;
    // swap tx/rx roles for responder so its tx_key == initiator's rx_key
    Ok(EpochKeys {
        tx_key: epoch.rx_key,
        rx_key: epoch.tx_key,
    })
}
