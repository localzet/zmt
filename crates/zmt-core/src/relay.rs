use crate::crypto::IdentityKeypair;
use sha2::{Digest, Sha256};

const MAGIC: [u8; 2] = [0x5A, 0x52];
const TYPE_REGISTER_REQ: u8 = 0x01;
const TYPE_REGISTER_CHALLENGE: u8 = 0x02;
const TYPE_REGISTER_CONFIRM: u8 = 0x03;
const TYPE_RELAY_SEND: u8 = 0x04;

pub fn build_register_req(pk: &[u8; 32]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&MAGIC);
    v.push(TYPE_REGISTER_REQ);
    v.extend_from_slice(pk);
    v
}

pub fn build_register_confirm(identity: &IdentityKeypair, nonce: u64) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&nonce.to_be_bytes());
    m.extend_from_slice(&identity.public().to_bytes());
    let sig = identity.sign(&m);
    let mut v = Vec::new();
    v.extend_from_slice(&MAGIC);
    v.push(TYPE_REGISTER_CONFIRM);
    v.extend_from_slice(&identity.public().to_bytes());
    v.extend_from_slice(&sig.to_bytes());
    v
}

pub fn build_relay_send(identity: &IdentityKeypair, target: &[u8; 32], packet: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(packet);
    let hash = h.finalize();
    let mut m = Vec::new();
    m.extend_from_slice(b"relay_send");
    m.extend_from_slice(&hash);
    m.extend_from_slice(target);
    let sig = identity.sign(&m);
    let mut v = Vec::new();
    v.extend_from_slice(&MAGIC);
    v.push(TYPE_RELAY_SEND);
    v.extend_from_slice(target);
    v.extend_from_slice(&(packet.len() as u16).to_be_bytes());
    v.extend_from_slice(packet);
    v.extend_from_slice(&sig.to_bytes());
    v
}
