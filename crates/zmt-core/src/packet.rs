use anyhow::Result;
use bytes::{BufMut, BytesMut};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use sha2::{Digest, Sha256};

pub const MAGIC: [u8; 2] = [0x5A, 0x4D]; // "ZM"

#[derive(Debug, Clone)]
pub struct Packet {
    pub version: u8,
    pub epoch: u32,
    pub msg_id: u64,
    pub flags: u16,
    pub payload: Vec<u8>, // plaintext payload
}

impl Packet {
    pub fn encrypt(&self, tx_key: &[u8; 32]) -> Result<Vec<u8>> {
        let aead = ChaCha20Poly1305::new(tx_key.into());
        // nonce: SHA256(epoch || msg_id)[0..12]
        let mut hasher = Sha256::new();
        hasher.update(&self.epoch.to_be_bytes());
        hasher.update(&self.msg_id.to_be_bytes());
        let hash = hasher.finalize();
        let nonce_bytes = &hash[0..12];
        let nonce = chacha20poly1305::Nonce::from_slice(nonce_bytes);

        // associated data: version || epoch || msg_id || flags
        let mut ad = Vec::with_capacity(1 + 4 + 8 + 2);
        ad.push(self.version);
        ad.extend_from_slice(&self.epoch.to_be_bytes());
        ad.extend_from_slice(&self.msg_id.to_be_bytes());
        ad.extend_from_slice(&self.flags.to_be_bytes());

        let ciphertext = aead
            .encrypt(
                nonce,
                chacha20poly1305::aead::Payload {
                    msg: &self.payload,
                    aad: &ad,
                },
            )
            .map_err(|e| anyhow::anyhow!(e))?;

        let mut out = BytesMut::new();
        out.put_slice(&MAGIC);
        out.put_u8(self.version);
        out.put_u32(self.epoch);
        out.put_u64(self.msg_id);
        out.put_u16(self.flags);
        out.put_slice(&ciphertext);
        Ok(out.to_vec())
    }

    pub fn decrypt(buf: &[u8], rx_key: &[u8; 32]) -> Result<Self> {
        if buf.len() < 2 + 1 + 4 + 8 + 2 + 16 {
            anyhow::bail!("packet too small");
        }
        if &buf[0..2] != MAGIC {
            anyhow::bail!("invalid magic");
        }
        let version = buf[2];
        let epoch = u32::from_be_bytes(buf[3..7].try_into().unwrap());
        let msg_id = u64::from_be_bytes(buf[7..15].try_into().unwrap());
        let flags = u16::from_be_bytes(buf[15..17].try_into().unwrap());
        let ciphertext = &buf[17..];

        // derive nonce
        let mut hasher = Sha256::new();
        hasher.update(&epoch.to_be_bytes());
        hasher.update(&msg_id.to_be_bytes());
        let hash = hasher.finalize();
        let nonce_bytes = &hash[0..12];
        let nonce = chacha20poly1305::Nonce::from_slice(nonce_bytes);

        let aead = ChaCha20Poly1305::new(rx_key.into());
        let mut ad = Vec::with_capacity(1 + 4 + 8 + 2);
        ad.push(version);
        ad.extend_from_slice(&epoch.to_be_bytes());
        ad.extend_from_slice(&msg_id.to_be_bytes());
        ad.extend_from_slice(&flags.to_be_bytes());

        let payload = aead
            .decrypt(
                nonce,
                chacha20poly1305::aead::Payload {
                    msg: ciphertext,
                    aad: &ad,
                },
            )
            .map_err(|e| anyhow::anyhow!(e))?;

        Ok(Self {
            version,
            epoch,
            msg_id,
            flags,
            payload,
        })
    }
}
