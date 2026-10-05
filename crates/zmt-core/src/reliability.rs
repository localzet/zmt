// SPDX-FileCopyrightText: 2026 Ivan Zorin <creator@localzet.com> (Localzet contributions)
// SPDX-License-Identifier: AGPL-3.0
use crate::packet::Packet;
use anyhow::Result;
use std::collections::{HashMap, VecDeque};

pub const DEFAULT_RTO_MS: u64 = 200;
pub const MAX_RETRANSMITS: u32 = 5;

#[derive(Debug)]
pub struct UnackedEntry {
    pub packet: Packet,
    pub last_sent_ts: u64,
    pub retransmits: u32,
}

#[derive(Debug)]
pub struct SenderState {
    pub next_msg_id: u64,
    pub unacked: HashMap<u64, UnackedEntry>,
    pub rto_ms: u64,
}

impl SenderState {
    pub fn new() -> Self {
        Self {
            next_msg_id: 1,
            unacked: HashMap::new(),
            rto_ms: DEFAULT_RTO_MS,
        }
    }

    pub fn send_reliable(
        &mut self,
        payload: Vec<u8>,
        epoch: u32,
        version: u8,
        flags: u16,
        tx_key: &[u8; 32],
        now_ms: u64,
    ) -> Vec<u8> {
        let msg_id = self.next_msg_id;
        self.next_msg_id += 1;
        let f = flags | 0x01; // RELIABLE
        let pkt = Packet {
            version,
            epoch,
            msg_id,
            flags: f,
            payload,
        };
        let wire = pkt.encrypt(tx_key).expect("encrypt for send");
        self.unacked.insert(
            msg_id,
            UnackedEntry {
                packet: pkt,
                last_sent_ts: now_ms,
                retransmits: 0,
            },
        );
        wire
    }

    pub fn on_ack(&mut self, acked: &[u64]) {
        for id in acked {
            self.unacked.remove(id);
        }
    }

    pub fn tick(&mut self, now_ms: u64, tx_key: &[u8; 32]) -> Vec<Vec<u8>> {
        let mut result = Vec::new();
        let rto = self.rto_ms;
        let mut to_remove = Vec::new();
        for (&msg_id, entry) in self.unacked.iter_mut() {
            if now_ms >= entry.last_sent_ts + rto {
                if entry.retransmits >= MAX_RETRANSMITS {
                    // give up
                    to_remove.push(msg_id);
                    continue;
                }
                // retransmit: encrypt and update counters
                let wire = entry.packet.encrypt(tx_key).expect("encrypt");
                entry.last_sent_ts = now_ms;
                entry.retransmits += 1;
                result.push(wire);
            }
        }
        for id in to_remove {
            self.unacked.remove(&id);
        }
        result
    }
}

pub struct ReceiverState {
    pub highest: u64,
    pub window_bits: usize,
    pub received: VecDeque<u64>,
}

impl ReceiverState {
    pub fn new(window_bits: usize) -> Self {
        Self {
            highest: 0,
            window_bits,
            received: VecDeque::new(),
        }
    }

    pub fn accept(&mut self, msg_id: u64) -> bool {
        if self.window_bits == 0
            || msg_id == 0
            || msg_id <= self.highest.saturating_sub(self.window_bits as u64)
            || self.received.contains(&msg_id)
        {
            // duplicate
            return false;
        }
        // accept and track
        if msg_id > self.highest {
            self.highest = msg_id;
        }
        let lower_bound = self.highest.saturating_sub(self.window_bits as u64);
        self.received.retain(|id| *id > lower_bound);
        self.received.push_back(msg_id);
        while self.received.len() > self.window_bits {
            self.received.pop_front();
        }
        true
    }

    pub fn build_ack_payload(&self) -> Vec<u8> {
        // simple list<uint64> as: count (u16 BE) + each u64 BE
        let count = self.received.len() as u16;
        let mut out = Vec::with_capacity(2 + (count as usize) * 8);
        out.extend_from_slice(&count.to_be_bytes());
        for id in &self.received {
            out.extend_from_slice(&id.to_be_bytes());
        }
        out
    }

    pub fn parse_ack_payload(buf: &[u8]) -> Result<Vec<u64>> {
        if buf.len() < 2 {
            anyhow::bail!("ack payload too small");
        }
        let count = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        if buf.len() != 2 + count * 8 {
            anyhow::bail!("ack payload size mismatch");
        }
        let mut ids = Vec::with_capacity(count);
        for i in 0..count {
            let start = 2 + i * 8;
            let id = u64::from_be_bytes(buf[start..start + 8].try_into().unwrap());
            ids.push(id);
        }
        Ok(ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ack_and_retransmit_flow() {
        let mut s = SenderState::new();
        let mut r = ReceiverState::new(64);

        // create epoch keys for encrypt/decrypt using deterministic zero key for test simplicity
        let tx_key = [0u8; 32];
        let rx_key = [0u8; 32];
        let now = 1000_u64;

        let _wire = s.send_reliable(b"hello".to_vec(), 1, 1, 0, &tx_key, now);
        assert_eq!(s.unacked.len(), 1);
        // simulate loss (receiver doesn't get first)

        // advance time to trigger retransmit
        let retrans = s.tick(now + DEFAULT_RTO_MS + 1, &tx_key);
        assert!(!retrans.is_empty());

        // receiver receives retransmitted packet - decrypt using rx_key via Packet::decrypt
        let pkt = Packet::decrypt(&retrans[0], &rx_key).expect("decrypt");
        assert_eq!(pkt.payload, b"hello".to_vec());
        assert!(r.accept(pkt.msg_id));
        let ack_payload = r.build_ack_payload();
        let ack_ids = ReceiverState::parse_ack_payload(&ack_payload).expect("parse ack");
        // simulate that sender received the ack
        s.on_ack(&ack_ids);
        assert!(s.unacked.is_empty());
    }

    #[test]
    fn replay_window_duplicates() {
        let mut r = ReceiverState::new(4);
        assert!(r.accept(1));
        assert!(!r.accept(1)); // duplicate
        assert!(r.accept(2));
        assert!(r.accept(3));
    }
}
