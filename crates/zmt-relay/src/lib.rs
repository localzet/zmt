// SPDX-FileCopyrightText: 2026 Ivan Zorin <creator@localzet.com> (Localzet contributions)
// SPDX-License-Identifier: AGPL-3.0
use anyhow::Result;
use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::UdpSocket;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

const MAGIC: [u8; 2] = [0x5A, 0x52]; // "ZR"

const TYPE_REGISTER_REQ: u8 = 0x01;
const TYPE_REGISTER_CHALLENGE: u8 = 0x02;
const TYPE_REGISTER_CONFIRM: u8 = 0x03;
const TYPE_RELAY_SEND: u8 = 0x04;

struct PeerInfo {
    addr: std::net::SocketAddr,
    last_seen: Instant,
}

pub fn run_relay(bind: &str, stop_rx: Option<&Receiver<()>>) -> Result<()> {
    let socket = UdpSocket::bind(bind)?;
    println!("ZMT relay listening on {}", bind);
    socket.set_read_timeout(Some(Duration::from_millis(200)))?;

    let mut buf = [0u8; 65535];
    let mut peers: HashMap<[u8; 32], PeerInfo> = HashMap::new();
    let mut challenges: HashMap<std::net::SocketAddr, u64> = HashMap::new();

    loop {
        if let Some(rx) = stop_rx {
            if rx.try_recv().is_ok() {
                println!("stopping relay");
                break;
            }
        }
        match socket.recv_from(&mut buf) {
            Ok((len, src)) => {
                if len < 3 || buf[0..2] != MAGIC {
                    continue;
                }
                let typ = buf[2];
                match typ {
                    TYPE_REGISTER_REQ => {
                        if len < 35 {
                            continue;
                        }
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(&buf[3..35]);
                        // send challenge
                        let nonce = rand::random::<u64>();
                        challenges.insert(src, nonce);
                        let mut out = Vec::new();
                        out.extend_from_slice(&MAGIC);
                        out.push(TYPE_REGISTER_CHALLENGE);
                        out.extend_from_slice(&nonce.to_be_bytes());
                        socket.send_to(&out, src)?;
                        println!("sent challenge to {}", src);
                    }
                    TYPE_REGISTER_CONFIRM => {
                        if len < 3 + 32 + 64 {
                            continue;
                        }
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(&buf[3..35]);
                        let Ok(sig) = ed25519_dalek::Signature::try_from(&buf[35..99]) else {
                            continue;
                        };
                        if let Some(nonce) = challenges.get(&src) {
                            // verify signature = sign(nonce || pk)
                            let mut m = Vec::new();
                            m.extend_from_slice(&nonce.to_be_bytes());
                            m.extend_from_slice(&pk);
                            if let Ok(pubk) = VerifyingKey::from_bytes(&pk) {
                                if pubk.verify_strict(&m, &sig).is_ok() {
                                    peers.insert(
                                        pk,
                                        PeerInfo {
                                            addr: src,
                                            last_seen: Instant::now(),
                                        },
                                    );
                                    println!("registered {} at {}", hex::encode(pk), src);
                                } else {
                                    println!("bad signature from {}", src);
                                }
                            }
                        }
                    }
                    TYPE_RELAY_SEND => {
                        if len < 3 + 32 + 2 {
                            continue;
                        }
                        let mut target = [0u8; 32];
                        target.copy_from_slice(&buf[3..35]);
                        let plen = u16::from_be_bytes([buf[35], buf[36]]) as usize;
                        if len < 37 + plen + 64 {
                            continue;
                        }
                        let packet = &buf[37..37 + plen];
                        let sig = &buf[37 + plen..37 + plen + 64];
                        // verify sender has registered
                        let sender_opt = peers.iter().find(|(_, info)| info.addr == src);
                        if sender_opt.is_none() {
                            println!("unregistered sender {}", src);
                            continue;
                        }
                        let (sender_pk, _) = sender_opt.unwrap();
                        // verify signature over ("relay_send" || sha256(packet) || target)
                        let mut h = Sha256::new();
                        h.update(packet);
                        let hash = h.finalize();
                        let mut m = Vec::new();
                        m.extend_from_slice(b"relay_send");
                        m.extend_from_slice(&hash);
                        m.extend_from_slice(&target);
                        if let Ok(pubk) = VerifyingKey::from_bytes(sender_pk) {
                            let Ok(sig) = ed25519_dalek::Signature::try_from(sig) else {
                                continue;
                            };
                            if pubk.verify_strict(&m, &sig).is_ok() {
                                if let Some(peer) = peers.get(&target) {
                                    socket.send_to(packet, peer.addr)?;
                                    println!(
                                        "relayed {} bytes from {} to {}",
                                        packet.len(),
                                        src,
                                        peer.addr
                                    );
                                } else {
                                    println!("target not registered: {}", hex::encode(target));
                                }
                            } else {
                                println!("bad relay signature from {}", src);
                            }
                        }
                    }
                    _ => {}
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                // cleanup stale peers
                let now = Instant::now();
                peers.retain(|_, p| now.duration_since(p.last_seen) < Duration::from_secs(300));
            }
            Err(e) => println!("socket error: {:?}", e),
        }
    }
    Ok(())
}
