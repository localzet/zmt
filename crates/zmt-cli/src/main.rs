use anyhow::Result;
use std::env;
use std::net::UdpSocket;
use zmt_core::*;

fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    // subcommand admin status <url>
    if args.get(1).map(|s| s.as_str()) == Some("admin") {
        if args.get(2).map(|s| s.as_str()) == Some("status") {
            let url = args
                .get(3)
                .map(|s| s.as_str())
                .unwrap_or("http://127.0.0.1:9010/status");
            let resp = reqwest::blocking::get(url)?.json::<serde_json::Value>()?;
            println!("Server status:");
            println!("{}", serde_json::to_string_pretty(&resp)?);
            return Ok(());
        }
    }

    let peer = args.get(1).map(|s| s.as_str()).unwrap_or("127.0.0.1:4242");
    // optional relay args
    let relay_addr = args
        .iter()
        .position(|x| x == "--relay")
        .and_then(|i| args.get(i + 1))
        .map(|s| s.as_str());
    let relay_target = args
        .iter()
        .position(|x| x == "--relay-target")
        .and_then(|i| args.get(i + 1))
        .map(|s| s.as_str());
    // generate ephemeral identity locally
    // print ASCII logo
    println!(
        r#"___  __  __  _   ____
| _ \/__\/__\| |_/ ___|__ _ _ __  ___
|  _/\_ /_\_\  _\___ / _` | '_ \/ __|
|_|   /_/   \_| |____/ (_|_| |_) \__ \
                              |___/"#
    );

    let id = IdentityKeypair::generate();
    let eph = EphemeralKeypair::generate();

    let init = HandshakeInit::sign(&id, &eph.public);

    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.send_to(&init.serialize(), peer)?;

    let mut buf = [0u8; 1500];
    let (len, _) = sock.recv_from(&mut buf)?;
    let data = &buf[..len];
    // parse as handshakeresp
    if data.len() >= 32 + 32 + 64 {
        let mut resp = HandshakeResp {
            responder_pubkey: [0u8; 32],
            responder_ephkey: [0u8; 32],
            signature: [0u8; 64],
        };
        resp.responder_pubkey.copy_from_slice(&data[0..32]);
        resp.responder_ephkey.copy_from_slice(&data[32..64]);
        resp.signature.copy_from_slice(&data[64..128]);
        resp.verify(&eph.public)?;

        let epoch = initiator_handshake(&id, eph, &resp.responder_pubkey, &resp.responder_ephkey)?;
        println!("handshake complete, sending reliable encrypted message");

        use std::time::{Duration, SystemTime, UNIX_EPOCH};
        sock.set_read_timeout(Some(Duration::from_millis(200)))?;

        let mut sender = SenderState::new();
        let mut receiver = ReceiverState::new(1024);

        // If relay registration requested, perform it
        if let Some(raddr) = relay_addr {
            use zmt_core::relay;
            let pk = id.public().to_bytes();
            let req = relay::build_register_req(&pk);
            sock.send_to(&req, raddr)?;
            let mut buf = [0u8; 200];
            let (n, _) = sock.recv_from(&mut buf)?;
            if n >= 11 && buf[2] == 0x02 {
                let nonce = u64::from_be_bytes(buf[3..11].try_into().unwrap());
                let conf = relay::build_register_confirm(&id, nonce);
                sock.send_to(&conf, raddr)?;
                println!("registered with relay {}", raddr);
            }
        }

        // detect interactive mode
        let interactive = args.iter().any(|x| x == "--interactive");

        if interactive {
            use std::io::{self, BufRead};
            use std::net::SocketAddr;
            use std::sync::{Arc, Mutex};
            use std::thread;
            use std::time::Duration;
            use zmt_core::relay;

            // set a read timeout so recv_from returns periodically (we'll ignore timeouts in rx thread)
            sock.set_read_timeout(Some(Duration::from_millis(200)))?;
            let sock = Arc::new(sock);
            let sender = Arc::new(Mutex::new(sender));
            let receiver = Arc::new(Mutex::new(receiver));
            let epoch_tx = epoch.tx_key;
            let epoch_rx = epoch.rx_key;
            let peer_addr: SocketAddr = peer.parse().expect("invalid peer addr");

            // prepare relay info if needed
            let use_relay = relay_target.is_some();
            let relay_addr_str = relay_addr.map(|s| s.to_string());
            let target_pk_opt = if let Some(target_hex) = relay_target {
                let t = hex::decode(target_hex).expect("invalid hex pk");
                if t.len() != 32 {
                    panic!("target pk must be 32 bytes")
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&t);
                Some(arr)
            } else {
                None
            };

            // snapshot identity bytes so we can re-construct inside spawned threads without moving original
            let id_bytes = id.to_bytes();

            // receiver thread
            {
                let sock = Arc::clone(&sock);
                let sender = Arc::clone(&sender);
                let receiver = Arc::clone(&receiver);
                thread::spawn(move || {
                    let mut buf = [0u8; 1500];
                    loop {
                        match sock.recv_from(&mut buf) {
                            Ok((len, src)) => {
                                let wire = &buf[..len];
                                match Packet::decrypt(wire, &epoch_rx) {
                                    Ok(pkt) => {
                                        if pkt.flags & 0x04 != 0 {
                                            if let Ok(acked) =
                                                ReceiverState::parse_ack_payload(&pkt.payload)
                                            {
                                                let mut s = sender.lock().unwrap();
                                                s.on_ack(&acked);
                                                println!("got ACKs: {:?}", acked);
                                            }
                                            continue;
                                        }
                                        println!(
                                            "received: {}",
                                            String::from_utf8_lossy(&pkt.payload)
                                        );
                                        let mut r = receiver.lock().unwrap();
                                        if r.accept(pkt.msg_id) {
                                            let ack_payload = r.build_ack_payload();
                                            let ack_pkt = Packet {
                                                version: pkt.version,
                                                epoch: pkt.epoch,
                                                msg_id: 0,
                                                flags: 0x04,
                                                payload: ack_payload,
                                            };
                                            if let Ok(out) = ack_pkt.encrypt(&epoch_tx) {
                                                let _ = sock.send_to(&out, src);
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        println!("decrypt failed: {:?}", e);
                                        continue;
                                    }
                                }
                            }
                            Err(e) => {
                                if e.kind() == std::io::ErrorKind::WouldBlock
                                    || e.kind() == std::io::ErrorKind::TimedOut
                                {
                                    // normal—no packet in window
                                    continue;
                                } else {
                                    println!("recv error (rx thread): {:?}", e);
                                }
                            }
                        }
                    }
                });
            }

            // tick / retransmit thread
            {
                let sock = Arc::clone(&sock);
                let sender = Arc::clone(&sender);
                let relay_addr_clone = relay_addr_str.clone();
                let target_pk_clone = target_pk_opt.clone();
                thread::spawn(move || {
                    loop {
                        thread::sleep(Duration::from_millis(100));
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_millis() as u64;
                        let mut s = sender.lock().unwrap();
                        let retrans = s.tick(now, &epoch_tx);
                        drop(s);
                        for w in retrans {
                            if use_relay {
                                let relay = relay_addr_clone.as_ref().expect("relay required");
                                let pk = target_pk_clone.expect("target pk required");
                                // reconstruct identity locally for signing inside thread
                                let id_local =
                                    IdentityKeypair::from_bytes(&id_bytes).expect("reconstruct id");
                                let rsend = relay::build_relay_send(&id_local, &pk, &w);
                                let _ = sock.send_to(&rsend, relay);
                            } else {
                                let _ = sock.send_to(&w, peer_addr);
                            }
                        }
                    }
                });
            }

            // main input loop: read stdin lines and send as reliable messages
            let stdin = io::stdin();
            for line in stdin.lock().lines() {
                let line = line.unwrap_or_default();
                if line.trim() == "/quit" || line.trim() == "/exit" {
                    break;
                }
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_millis() as u64;
                let mut s = sender.lock().unwrap();
                let out = s.send_reliable(line.into_bytes(), 1, 1, 0, &epoch_tx, now);
                drop(s);
                if use_relay {
                    let relay = relay_addr_str.as_ref().expect("relay required");
                    let pk = target_pk_opt.expect("target pk required");
                    let id_local = IdentityKeypair::from_bytes(&id_bytes).expect("reconstruct id");
                    let rsend = relay::build_relay_send(&id_local, &pk, &out);
                    sock.send_to(&rsend, relay)?;
                } else {
                    sock.send_to(&out, peer)?;
                }
            }

            println!("interactive session ended");
        } else {
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
            let out =
                sender.send_reliable(b"hello from client".to_vec(), 1, 1, 0, &epoch.tx_key, now);

            if let Some(target_hex) = relay_target {
                use zmt_core::relay;
                // expect hex-encoded target public key
                let target_pk = hex::decode(target_hex).expect("invalid hex pk");
                if target_pk.len() != 32 {
                    panic!("target pk must be 32 bytes")
                }
                let mut pk32 = [0u8; 32];
                pk32.copy_from_slice(&target_pk);
                let relay = relay_addr.expect("relay address required when using --relay-target");
                // encrypt the packet first
                let enc = out;
                let rsend = relay::build_relay_send(&id, &pk32, &enc);
                sock.send_to(&rsend, relay)?;
            } else {
                sock.send_to(&out, peer)?;
            }

            loop {
                // tick for retransmissions
                let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
                let retrans = sender.tick(now, &epoch.tx_key);
                for w in retrans {
                    sock.send_to(&w, peer)?;
                }

                match sock.recv_from(&mut buf) {
                    Ok((len2, _)) => {
                        if let Ok(pkt) = Packet::decrypt(&buf[..len2], &epoch.rx_key) {
                            if pkt.flags & 0x04 != 0 {
                                if let Ok(acked) = ReceiverState::parse_ack_payload(&pkt.payload) {
                                    sender.on_ack(&acked);
                                    println!("got ACKs: {:?}", acked);
                                }
                                continue;
                            }
                            println!(
                                "received reply: {:?}",
                                String::from_utf8_lossy(&pkt.payload)
                            );
                            // send ack for the reply
                            if receiver.accept(pkt.msg_id) {
                                let ack_payload = receiver.build_ack_payload();
                                let ack_pkt = Packet {
                                    version: pkt.version,
                                    epoch: pkt.epoch,
                                    msg_id: 0,
                                    flags: 0x04,
                                    payload: ack_payload,
                                };
                                let out = ack_pkt.encrypt(&epoch.tx_key)?;
                                sock.send_to(&out, peer)?;
                            }
                            break;
                        }
                    }
                    Err(e) => {
                        if e.kind() != std::io::ErrorKind::WouldBlock
                            && e.kind() != std::io::ErrorKind::TimedOut
                        {
                            println!("recv error: {:?}", e);
                        }
                    }
                }

                if sender.unacked.is_empty() {
                    println!("all messages acked");
                    break;
                }
            }
        }
    }

    Ok(())
}
