use anyhow::Result;
use std::fs;
use std::net::UdpSocket;
use zmt_core::*;

mod admin;

fn main() -> Result<()> {
    // simple server: generate identity key if missing
    let keypath = "zmtd_identity.key";
    let idkp = if let Ok(b) = fs::read(keypath) {
        match IdentityKeypair::from_bytes(&b) {
            Ok(k) => k,
            Err(e) => {
                println!("failed to load identity key: {:?}, generating new", e);
                let k = IdentityKeypair::generate();
                fs::write(keypath, &k.to_bytes())?;
                k
            }
        }
    } else {
        let k = IdentityKeypair::generate();
        fs::write(keypath, &k.to_bytes())?;
        k
    };

    use std::sync::{mpsc, Arc};
    use std::thread;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let sock = Arc::new(UdpSocket::bind("0.0.0.0:4242")?);
    println!("ZMT daemon listening on 0.0.0.0:4242");

    // Stats shared for admin endpoint
    let stats = Arc::new(crate::admin::Stats {
        start_ts: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as u64,
        total_connections: std::sync::atomic::AtomicU64::new(0),
        messages_received: std::sync::atomic::AtomicU64::new(0),
        messages_sent: std::sync::atomic::AtomicU64::new(0),
    });
    // start admin HTTP server on 127.0.0.1:9010 by default (env ZMTD_ADMIN)
    let admin_bind = std::env::var("ZMTD_ADMIN").unwrap_or_else(|_| "127.0.0.1:9010".to_string());
    crate::admin::start_admin(&admin_bind, Arc::clone(&stats));

    // map from peer addr -> sender channel for that session
    let mut sessions: std::collections::HashMap<std::net::SocketAddr, mpsc::Sender<Vec<u8>>> =
        std::collections::HashMap::new();
    // channel to receive notifications when sessions end
    let (ended_tx, ended_rx) = mpsc::channel::<std::net::SocketAddr>();

    let mut buf = [0u8; 1500];
    loop {
        // process session cleanup messages
        while let Ok(addr) = ended_rx.try_recv() {
            sessions.remove(&addr);
            println!("session ended for {}", addr);
        }

        let (len, peer) = sock.recv_from(&mut buf)?;
        let data = buf[..len].to_vec();

        // if we already have a session for this peer, forward datagram to it
        if let Some(tx) = sessions.get(&peer) {
            let _ = tx.send(data);
            continue;
        }

        // otherwise, attempt to parse as handshake init
        if data.len() >= 2 + 32 + 32 + 64 {
            if let Ok(h) = parse_handshake_init(&data) {
                println!("got handshake init from {}", peer);
                if h.verify().is_err() {
                    println!("bad signature from init");
                    continue;
                }

                // create ephemeral for responder & send response
                let r_eph = EphemeralKeypair::generate();
                let resp = HandshakeResp::sign(&idkp, &r_eph.public, &h.initiator_ephkey);
                sock.send_to(&resp.serialize(), peer)?;

                // derive epoch (consume r_eph)
                let epoch =
                    responder_handshake(&idkp, r_eph, &h.initiator_pubkey, &h.initiator_ephkey)?;
                println!("handshake complete, epoch established for {}", peer);

                // create a per-session channel and spawn a handler
                let (tx, rx) = mpsc::channel::<Vec<u8>>();
                sessions.insert(peer, tx.clone());
                let sock_c = Arc::clone(&sock);
                let ended_tx_c = ended_tx.clone();
                let stats_c = Arc::clone(&stats);

                // bump connections counter
                stats
                    .total_connections
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);

                thread::spawn(move || {
                    // per-session handler
                    let mut sender = SenderState::new();
                    let mut receiver = ReceiverState::new(1024);
                    loop {
                        // tick sender for retransmits
                        let now = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap()
                            .as_millis() as u64;
                        let retrans = sender.tick(now, &epoch.tx_key);
                        for w in retrans {
                            let _ = sock_c.send_to(&w, peer);
                            stats_c
                                .messages_sent
                                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }

                        match rx.recv_timeout(Duration::from_millis(200)) {
                            Ok(wire) => {
                                match Packet::decrypt(&wire, &epoch.rx_key) {
                                    Ok(pkt) => {
                                        stats_c
                                            .messages_received
                                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                        if pkt.flags & 0x04 != 0 {
                                            if let Ok(acked) =
                                                ReceiverState::parse_ack_payload(&pkt.payload)
                                            {
                                                sender.on_ack(&acked);
                                                println!("received ACKs: {:?}", acked);
                                            }
                                            continue;
                                        }
                                        println!(
                                            "received from {}: {:?}",
                                            peer,
                                            String::from_utf8_lossy(&pkt.payload)
                                        );
                                        // accept and send ack
                                        if receiver.accept(pkt.msg_id) {
                                            let ack_payload = receiver.build_ack_payload();
                                            let ack_pkt = Packet {
                                                version: pkt.version,
                                                epoch: pkt.epoch,
                                                msg_id: 0,
                                                flags: 0x04,
                                                payload: ack_payload,
                                            };
                                            if let Ok(out) = ack_pkt.encrypt(&epoch.tx_key) {
                                                let _ = sock_c.send_to(&out, peer);
                                                stats_c.messages_sent.fetch_add(
                                                    1,
                                                    std::sync::atomic::Ordering::SeqCst,
                                                );
                                            }
                                        }
                                        // echo back as reliable reply
                                        let now2 = SystemTime::now()
                                            .duration_since(UNIX_EPOCH)
                                            .unwrap()
                                            .as_millis()
                                            as u64;
                                        let out = sender.send_reliable(
                                            b"pong".to_vec(),
                                            pkt.epoch,
                                            pkt.version,
                                            0,
                                            &epoch.tx_key,
                                            now2,
                                        );
                                        let _ = sock_c.send_to(&out, peer);
                                        stats_c
                                            .messages_sent
                                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                    }
                                    Err(e) => println!("decrypt failed: {:?}", e),
                                }
                            }
                            Err(mpsc::RecvTimeoutError::Timeout) => {
                                // periodic tick only
                                continue;
                            }
                            Err(mpsc::RecvTimeoutError::Disconnected) => {
                                // main thread dropped tx => end session
                                break;
                            }
                        }
                    }
                    // notify main thread to clean up
                    let _ = ended_tx_c.send(peer);
                });
            }
        }
    }
}

fn parse_handshake_init(data: &[u8]) -> Result<HandshakeInit> {
    use std::convert::TryInto;
    if data.len() < 2 + 32 + 32 + 64 {
        anyhow::bail!("short");
    }
    // assume first bytes are protocol_version (u16)
    let pv = u16::from_be_bytes(data[0..2].try_into().unwrap());
    let mut init = HandshakeInit {
        protocol_version: pv,
        initiator_pubkey: [0u8; 32],
        initiator_ephkey: [0u8; 32],
        signature: [0u8; 64],
    };
    init.initiator_pubkey.copy_from_slice(&data[2..34]);
    init.initiator_ephkey.copy_from_slice(&data[34..66]);
    init.signature.copy_from_slice(&data[66..130]);
    Ok(init)
}
