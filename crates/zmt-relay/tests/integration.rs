// SPDX-FileCopyrightText: 2026 Ivan Zorin <creator@localzet.com> (Localzet contributions)
// SPDX-License-Identifier: AGPL-3.0
use ed25519_dalek::{Signature, Signer, SigningKey};
use sha2::Digest;
use std::net::UdpSocket;
use std::sync::mpsc::channel;
use std::thread;
use std::time::Duration;

fn build_register_req(pk: &[u8; 32]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&[0x5A, 0x52]);
    v.push(0x01u8);
    v.extend_from_slice(pk);
    v
}

fn build_register_confirm(pk: &[u8; 32], sig: &Signature) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&[0x5A, 0x52]);
    v.push(0x03u8);
    v.extend_from_slice(pk);
    v.extend_from_slice(&sig.to_bytes());
    v
}

fn build_relay_send(target_pk: &[u8; 32], packet: &[u8], sig: &Signature) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&[0x5A, 0x52]);
    v.push(0x04u8);
    v.extend_from_slice(target_pk);
    v.extend_from_slice(&(packet.len() as u16).to_be_bytes());
    v.extend_from_slice(packet);
    v.extend_from_slice(&sig.to_bytes());
    v
}

#[test]
fn test_registration_and_relay() {
    // start relay on localhost:4243 in a thread
    let (tx, rx) = channel();
    let handle = thread::spawn(move || {
        let _ = zmt_relay::run_relay("127.0.0.1:4243", Some(&rx));
    });
    // give relay a moment
    thread::sleep(Duration::from_millis(200));

    let sock_a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sock_b = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock_a.connect("127.0.0.1:4243").unwrap();
    sock_b.connect("127.0.0.1:4243").unwrap();

    // deterministic test keys
    let seed_a = [1u8; 32];
    let seed_b = [2u8; 32];
    let kp_a = SigningKey::from_bytes(&seed_a);
    let kp_b = SigningKey::from_bytes(&seed_b);
    let pk_a = kp_a.verifying_key().to_bytes();
    let pk_b = kp_b.verifying_key().to_bytes();

    // A -> register req
    let req = build_register_req(&pk_a);
    sock_a.send(&req).unwrap();
    // A receives challenge
    let mut buf = [0u8; 200];
    let n = sock_a.recv(&mut buf).unwrap();
    assert!(n >= 11);
    assert_eq!(&buf[0..2], &[0x5A, 0x52]);
    assert_eq!(buf[2], 0x02);
    let nonce = u64::from_be_bytes(buf[3..11].try_into().unwrap());
    // sign nonce||pk
    let mut m = Vec::new();
    m.extend_from_slice(&nonce.to_be_bytes());
    m.extend_from_slice(&pk_a);
    let sig = kp_a.sign(&m);
    let conf = build_register_confirm(&pk_a, &sig);
    sock_a.send(&conf).unwrap();

    // B register
    let reqb = build_register_req(&pk_b);
    sock_b.send(&reqb).unwrap();
    let nb = sock_b.recv(&mut buf).unwrap();
    assert_eq!(buf[2], 0x02);
    let nonceb = u64::from_be_bytes(buf[3..11].try_into().unwrap());
    let mut mb = Vec::new();
    mb.extend_from_slice(&nonceb.to_be_bytes());
    mb.extend_from_slice(&pk_b);
    let sigb = kp_b.sign(&mb);
    let confb = build_register_confirm(&pk_b, &sigb);
    sock_b.send(&confb).unwrap();

    // A send relay_send targeting B with a payload
    let payload = b"hello through relay";
    // compute signature over b"relay_send" || sha256(payload) || target
    use sha2::Sha256;
    let mut h = Sha256::new();
    h.update(payload);
    let hash = h.finalize();
    let mut mac = Vec::new();
    mac.extend_from_slice(b"relay_send");
    mac.extend_from_slice(&hash);
    mac.extend_from_slice(&pk_b);
    let sig2 = kp_a.sign(&mac);
    let pkt = build_relay_send(&pk_b, payload, &sig2);
    sock_a.send(&pkt).unwrap();

    // B should receive payload from relay (note: relay forwards raw packet bytes)
    drop(sock_b); // close client B's relay-facing socket and open a real listener for replies
    let listener_b = UdpSocket::bind("127.0.0.1:0").unwrap();
    listener_b
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    // Wait for relay to have forwarded; in our relay, it sends to the registered peer addr which was sock_b's ephemeral addr.
    // But since we connected sock_b earlier, it had a local port; however after dropping and opening new listener we won't receive.
    // Simpler: instead, before dropping, let's create a non-connected socket and recv_from from it.

    // For reliability of test, rebind and re-register properly: we'll create sock_b2 and register it again
    let sock_b2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock_b2.connect("127.0.0.1:4243").unwrap();
    // register
    let reqb2 = build_register_req(&pk_b);
    sock_b2.send(&reqb2).unwrap();
    let n2 = sock_b2.recv(&mut buf).unwrap();
    let nonceb2 = u64::from_be_bytes(buf[3..11].try_into().unwrap());
    let mut mb2 = Vec::new();
    mb2.extend_from_slice(&nonceb2.to_be_bytes());
    mb2.extend_from_slice(&pk_b);
    let sigb2 = kp_b.sign(&mb2);
    let confb2 = build_register_confirm(&pk_b, &sigb2);
    sock_b2.send(&confb2).unwrap();

    // A send again
    sock_a.send(&pkt).unwrap();

    // Now sock_b2 should receive raw payload via recv (but since sock_b2 is connected to relay, bytes will come from relay address; use peek and recv)
    let mut buf2 = [0u8; 1500];
    sock_b2
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let n = sock_b2.recv(&mut buf2).unwrap();
    assert_eq!(&buf2[0..payload.len()], payload);

    // stop relay
    tx.send(()).unwrap();
    handle.join().unwrap();
}
