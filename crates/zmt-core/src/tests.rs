// SPDX-FileCopyrightText: 2026 Ivan Zorin <creator@localzet.com> (Localzet contributions)
// SPDX-License-Identifier: AGPL-3.0
#[cfg(test)]
mod tests {
    use super::super::*;

    #[test]
    fn handshake_and_packet_roundtrip() {
        // generate identity keys
        let a = IdentityKeypair::generate();
        let b = IdentityKeypair::generate();

        // ephemeral
        let a_eph = EphemeralKeypair::generate();
        let b_eph = EphemeralKeypair::generate();
        let a_eph_pub = a_eph.public;
        let b_eph_pub = b_eph.public;

        // initiator signs
        let init = HandshakeInit::sign(&a, &a_eph_pub);
        assert!(init.verify().is_ok());

        let resp = HandshakeResp::sign(&b, &b_eph_pub, &a_eph_pub);
        assert!(resp.verify(&a_eph_pub).is_ok());

        // derive epoch keys
        let b_pk = b.public().to_bytes();
        let a_pk = a.public().to_bytes();
        let ek_a = initiator_handshake(&a, a_eph, &b_pk, &b_eph_pub).unwrap();
        let ek_b = responder_handshake(&b, b_eph, &a_pk, &a_eph_pub).unwrap();

        // tx/rx should be symmetric
        assert_eq!(ek_a.tx_key, ek_b.rx_key);
        assert_eq!(ek_a.rx_key, ek_b.tx_key);

        // packet encrypt/decrypt
        let packet = Packet {
            version: 1,
            epoch: 1,
            msg_id: 42,
            flags: 0x01,
            payload: b"hello zmt".to_vec(),
        };
        let wire = packet.encrypt(&ek_a.tx_key).unwrap();
        let recv = Packet::decrypt(&wire, &ek_b.rx_key).unwrap();
        assert_eq!(recv.payload, b"hello zmt".to_vec());
    }
    #[test]
    fn rejects_invalid_peer_key_without_panicking() {
        let ephemeral = EphemeralKeypair::generate();
        assert!(x25519_shared(ephemeral.secret, &[0u8; 32]).is_err());
    }

    #[test]
    fn rejects_unsupported_handshake_version() {
        let identity = IdentityKeypair::generate();
        let ephemeral = EphemeralKeypair::generate();
        let mut init = HandshakeInit::sign(&identity, &ephemeral.public);
        init.protocol_version = 0;
        assert!(init.verify().is_err());
    }

    #[test]
    fn rejects_modified_ciphertext_and_wrong_key() {
        let packet = Packet {
            version: 1,
            epoch: 1,
            msg_id: 2,
            flags: 0,
            payload: b"message".to_vec(),
        };
        let mut wire = packet.encrypt(&[1u8; 32]).unwrap();
        assert!(Packet::decrypt(&wire, &[2u8; 32]).is_err());
        let last = wire.len() - 1;
        wire[last] ^= 1;
        assert!(Packet::decrypt(&wire, &[1u8; 32]).is_err());
    }

    #[test]
    fn rejects_replays_after_history_eviction() {
        let mut receiver = ReceiverState::new(3);
        for id in [1, 2, 3, 5] {
            assert!(receiver.accept(id));
        }
        assert!(!receiver.accept(1));
        assert!(!receiver.accept(5));
        assert!(receiver.accept(4));
        assert!(!receiver.accept(4));
        assert!(!ReceiverState::new(0).accept(1));
    }

    #[test]
    fn validates_identity_serialization_and_key_consistency() {
        let identity = IdentityKeypair::generate();
        let bytes = identity.to_bytes();
        let restored = IdentityKeypair::from_bytes(&bytes).unwrap();
        assert_eq!(identity.public(), restored.public());
        let signature = identity.sign(b"identity-test");
        assert!(IdentityKeypair::verify(&restored.public(), b"identity-test", &signature).is_ok());
        assert!(IdentityKeypair::verify(&restored.public(), b"modified", &signature).is_err());
        assert!(IdentityKeypair::from_bytes(&bytes[..32]).is_err());
        let mut inconsistent = bytes;
        inconsistent[32..].copy_from_slice(&IdentityKeypair::generate().public().to_bytes());
        assert!(IdentityKeypair::from_bytes(&inconsistent).is_err());
    }
}
