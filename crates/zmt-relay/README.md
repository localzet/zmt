ZMT Relay (TURN-like)

This crate implements a minimal authenticated UDP relay for ZMT clients.

Usage

- Run the relay:

  cargo run -p zmt-relay --release -- 0.0.0.0:4243

- Registration flow (UDP messages):
  1. Client -> Relay: [MAGIC(2) | TYPE_REGISTER_REQ(1) | public_key(32)]
  2. Relay -> Client: [MAGIC | TYPE_REGISTER_CHALLENGE(2) | nonce(8)]
  3. Client -> Relay: [MAGIC | TYPE_REGISTER_CONFIRM(3) | public_key(32) | signature(64)]
     where signature = ed25519_sign(nonce || public_key)

- Sending via relay:
  Client -> Relay: [MAGIC | TYPE_RELAY_SEND(4) | target_pk(32) | plen(2) | packet | signature(64)]
  where signature = ed25519_sign(b"relay_send" || sha256(packet) || target_pk)

Notes

- The relay verifies that the sender has previously registered and that the signature matches.
- The relay stores a mapping from public key -> source UDP addr for the lifetime of the registration (default 5 minutes inactivity timeout).
- This implementation is intentionally minimal and suitable for a proof-of-concept. Production relays should add ACLs, rate limits, quotas, and stronger authentication/authorization.

Testing

- An integration test is included in `tests/integration.rs` that exercises registration and relaying between two local sockets.

License: AGPL-3.0
