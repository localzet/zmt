ZMT v1.0.0 Release Notes

What's included:
- `zmt-core` v1.0.0: reference implementation of ZMT protocol (handshake, AEAD, epoch keys, message packet format, replay protection)
- `zmtd` v1.0.0: user-space daemon implementing handshake and reliable message demo (ACKs/retransmit)
- `zmt-cli` v1.0.0: simple client to demonstrate handshake and reliable message
- Unit tests and basic integration tests in `zmt-core`
- CI workflow (build/test/clippy)

How to build:
- Install Rust toolchain
- cargo build --workspace

Run server (Linux/Windows):
- cargo run -p zmtd

Run client:
- cargo run -p zmt-cli -- <server-ip:port>

Notes / Next steps:
- Add TURN/relay for NAT fallback (implemented experimental `zmt-relay` crate)
- Improve CC (RTT estimator, selective ACKs, congestion algorithms)
- Provide language bindings (Python, TypeScript) - planned
