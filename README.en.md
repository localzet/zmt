# ZMT — Zero-trust Message Transport

Experimental Rust message transport: `zmt-core` implements handshake, KDF, AEAD, packets and a replay/reliability window; `zmtd`, `zmt-cli` and `zmt-relay` are demonstrations. The project is not a production-ready alternative to QUIC or a reviewed secure channel.

```bash
cargo test --workspace --locked
cargo build --workspace --locked
cargo run -p zmtd
cargo run -p zmt-cli -- 127.0.0.1:4242
curl http://127.0.0.1:9010/status
```

Linux workspace builds require OpenSSL development headers and pkg-config for the CLI's HTTP client. Rust 1.98.1 was tested. Administrative HTTP binds to loopback by default; it has no authentication. Keep it local.

The handshake checks the signature against the key supplied by the peer; application trust/pinning is missing. Epoch/message counter uniqueness, restart recovery, rekeying and relay resource bounds require design work. Invalid X25519 peer keys now return an error rather than panic. Unsupported protocol versions are rejected and evicted old message IDs remain rejected by the replay window. `x25519_shared` now returns `Result<[u8; 32]>`; callers must handle errors.

CI tests Rust; Clippy warnings remain visible. Docker publishing is manual with an explicit publish input and commit-tagged output, preceded by tests. No image is published by a main-branch push. Python/TypeScript directories are unfinished binding sketches, not usable SDKs; npm publishing was removed until implementation and tests exist.

[Primary Russian documentation](README.md) · [Design and next work](docs/DESIGN.ru.md) · [AGPL-3.0](LICENSE).

Crypto dependencies now use `ed25519-dalek 2.2` and `ring 0.17.14`; unused direct legacy curve25519 dependency was removed. Ed25519 verification is strict. Identity serialization remains seed + public key (64 bytes), with consistency validation. Breaking Rust API: `IdentityKeypair.keypair` is a `SigningKey`; `public()` returns `VerifyingKey`.

## Attribution

Maintainer of Localzet contributions: **Ivan Zorin (localzet)** — <creator@localzet.com> · https://www.localzet.com. Copyright © 2026 Localzet Group. Original authorship and third-party licenses remain applicable. See [AUTHORS](.github/AUTHORS.md).
