# ZMT — Zero-trust Message Transport

Reference implementation in Rust. This repo contains:

- `crates/zmt-core` — core library implementing handshake, KDF, AEAD, packet format, replay and basic reliability.
- `crates/zmtd` — user-space daemon (server) demo.
- `crates/zmt-cli` — simple client demo.
- `crates/zmt-relay` — experimental TURN-like relay for NAT fallback and peer-to-peer reachability.

Quick start:

1. Build: `cargo build --workspace`
2. Run server: `cargo run -p zmtd`
3. Run client: `cargo run -p zmt-cli -- 127.0.0.1:4242`

Admin API:
- `zmtd` exposes a simple admin HTTP endpoint (JSON status) on `127.0.0.1:9010` by default. Configure via `ZMTD_ADMIN` env var (`ZMTD_ADMIN=0.0.0.0:9010`).
- Example: `curl http://127.0.0.1:9010/status`

Install scripts:
- `scripts/install.sh` (Linux), `scripts/install.ps1` (Windows) — build & copy binaries into system path.

CI / Publishing:
- Docker build + GHCR publish workflow: `.github/workflows/ghcr.yml` (push to `main` publishes `ghcr.io/<owner>/zmt/zmtd:latest`).
- NPM publish workflow for TS: `.github/workflows/npm-publish.yml` (publishes on GitHub Release; uses `NPM_TOKEN`).

See `libs/` for Python/TS reference skeletons and `docs/BINDINGS.md` for binding recommendations.

CLI relay options

- `cargo run -p zmt-cli -- <server:port>` — normal direct mode
- `cargo run -p zmt-cli -- <server:port> --relay <relay:port>` — register with relay
- `cargo run -p zmt-cli -- <server:port> --relay <relay:port> --relay-target <hexpk>` — send encrypted packet via relay to given hex-encoded target public key
