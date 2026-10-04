ZMT bindings roadmap

Goal: provide idiomatic client libraries for Python and TypeScript.

Options:

- Python
  - Approach A (recommended): use `pyo3` to expose `zmt-core` functions (handshake, send/recv) as native Python module. Advantages: native performance, easy packaging via maturin.
  - Approach B: separate Python process talking to `zmtd` via local socket (simple, less performant).

- TypeScript / Node
  - Approach A (recommended): expose `zmt-core` via WASM (wasm-bindgen) or via `node-ffi` native addon.
  - Approach B: use a small local daemon (like `zmtd`) and talk via JSON over a local socket.

Priorities for initial libs:
1. Minimal Python wrapper (pyo3) exposing connect(), send(), recv() and key management.
2. Minimal Node example using wasm to perform handshake + packet encrypt/decrypt.

Security note: bindings MUST use constant-time primitives and not re-implement crypto.

Relay helpers

- `zmt-core` exposes simple helpers for interacting with the `zmt-relay` protocol:
  - `relay::build_register_req(pk: &[u8;32]) -> Vec<u8>`
  - `relay::build_register_confirm(identity: &IdentityKeypair, nonce: u64) -> Vec<u8>`
  - `relay::build_relay_send(identity: &IdentityKeypair, target: &[u8;32], packet: &[u8]) -> Vec<u8>`

Bindings should expose these helpers so higher-level clients can register and send via relays without re-implementing signing/packet format details.

