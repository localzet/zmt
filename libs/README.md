# ZMT Reference Libraries

This folder contains reference library skeletons for language bindings to `zmt-core`.

- `libs/python` — pyo3-based Python bindings (maturin build). Exposes connect/send/recv and key management.
- `libs/ts` — TypeScript/Node reference package. Prefer WASM + wasm-bindgen or a small native addon. Includes CI publish workflow skeleton.

See `docs/BINDINGS.md` for more details and recommended approaches.