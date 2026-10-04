TypeScript binding skeleton

- Option A: Build `zmt-core` as WASM via `wasm-pack` and provide a small JS wrapper.
- Option B: Provide a thin wrapper that shells out to `zmtd` or uses native Node FFI.

CI: see `.github/workflows/npm-publish.yml` which will build/publish on release.
