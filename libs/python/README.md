Python binding skeleton

- Use `pyo3` + `maturin` to expose `zmt-core` as a native Python extension.
- Provide `connect()`, `send()`, `recv()`, `generate_identity()` helpers.

Packaging:
- Use `maturin build` to produce wheels for publish to PyPI.
