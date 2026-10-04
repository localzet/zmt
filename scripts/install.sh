#!/usr/bin/env bash
set -euo pipefail

# Build and install zmtd and zmt-cli to /usr/local/bin (Linux)
cargo build --release --manifest-path crates/zmtd/Cargo.toml
cargo build --release --manifest-path crates/zmt-cli/Cargo.toml

sudo install -m 0755 target/release/zmtd /usr/local/bin/zmtd
sudo install -m 0755 target/release/zmt-cli /usr/local/bin/zmt-cli

echo "Installed zmtd and zmt-cli to /usr/local/bin"