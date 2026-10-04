FROM rust:1.98.1-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e AS builder
WORKDIR /usr/src/zmtd
COPY . .
WORKDIR /usr/src/zmtd/crates/zmtd
RUN cargo build --locked --release -p zmtd

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /usr/src/zmtd/target/release/zmtd /usr/local/bin/zmtd
EXPOSE 4242 9010
ENTRYPOINT ["/usr/local/bin/zmtd"]
