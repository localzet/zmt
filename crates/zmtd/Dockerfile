FROM --platform=$BUILDPLATFORM rust:1.70 as builder
WORKDIR /usr/src/zmtd
COPY . .
WORKDIR /usr/src/zmtd/crates/zmtd
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /usr/src/zmtd/target/release/zmtd /usr/local/bin/zmtd
EXPOSE 4242 9010
ENTRYPOINT ["/usr/local/bin/zmtd"]
