FROM rust:1-slim-bookworm AS builder

# Build dependencies for the vendored OpenSSL (needs perl + make)
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       perl make \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY Cargo.toml Cargo.lock* ./
COPY src/ src/

RUN cargo build --release
