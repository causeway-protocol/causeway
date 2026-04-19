# Causeway coordinator daemon — multi-stage build.

# ---- build stage --------------------------------------------------------
FROM rust:1.91-slim-bookworm AS build

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        pkg-config \
        libssl-dev \
        protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

COPY rust-toolchain.toml ./
COPY coordinator/ coordinator/
COPY crypto/frost-btc/ crypto/frost-btc/

WORKDIR /build/coordinator
RUN cargo build --release --bin causeway-coordinator

# ---- runtime stage ------------------------------------------------------
FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        libssl3 \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --system --uid 10002 --create-home --home-dir /var/causeway causeway
USER causeway
WORKDIR /var/causeway

COPY --from=build /build/coordinator/target/release/causeway-coordinator /usr/local/bin/causeway-coordinator

# Coordinator exposes a single control-plane gRPC port (50090 by
# default; 50091 for the second instance) where the CLI submits
# `RunSigningRound` requests. Operator endpoints + program ID come
# from the compose env.
EXPOSE 50090
ENV RUST_LOG=info

ENTRYPOINT ["/usr/local/bin/causeway-coordinator"]
