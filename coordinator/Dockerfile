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
COPY operator/ operator/
COPY crypto/frost-btc/ crypto/frost-btc/
COPY crypto/reddsa-causeway/ crypto/reddsa-causeway/
# build.rs references ../cli/proto/lwd/*.proto for the lightwalletd
# client codegen — coordinator subscribes to compact blocks via lwd.
COPY cli/proto/ cli/proto/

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

# Sapling MPC ceremony parameters. Required for Groth16 spend + output
# proofs. Bundled into the runtime image so coordinator boot doesn't
# need to fetch them. Volume mount overrides if the operator wants to
# pin specific param hashes.
COPY docker/sapling-params/ /var/causeway/sapling-params/
ENV CAUSEWAY_SAPLING_SPEND_PARAMS=/var/causeway/sapling-params/sapling-spend.params
ENV CAUSEWAY_SAPLING_OUTPUT_PARAMS=/var/causeway/sapling-params/sapling-output.params

# Coordinator exposes a single control-plane gRPC port (50090 by
# default; 50091 for the second instance) where the CLI submits
# `RunSigningRound` requests. Operator endpoints + program ID come
# from the compose env.
EXPOSE 50090
ENV RUST_LOG=info

ENTRYPOINT ["/usr/local/bin/causeway-coordinator"]
