# Causeway operator daemon — multi-stage build.
#
# The build stage compiles the operator binary against the standalone
# crate (workspace-excluded due to anchor's zeroize transitive pin).
# The runtime stage is a slim Debian image with the binary + libpq for
# Postgres + the protobuf descriptor for tonic.

# ---- build stage --------------------------------------------------------
FROM rust:1.91-slim-bookworm AS build

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        pkg-config \
        libssl-dev \
        protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Bring in the workspace toolchain pin and the operator + dependencies.
COPY rust-toolchain.toml ./
COPY operator/ operator/
COPY crypto/frost-btc/ crypto/frost-btc/
COPY crypto/reddsa-causeway/ crypto/reddsa-causeway/

# Cargo workspace metadata is required for path-deps to resolve;
# we don't use the root workspace because operator is intentionally
# excluded. Compile straight from the standalone crate.
WORKDIR /build/operator
RUN cargo build --release --bin causeway-operator

# ---- runtime stage ------------------------------------------------------
FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        libssl3 \
        libpq5 \
    && rm -rf /var/lib/apt/lists/*

# Non-root execution. Identity-key material lives at /var/causeway/identity
# (mounted as a Docker secret in production).
RUN useradd --system --uid 10001 --create-home --home-dir /var/causeway causeway
USER causeway
WORKDIR /var/causeway

COPY --from=build /build/operator/target/release/causeway-operator /usr/local/bin/causeway-operator

# Default gRPC port — overridden per-operator in compose.
EXPOSE 50051

# Required env: CAUSEWAY_OPERATOR_DB_URL points at the operator's
# Postgres instance. RUST_LOG defaults to `info`.
ENV RUST_LOG=info

ENTRYPOINT ["/usr/local/bin/causeway-operator"]
