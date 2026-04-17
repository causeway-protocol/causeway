# Causeway on-chain programs — anchor build container.
#
# Produces the BPF `.so` artefacts for `causeway` and `tenant_demo`
# that the deployer step in compose loads into solana-test-validator.
#
# This image is consumed as a one-shot build step, not a long-running
# service: the compose stack mounts the produced artefacts into a
# named volume that the deployer reads.

FROM solanafoundation/solana:v2.0.18 AS build

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        pkg-config \
        libssl-dev \
        curl \
        ca-certificates \
        git \
    && rm -rf /var/lib/apt/lists/*

# Install anchor via avm.
RUN cargo install --git https://github.com/coral-xyz/anchor avm --locked --force \
    && avm install 0.30.1 \
    && avm use 0.30.1

WORKDIR /build

COPY rust-toolchain.toml ./
COPY Cargo.toml ./
COPY Anchor.toml ./
COPY programs/ programs/

# Anchor build emits target/deploy/*.so + IDLs.
RUN anchor build

# ---- runtime artefact stage --------------------------------------------
# A scratch-style image that just carries the .so files. Compose's
# deployer step copies them out of this image into a named volume.
FROM busybox:stable AS artefacts

COPY --from=build /build/target/deploy/causeway.so /artefacts/causeway.so
COPY --from=build /build/target/deploy/tenant_demo.so /artefacts/tenant_demo.so
COPY --from=build /build/target/idl/causeway.json /artefacts/causeway.json
COPY --from=build /build/target/idl/tenant_demo.json /artefacts/tenant_demo.json

CMD ["sh", "-c", "ls -la /artefacts && tail -f /dev/null"]
