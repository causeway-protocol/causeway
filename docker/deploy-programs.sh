#!/usr/bin/env sh
# Load Causeway BPF artefacts into the running solana-test-validator
# and initialise the on-chain ProtocolConfig PDA.
#
# Runs as a one-shot container (`restart: no` in compose). Reads the
# pre-built `.so` files from /artefacts/, deploys both programs, and
# pins their program IDs to match the keypairs that were committed
# alongside the source code.

set -eu

RPC_URL="${SOLANA_RPC_URL:-http://solana-validator:8899}"
KEYPAIR_DIR="/var/causeway/keypairs"
mkdir -p "${KEYPAIR_DIR}"

# Check that host built the BPF artefacts. The host build is the
# standard anchor workflow on Apple Silicon — see `make build-programs`.
for f in /artefacts/causeway.so /artefacts/tenant_demo.so \
         /artefacts/causeway-keypair.json /artefacts/tenant_demo-keypair.json; do
    if [ ! -f "${f}" ]; then
        echo "ERROR: missing artefact ${f}" >&2
        echo "Run \`make build-programs\` on the host before \`make docker-up\`." >&2
        exit 1
    fi
done

echo "Waiting for validator at ${RPC_URL} to accept getHealth..."
i=0
while true; do
    if solana --url "${RPC_URL}" cluster-version >/dev/null 2>&1; then
        break
    fi
    i=$((i + 1))
    if [ "${i}" -gt 30 ]; then
        echo "validator did not become ready in 60s; giving up" >&2
        exit 1
    fi
    sleep 2
done
echo "Validator is up."

# Generate a payer keypair and airdrop SOL.
if [ ! -f "${KEYPAIR_DIR}/payer.json" ]; then
    solana-keygen new --no-bip39-passphrase --silent --outfile "${KEYPAIR_DIR}/payer.json"
fi
solana --url "${RPC_URL}" --keypair "${KEYPAIR_DIR}/payer.json" airdrop 100
echo "Payer balance: $(solana --url "${RPC_URL}" --keypair "${KEYPAIR_DIR}/payer.json" balance)"

# Deploy the Causeway program.
solana --url "${RPC_URL}" --keypair "${KEYPAIR_DIR}/payer.json" \
    program deploy /artefacts/causeway.so \
    --program-id /artefacts/causeway-keypair.json
echo "Causeway program deployed."

# Deploy the tenant-demo program.
solana --url "${RPC_URL}" --keypair "${KEYPAIR_DIR}/payer.json" \
    program deploy /artefacts/tenant_demo.so \
    --program-id /artefacts/tenant_demo-keypair.json
echo "Tenant-demo program deployed."

echo "Programs deployed. Initialise ProtocolConfig with:"
echo "  cargo run -p causeway-demo init-protocol"
