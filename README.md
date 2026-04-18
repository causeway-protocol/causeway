# Causeway

Programmable threshold signing for cross-chain assets, settled on Solana.

> **Status:** pre-alpha. Implementing M1.0 — BTC FROST-Taproot signing
> against Bitcoin Testnet4 with a 5-of-7 operator threshold.
> The protocol specification (`docs/causeway-protocol-v2.md`, gitignored)
> is the source of truth.

## Workspace layout

```
programs/causeway/        on-chain Anchor program — 9 instructions, 9 invariants
programs/tenant-demo/     reference tenant demonstrating PDA-authorised CPI
crypto/frost-btc/         FROST-secp256k1-Taproot DKG + sign + tweak
operator/                 operator daemon — round runner, transcript DB, attestation
coordinator/              coordinator daemon — subset selection, dispatch, publish
sdks/causeway-derive-rs/  off-chain address derivation (pure Rust, no Solana deps)
docker/                   compose-stack init scripts (postgres dbs, program deploy)
```

## Local build (no Docker)

```sh
make check            # type-check across all crates
make test             # run all unit + integration tests
make build-programs   # produce target/deploy/{causeway,tenant_demo}.so
```

`make build-programs` requires the Solana CLI and Anchor 0.30.1 on
your `PATH`. Install via:

```sh
sh -c "$(curl -sSfL https://release.anza.xyz/v2.0.18/install)"
cargo install --git https://github.com/coral-xyz/anchor --tag v0.30.1 avm --locked --force
avm install 0.30.1 && avm use 0.30.1
```

## Local stack (Docker)

The compose stack brings up everything you need to run the full demo
on a single laptop: Postgres + solana-test-validator + bitcoind on
testnet4 + 7 operator daemons + 2 coordinator daemons.

```sh
make build-programs   # produce BPF .so files on the host (one time)
make docker-build     # build operator + coordinator images
make docker-up        # start postgres, validator, bitcoind, all daemons
make docker-logs      # tail operator + coordinator logs
make docker-down      # tear it all down (drops volumes)
```

The on-chain programs are built on the host rather than inside Docker.
Anchor 0.30.1's transitive dependency tree is fragile under Apple
Silicon Rosetta emulation; the host anchor toolchain is the standard
workflow and is reliable.

The first `docker-up` syncs `bitcoind` against testnet4, which takes
~5–10 minutes. Subsequent `up` invocations reuse the synced data via
the `bitcoin-data` volume.

## Threshold parameters

M1 is locked at **5-of-7**. See `programs/causeway/src/lib.rs`
(`M1_K_SIG`, `M1_N_OP`). M5+ relaxes this; the freeze is the spec's
choice for the demo cycle to keep the test matrix tractable.

## Network

* **Bitcoin:** Testnet4 (BIP-94). Address HRP `tb`. Faucets:
  [mempool.space testnet4 faucet], [getblock testnet4 faucet].
* **Solana:** local `solana-test-validator` inside the compose stack.
  All program deploys are reset on every `docker-up`.

## End-to-end demo

The `causeway-demo` CLI drives the running stack from your shell.
With the compose stack up:

```sh
# 1. Verify the local validator deployed the programs.
cargo run --bin causeway-demo -- init-protocol

# 2. Run the 5-of-7 FROST DKG ceremony locally.
cargo run --bin causeway-demo -- dkg

# 3. Initialise epoch-1 vault using the DKG verifying key.
cargo run --bin causeway-demo -- init-vault --epoch 1

# 4. Print the testnet4 P2TR address derived for path "alice".
cargo run --bin causeway-demo -- derive-address --path alice
# => tb1p…

# 5. Send some testnet4 BTC to that address from your wallet,
#    then poll for the UTXO to confirm.
cargo run --bin causeway-demo -- fund-status --path alice

# 6. Sign + broadcast a send. (Requires the coordinator stack
#    to be up; the CLI plans the transfer and hands off to the
#    coordinator's complete_signing flow.)
cargo run --bin causeway-demo -- send <DESTINATION> --amount-sats 50000

# 7. Watch SigningRequest lifecycle events from the program.
cargo run --bin causeway-demo -- watch
```
