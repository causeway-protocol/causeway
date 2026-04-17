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
make check       # type-check across all crates
make test        # run all unit + integration tests
make build       # full anchor BPF build (requires solana CLI)
```

## Local stack (Docker)

The compose stack brings up everything you need to run the full demo
on a single laptop: Postgres + solana-test-validator + bitcoind on
testnet4 + 7 operator daemons + 2 coordinator daemons.

```sh
make docker-build   # build operator/coordinator/anchor images
make docker-up      # start postgres, validator, bitcoind, all daemons
make docker-logs    # tail operator + coordinator logs
make docker-down    # tear it all down (drops volumes)
```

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
