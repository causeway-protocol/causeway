<div align="center">

# Causeway

**Threshold custody for Solana, signing real transactions on every other chain.**

[![Website](https://img.shields.io/badge/website-causeway.sh-purple)](https://causeway.sh)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)
[![status](https://img.shields.io/badge/status-alpha-orange.svg)](#status)

</div>

---

Causeway is a Solana program plus a 5-of-7 operator quorum. A tenant
program asks for a sighash to be signed; the operator quorum runs a
threshold round; the result is a valid signature on the destination
chain — Bitcoin, an EVM chain (ETH / Base / Sepolia / anvil), Zcash
transparent, or Zcash Sapling shielded.

No per-asset wallet keys exist anywhere. The address on each chain
is derived from a single threshold pubkey plus a tenant-defined path,
so vaults are per-user, per-tenant, and unforgeable by the coordinator
alone. Operators each hold one share; no single operator can sign.

## Table of contents

- [What Causeway does](#what-causeway-does)
- [Architecture](#architecture)
- [Supported chains](#supported-chains)
- [Repository layout](#repository-layout)
- [Build from source](#build-from-source)
- [Run the full stack locally](#run-the-full-stack-locally)
- [End-to-end demo](#end-to-end-demo)
- [Integrating Causeway from your dApp](#integrating-causeway-from-your-dapp)
- [SDKs](#sdks)
- [Threshold parameters](#threshold-parameters)
- [On-chain audit trail](#on-chain-audit-trail)
- [Status](#status)
- [License](#license)

## What Causeway does

A normal Solana program owns SOL and SPL tokens. Causeway owns a
*threshold pubkey* — a public key whose private key doesn't exist in
one place. To produce a signature, a quorum of operators each
contribute a partial signature, and their outputs aggregate into a
single valid signature on the target chain.

A "vault" on Causeway is one threshold pubkey, one asset, one epoch.
A "tenant" is a Solana program that has the right to ask Causeway to
sign things. Tenants enforce their own application-level rules
(KYC, spending limits, multi-sig, user authentication) and then CPI
into Causeway to actually produce the signature.

The address a user funds on Bitcoin / Ethereum / Zcash is derived
deterministically from `(threshold pubkey, tenant program id,
derivation path)`. Every dApp can compute the same address off-chain
before any signing ever happens.

## Architecture

```
┌─────────────────┐     CPI     ┌──────────────────┐    gRPC    ┌─────────────────┐
│ Tenant program  │ ─────────▶  │ Causeway program │ ─────────▶ │  Coordinator(s) │
│ (yours, Anchor) │             │     (Anchor)     │            │   (stateless)   │
└─────────────────┘             └──────────────────┘            └────────┬────────┘
                                        │                                │
                                        ▼                                ▼
                                Audit trail on               5 of 7 Operators
                                Solana for every              (each holds 1
                                signature request               FROST/ECDSA
                                                               share, signs
                                                               independently)
```

- **On-chain Causeway program** — authoritative state for vault
  registration, rotation, signing-request validation, and completion.
  Every signature lifecycle event lives on Solana.
- **Coordinator(s)** — stateless orchestrators. Fan out signing
  requests to operators, gather partial signatures, aggregate, and
  expose a gRPC + gRPC-Web API to dApps. You can run multiple
  coordinators for redundancy; they hold no key material.
- **Operators** — independent processes that each hold exactly one
  FROST / cait-sith share. Operators authenticate each request
  against the on-chain `SigningRequest` PDA before signing, so a
  malicious coordinator cannot extract signatures by asking nicely.

The signing pipeline is **chain-agnostic** at the on-chain layer: a
tenant program submits a 32-byte sighash and an asset tag; Causeway
validates the request, records the lifecycle, and the coordinator
produces a signature in the format the destination chain expects.

## Supported chains

| Chain | Address scheme | Signing | Status |
|---|---|---|---|
| Bitcoin | P2TR (Taproot key-spend) | FROST-secp256k1-tr | mainnet |
| EVM (Ethereum, Base, Sepolia, anvil) | EIP-55 checksum | cait-sith threshold ECDSA | mainnet (Base), tested on Sepolia + anvil |
| Zcash transparent | t-address (Base58Check) | cait-sith threshold ECDSA over ZIP-244 v5 | mainnet |
| Zcash Sapling (shielded) | z-address (bech32) | FROST-RedJubjub spend-auth + Groth16 | mainnet |
| Zcash Orchard (shielded) | unified address | FROST-RedPallas spend-auth + Halo 2 | in progress |

For the shielded path, the coordinator owns the SNARK prover and the
spend-auth FROST round. dApps and tenant programs see a sighash and a
recipient — nothing else. The vault's `nsk` never leaves the
coordinator process.

## Repository layout

```
programs/
  causeway/           on-chain Anchor program — vault state, signing-request
                      lifecycle, rotation, pause, completion
  tenant-demo/        reference tenant program demonstrating PDA-authorised
                      CPI for each supported asset

crypto/
  frost-btc/          FROST-secp256k1-Taproot DKG + sign + tweak math
  reddsa-causeway/    FROST-RedJubjub / FROST-RedPallas helpers

operator/             operator daemon — round runner, transcript DB,
                      attestation builder, per-asset signing modules
                      (BTC FROST, EVM/ZEC-T ECDSA, Sapling, Orchard)

coordinator/          coordinator daemon — subset selection, dispatch,
                      result aggregation, gRPC + gRPC-Web service,
                      shielded Groth16/Halo 2 prover host, mempool watchers

cli/                  causeway-demo — operator-side CLI driving the
                      full lifecycle: bootstrap, DKG, vault init, send,
                      complete + broadcast, per asset

sdks/
  causeway-derive-rs/ pure-Rust off-chain address derivation (no Solana deps)

docker/               compose-stack init scripts
docker-compose.yaml   full local stack: postgres + validator + bitcoind +
                      lightwalletd + 7 operators + 2 coordinators
```

## Build from source

Requires **Rust** + **Solana CLI** + **Anchor 0.30.1** + **pnpm** (for
the TypeScript SDK workspace, optional).

```sh
# Solana CLI
sh -c "$(curl -sSfL https://release.anza.xyz/v2.0.18/install)"

# Anchor 0.30.1
cargo install --git https://github.com/coral-xyz/anchor --tag v0.30.1 avm --locked --force
avm install 0.30.1 && avm use 0.30.1

# Build everything
make check            # type-check across all crates
make test             # unit + integration tests
make build-programs   # produce target/deploy/{causeway,tenant_demo}.so
```

The on-chain programs are built on the host (not inside Docker).
Anchor 0.30.1's transitive dependency tree is brittle under Apple
Silicon Rosetta emulation; the host anchor toolchain is reliable.

## Run the full stack locally

The compose stack brings up everything on a single laptop: Postgres,
`solana-test-validator`, `bitcoind` on testnet4, `lightwalletd` for
Zcash, 7 operator daemons, and 2 coordinator daemons.

```sh
make build-programs   # one-time, on the host
make docker-build     # build operator + coordinator images
make docker-up        # start the full stack
make docker-logs      # tail operator + coordinator logs
make docker-down      # tear it all down (drops volumes)
```

The first `docker-up` syncs `bitcoind` against testnet4, which takes
~5–10 minutes. Subsequent `up` invocations reuse the synced data via
the `bitcoin-data` volume.

## End-to-end demo

With the compose stack up, the `causeway-demo` CLI drives the full
lifecycle from your shell. The example below is the BTC flow against
testnet4; analogous commands exist for ETH / ZEC-T / Sapling.

```sh
# 1. Initialise on-chain protocol config.
cargo run --bin causeway-demo -- init-protocol

# 2. Run the 5-of-7 FROST DKG ceremony locally; writes operator
#    shares + the joint public key to ./bootstrap.
cargo run --bin causeway-demo -- dkg

# 3. Initialise epoch-1 vault using the DKG verifying key.
cargo run --bin causeway-demo -- init-vault --epoch 1

# 4. Derive a per-user testnet4 P2TR address (canonical path = user pubkey).
cargo run --bin causeway-demo -- derive-address --path alice
# => tb1p…

# 5. Send testnet4 BTC to that address from your wallet, then poll.
cargo run --bin causeway-demo -- fund-status --path alice

# 6. Build, sign (via the operator quorum), and broadcast a send.
cargo run --bin causeway-demo -- send <DESTINATION> --amount-sats 50000

# 7. Watch SigningRequest lifecycle events from the program.
cargo run --bin causeway-demo -- watch
```

The CLI has analogous verbs for the other assets: `eth-tx`,
`initiate-eth-send`, `complete-eth`, `broadcast-eth`,
`initiate-sapling-send`, `complete-and-broadcast-sapling`, etc. Run
`cargo run --bin causeway-demo -- --help` for the full list.

## Integrating Causeway from your dApp

A typical integration has three pieces:

1. **A tenant Solana program.** Anchor program that enforces your
   application logic (who can spend, how much, under what conditions),
   then CPIs into Causeway's `request_signing`. Build against the
   public Rust SDK at <https://github.com/causeway-protocol/sdk-rs>:

   ```toml
   [dependencies]
   causeway-cpi   = "0.1.0-alpha"
   causeway-types = "0.1.0-alpha"
   ```

2. **An off-chain dApp.** Compute vault addresses, watch on-chain
   `SigningRequest` lifecycle, drive the coordinator via gRPC-Web.
   Use the public TypeScript SDK at
   <https://github.com/causeway-protocol/sdk-ts>:

   ```bash
   pnpm add @causeway-sh/core @causeway-sh/evm   # or btc / zec / sapling
   ```

3. **A coordinator endpoint.** Either run your own coordinator
   pointed at your tenant program, or use a hosted coordinator.

## SDKs

The SDKs are public and live in separate repos:

| Language | Repository | Registry |
|---|---|---|
| TypeScript | [causeway-protocol/sdk-ts](https://github.com/causeway-protocol/sdk-ts) | [`@causeway-sh/*`](https://www.npmjs.com/search?q=%40causeway-sh) on npm |
| Rust | [causeway-protocol/sdk-rs](https://github.com/causeway-protocol/sdk-rs) | [`causeway-*`](https://crates.io/search?q=causeway) on crates.io |

## Threshold parameters

M1 is locked at **5-of-7** — 7 operators, any 5 can produce a
signature. Defined in `programs/causeway/src/lib.rs` as `M1_K_SIG`
and `M1_N_OP`. Later milestones relax this; the freeze keeps the M1
test matrix tractable.

Vault rotation, pause, and unpause are first-class on-chain
instructions; a rotation transition moves spend authority from the
old threshold pubkey to a new one without an empty interval.

## On-chain audit trail

Every signing request is a `SigningRequest` PDA on Solana:

- `request_signing` — tenant CPIs in with `(sighash, asset, derivation
  path, deadline, …)`. Causeway validates the sighash kind, the
  tenant authority PDA, deadline window, vault status, and rotation
  semantics. PDA gets written.
- The coordinator + operators read the on-chain PDA out-of-band to
  authorise the signing round.
- `complete_signing` — once the coordinator has a signature and 5+
  ed25519 attestations from operators, anyone can submit
  `complete_signing` to mark the request as completed and record the
  final signature blob + per-operator attestations on-chain.
- `expire_request` — refunds rent to the original payer if a request
  is never completed before its deadline.

The result is: every signature Causeway produces has a corresponding
Solana transaction that anyone can audit, with the actual operator
attestations included.

## Status

Alpha. End-to-end threshold-signed transactions have been broadcast on
Bitcoin, Base, and Zcash mainnet — including Sapling shielded spends
driven entirely through the threshold pipeline with no per-asset hot
keys.

The on-chain program is **unverified bytecode** and **the protocol
has not been audited**. The codebase is open for review. Do not move
funds you can't afford to lose.

## License

[Apache-2.0](./LICENSE).

## Links

- Website — <https://causeway.sh>
- TypeScript SDK — <https://github.com/causeway-protocol/sdk-ts>
- Rust SDK — <https://github.com/causeway-protocol/sdk-rs>
