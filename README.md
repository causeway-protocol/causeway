# Causeway

Programmable threshold signing for cross-chain assets, settled on Solana.

> **Status:** pre-alpha. Implementing M1.0 (BTC FROST-Taproot on signet).
> The protocol specification is the source of truth — this README will
> grow alongside the implementation.

## Workspace layout

```
programs/causeway/   on-chain Anchor program
                     ├── state/         account types and shared enums
                     ├── instructions/  one module per instruction
                     ├── events.rs      anchor events emitted on success paths
                     └── errors.rs      named error variants (no raw require!)
```

Forthcoming top-level crates (M1.0 scope):

```
crypto/frost-btc/    FROST-secp256k1-Taproot DKG, signing, tweak composition
operator/            operator daemon — round runner, transcript DB, attestation
coordinator/         coordinator daemon — subset selection, dispatch, publish
sdks/causeway-derive-rs/   off-chain address derivation (Rust)
sdks/causeway-derive-ts/   off-chain address derivation (TypeScript)
status-page/         Next.js live status dashboard
tests/integration/   end-to-end harness
```

## Local build

```sh
cargo check -p causeway        # fast type-check
cargo test  -p causeway        # unit tests (no validator required)
anchor build                   # full BPF build (requires solana CLI)
```
