# causeway-reddsa

FROST-RedJubjub (Sapling) and FROST-RedPallas (Orchard) ciphersuites
for Causeway shielded ZEC vaults.

## Modules

| Module | Purpose |
|---|---|
| [`sapling`](src/sapling.rs) | FROST-RedJubjub round1/round2/aggregate + Sapling spend-auth verification. |
| [`orchard`](src/orchard.rs) | FROST-RedPallas round1/round2/aggregate + Orchard spend-auth verification. |
| [`dkg`](src/dkg.rs) | Pedersen DKG (no trusted dealer) for both pools. |
| [`share`](src/share.rs) | On-disk share format used by `share_db` Postgres. |
| [`tweak`](src/tweak.rs) | Causeway tweak applied to the FROST group public key for per-(tenant, user) vault derivation. |
| [`ciphersuite`](src/ciphersuite.rs) | Shared trait abstracting RedJubjub vs RedPallas. |

## Tests

```sh
cargo test
```

Three integration tests cover the cryptographic correctness:

- `sapling_threshold_sign` — 5-of-7 FROST-RedJubjub produces a valid Sapling spend-auth signature.
- `sapling_dkg_sign` — full Pedersen DKG (no trusted dealer) → 5-of-7 sign → verify.
- `orchard_threshold_sign` — 5-of-7 FROST-RedPallas produces a valid Orchard spend-auth signature.
- `share_roundtrip` — on-disk share envelope round-trips through serde + reconstructs identical group public key.

## Status

Alpha. Mirrors the architecture proven by the shielded ZEC spike at
`causeway-research/shielded-zec-spike/` (23 live regtest tests, both
pools end-to-end). Production integration into the
operator/coordinator/CLI shipped via M2.0; mainnet readiness is
M2.1 work.
