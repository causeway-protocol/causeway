# `complete_signing` compute notes

This file records the host-CPU bench numbers from
`tests/bench_compute.rs` and the policy decisions they drive in the
coordinator's `complete_signing` builder.

**These are NOT real Solana CU measurements.** The local toolchain
doesn't currently support `cargo build-sbf`, so we use host CPU as a
relative baseline. CWY-036 will replace these with on-validator CU
numbers and revise this file.

## Host baseline (Apple silicon, debug profile)

Run with `cargo test -p causeway --test bench_compute -- --nocapture`.

| Signature format       | Per-iter wall time |
| ---------------------- | ------------------ |
| `Schnorr64`            | ~30 µs             |
| `EcdsaDer`             | ~30 µs             |
| `EcdsaRecoverable65`   | ~30 µs             |

Five Ed25519 instruction parses (M1 5-of-7 freeze) + canonical SHA-256
of payload + DER parse (where applicable) + low-S check + bitmask
validation.

## Policy

The coordinator's `complete_signing` transaction builder defaults to
**not** including a `ComputeBudgetInstruction::set_compute_unit_limit`.

Once the SBF bench lands and the worst-case format is measured:

* Worst-case ≤ 200,000 CU → keep the default (no compute budget ix).
* 200,000 < worst-case ≤ 1,400,000 CU → coordinator includes
  `set_compute_unit_limit(1_400_000)`.
* worst-case > 1,400,000 CU → STOP per spec §13. This is a
  protocol-level event; rework the verification structure before
  proceeding.

The above is a static decision baked at build time, not a runtime
detection — coordinators don't probe the on-chain CU usage live.
