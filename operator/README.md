# Causeway operator daemon

Each Causeway operator runs an instance of this daemon. It owns:

* the operator's encrypted FROST share for each `(vault, epoch)`;
* a per-round transcript indexed by `round_id`, used to deduplicate
  concurrent dispatches from the dual-coordinator design;
* the gRPC surface (`OperatorSigning` service) the coordinator calls.

Postgres is the sole persistent dependency. Sqlite was the spec's
default; we use Postgres for stronger durability + crash recovery.

## Local setup

```sh
# 1. Install Postgres 14+. macOS via Homebrew:
brew install postgresql@16
brew services start postgresql@16

# 2. Create the operator's database and role:
createdb causeway_operator_local
psql causeway_operator_local -c "CREATE ROLE causeway WITH LOGIN PASSWORD 'causeway_dev'"
psql causeway_operator_local -c "GRANT ALL PRIVILEGES ON DATABASE causeway_operator_local TO causeway"

# 3. Point the daemon at it:
export CAUSEWAY_OPERATOR_DB_URL="postgres://causeway:causeway_dev@localhost:5432/causeway_operator_local"
cargo run -p causeway-operator
```

The daemon applies pending migrations from `migrations/` at startup.

## Running tests

The unit-test suite (`cargo test`) does not need a live Postgres — the
envelope cipher is exercised in-memory. Two `#[ignore]`d tests
exercise the actual database round-trip; run them with:

```sh
CAUSEWAY_OPERATOR_DB_URL=postgres://… \
    cargo test -- --include-ignored
```

## Threat model

The operator's identity ed25519 secret is the root of trust. Losing it
is equivalent to losing every share — the encrypted blobs in Postgres
are useless without it. Hardware-key the identity secret in production.
