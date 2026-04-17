.PHONY: help check test build idl fmt clippy clean

help:
	@echo "Causeway development targets:"
	@echo "  make check    fast type-check across all workspace crates"
	@echo "  make test     run all unit + integration tests (no validator required)"
	@echo "  make build    full anchor BPF build (requires solana CLI on PATH)"
	@echo "  make idl      regenerate Anchor IDL JSON for the causeway program"
	@echo "  make fmt      run rustfmt"
	@echo "  make clippy   run clippy with -D warnings"
	@echo "  make clean    cargo clean + drop target/"

check:
	cargo check --workspace --all-targets
	cd crypto/frost-btc && cargo check --all-targets
	cd operator && cargo check --all-targets
	cd coordinator && cargo check --all-targets
	cd sdks/causeway-derive-rs && cargo check --all-targets

test:
	cargo test --workspace
	cd crypto/frost-btc && cargo test
	cd operator && cargo test
	cd coordinator && cargo test
	cd sdks/causeway-derive-rs && cargo test

build:
	anchor build

idl:
	anchor idl build --out target/idl/causeway.json

fmt:
	cargo fmt --all

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

clean:
	cargo clean
