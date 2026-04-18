.PHONY: help check test build build-programs idl fmt clippy clean \
        docker-build docker-up docker-down docker-logs

help:
	@echo "Causeway development targets:"
	@echo "  make check           fast type-check across all crates"
	@echo "  make test            run all unit + integration tests"
	@echo "  make build-programs  build BPF .so files via host anchor (run before docker-up)"
	@echo "  make idl             regenerate Anchor IDL JSON"
	@echo "  make fmt             run rustfmt"
	@echo "  make clippy          run clippy with -D warnings"
	@echo "  make clean           cargo clean"
	@echo
	@echo "Local stack (Docker):"
	@echo "  make docker-build    build operator + coordinator images"
	@echo "  make docker-up       start the local stack (postgres, validator, bitcoind, daemons)"
	@echo "  make docker-down     stop and remove containers + volumes"
	@echo "  make docker-logs     follow logs from operator + coordinator containers"

check:
	cargo check --workspace --all-targets
	cd crypto/frost-btc && cargo check --all-targets
	cd operator && cargo check --all-targets
	cd coordinator && cargo check --all-targets
	cd sdks/causeway-derive-rs && cargo check --all-targets
	cd cli && cargo check --all-targets

test:
	cargo test --workspace
	cd crypto/frost-btc && cargo test
	cd operator && cargo test
	cd coordinator && cargo test
	cd sdks/causeway-derive-rs && cargo test
	cd cli && cargo test --bin causeway-demo

build-programs:
	# Build BPF .so files via host anchor toolchain. Run before
	# `make docker-up`; the compose stack's programs-deploy step
	# bind-mounts ./target/deploy/ into the validator container.
	anchor build

idl:
	anchor idl build --out target/idl/causeway.json

fmt:
	cargo fmt --all

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

clean:
	cargo clean

docker-build:
	# Operator and coordinator are pure Rust and build native arm64
	# fine. The on-chain programs are NOT built in Docker — see
	# `make build-programs` for the host build path.
	docker build -f operator/Dockerfile -t causeway-operator:latest .
	docker build -f coordinator/Dockerfile -t causeway-coordinator:latest .

docker-up:
	# Ensure the bind-mount target exists. If you haven't run
	# `make build-programs` yet, the deployer step will report
	# missing artefacts and fail loudly — that's the signal.
	@mkdir -p target/deploy
	docker compose up -d
	@echo "Waiting for stack to come up..."
	@docker compose ps

docker-down:
	docker compose down -v

docker-logs:
	docker compose logs -f operator-0 operator-1 operator-2 operator-3 operator-4 operator-5 operator-6 coordinator-a coordinator-b
