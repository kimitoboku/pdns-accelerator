.PHONY: build test test-fault test-sql test-sql-legacy test-handler test-handler-fallback dnssec-conformance bench bench-large bench-matrix bench-datasets bench-backends large-zone evidence profile-pdns soak soak-1h fuzz fuzz-10m fuzz-seeds fuzz-check deny secret-scan ci-check fmt clippy check run mysql-up mysql-down handler-up handler-down handler-reset stack-up stack-down stack-reset down

build:
	cargo build --workspace

test:
	cargo test --workspace

test-fault:
	cargo test -p handler-client fault

dnssec-conformance:
	bash tools/dnssec_conformance.sh

mysql-up:
	docker compose -f deploy/docker-compose.yml up -d --wait mysql

mysql-down:
	docker compose -f deploy/docker-compose.yml stop mysql

stack-up:
	docker compose -f deploy/docker-compose.yml up -d --build

stack-down:
	docker compose -f deploy/docker-compose.yml down

stack-reset:
	docker compose -f deploy/docker-compose.yml down -v

test-sql: mysql-up
	docker exec pdns-mysql mysql -uroot -p$${MYSQL_ROOT_PASSWORD:-test} \
		-e "CREATE DATABASE IF NOT EXISTS pdns_test CHARACTER SET utf8mb4"
	TEST_MYSQL_URL=mysql://root:test@127.0.0.1:3306/pdns_test \
		cargo test -p auth-storage --features sql differential -- --nocapture

test-sql-legacy: mysql-up
	docker exec pdns-mysql mysql -uroot -p$${MYSQL_ROOT_PASSWORD:-test} \
		-e "CREATE DATABASE IF NOT EXISTS pdns_test CHARACTER SET utf8mb4"
	TEST_MYSQL_URL=mysql://root:test@127.0.0.1:3306/pdns_test \
		cargo test -p auth-storage --features sql legacy_schema_fallback -- --nocapture

test-handler:
	mysql-plugin/adapter/tests/run_handler_tests.sh

test-handler-fallback:
	PDNS_FALLBACK_TEST_CONFIRM=1 mysql-plugin/adapter/tests/fallback_test.sh

BENCH_DURATION ?= 5
BENCH_CONCURRENCY ?= 8
BENCH_RATE ?= 200
BENCH_MODE ?= mixed
BENCH_ZONE ?= example.com.
LARGE_ZONE_NAME ?= large.example.com
LARGE_ZONE_RECORDS ?= 1000000
LARGE_ZONE_DOMAIN_ID ?= 100
LARGE_ZONE_SQL ?= /tmp/pdns-large-zone.sql
LARGE_BENCH_MODE ?= nxdomain
PROFILE_DURATION ?= 5
PROFILE_RATE ?= 200
SOAK_DURATION_HOURS ?= 72
MATRIX_PROFILE ?= quick
FUZZ_SECONDS ?= 60
EVIDENCE_REPETITIONS ?= 5
EVIDENCE_DURATION ?= 5
EVIDENCE_RATE ?= 200
BENCH_BACKEND_OUTPUT ?= /tmp/pdns-backend-bench
BENCH_BACKEND_DATASET_ROOT ?= /tmp/pdns-backend-datasets
BENCH_BACKEND_SERVER_CORES ?= 5-9
BENCH_BACKEND_LOADER_CORES ?= 0-4,10-19

bench:
	python3 tools/dns_bench.py --server 127.0.0.1 --port 5354 --label powerdns \
		--mode $(BENCH_MODE) --zone $(BENCH_ZONE) --duration $(BENCH_DURATION) \
		--concurrency $(BENCH_CONCURRENCY) --rate $(BENCH_RATE)
	python3 tools/dns_bench.py --server 127.0.0.1 --port 5355 --label sql-reference \
		--mode $(BENCH_MODE) --zone $(BENCH_ZONE) --duration $(BENCH_DURATION) \
		--concurrency $(BENCH_CONCURRENCY) --rate $(BENCH_RATE)
	python3 tools/dns_bench.py --server 127.0.0.1 --port 5356 --label handler \
		--mode $(BENCH_MODE) --zone $(BENCH_ZONE) --duration $(BENCH_DURATION) \
		--concurrency $(BENCH_CONCURRENCY) --rate $(BENCH_RATE)

large-zone:
	@for container in pdns-mysql pdns-mysql-handler; do \
		docker inspect --format '{{.State.Running}}' "$$container" 2>/dev/null | grep -q true || { \
			echo "container $$container is not running; run make stack-up handler-up" >&2; exit 1; \
		}; \
	done
	python3 tools/gen_pdns_zone.py --zone $(LARGE_ZONE_NAME) \
		--records $(LARGE_ZONE_RECORDS) --domain-id $(LARGE_ZONE_DOMAIN_ID) \
		--output $(LARGE_ZONE_SQL)
	@for container in pdns-mysql pdns-mysql-handler; do \
		docker exec -e MYSQL_PWD=test "$$container" mysql -uroot pdns -e \
			"DELETE FROM records WHERE domain_id=$(LARGE_ZONE_DOMAIN_ID); \
			 DELETE FROM domains WHERE id=$(LARGE_ZONE_DOMAIN_ID) OR name='$(LARGE_ZONE_NAME)';"; \
		docker exec -i -e MYSQL_PWD=test "$$container" mysql -uroot pdns < $(LARGE_ZONE_SQL); \
	done

bench-large:
	python3 tools/dns_bench.py --server 127.0.0.1 --port 5354 --label powerdns-large \
		--mode $(LARGE_BENCH_MODE) --zone $(LARGE_ZONE_NAME). --duration $(BENCH_DURATION) \
		--concurrency $(BENCH_CONCURRENCY) --rate $(BENCH_RATE)
	python3 tools/dns_bench.py --server 127.0.0.1 --port 5355 --label sql-reference-large \
		--mode $(LARGE_BENCH_MODE) --zone $(LARGE_ZONE_NAME). --duration $(BENCH_DURATION) \
		--concurrency $(BENCH_CONCURRENCY) --rate $(BENCH_RATE)
	python3 tools/dns_bench.py --server 127.0.0.1 --port 5356 --label handler-large \
		--mode $(LARGE_BENCH_MODE) --zone $(LARGE_ZONE_NAME). --duration $(BENCH_DURATION) \
		--concurrency $(BENCH_CONCURRENCY) --rate $(BENCH_RATE)

bench-matrix:
	python3 tools/bench_matrix.py --profile $(MATRIX_PROFILE) --zone $(BENCH_ZONE) \
		--duration $(BENCH_DURATION) --rate $(BENCH_RATE)

evidence:
	python3 tools/run_evidence.py --repetitions $(EVIDENCE_REPETITIONS) \
		--duration $(EVIDENCE_DURATION) --rate $(EVIDENCE_RATE) \
		--zone $(LARGE_ZONE_NAME).

bench-datasets:
	@mkdir -p $(BENCH_BACKEND_DATASET_ROOT)
	python3 tools/gen_bench_dataset.py --output $(BENCH_BACKEND_DATASET_ROOT)/z1-r1k --zones 1 --records-per-zone 1000 --ratios 0.5
	python3 tools/gen_bench_dataset.py --output $(BENCH_BACKEND_DATASET_ROOT)/z10-r1k --zones 10 --records-per-zone 1000 --ratios 0.5
	python3 tools/gen_bench_dataset.py --output $(BENCH_BACKEND_DATASET_ROOT)/z100-r1k --zones 100 --records-per-zone 1000 --ratios 0.5
	python3 tools/gen_bench_dataset.py --output $(BENCH_BACKEND_DATASET_ROOT)/z1000-r1k --zones 1000 --records-per-zone 1000 --ratios 0,0.25,0.5,0.75,1
	python3 tools/gen_bench_dataset.py --output $(BENCH_BACKEND_DATASET_ROOT)/z1-r10k --zones 1 --records-per-zone 10000 --ratios 0.5
	python3 tools/gen_bench_dataset.py --output $(BENCH_BACKEND_DATASET_ROOT)/z1-r100k --zones 1 --records-per-zone 100000 --ratios 0.5
	python3 tools/gen_bench_dataset.py --output $(BENCH_BACKEND_DATASET_ROOT)/z1-r1m --zones 1 --records-per-zone 1000000 --ratios 0,0.25,0.5,0.75,1
	python3 tools/gen_bench_dataset.py --output $(BENCH_BACKEND_DATASET_ROOT)/z10-r100k --zones 10 --records-per-zone 100000 --ratios 0.5
	python3 tools/gen_bench_dataset.py --output $(BENCH_BACKEND_DATASET_ROOT)/z100-r10k --zones 100 --records-per-zone 10000 --ratios 0.5

bench-backends:
	python3 tools/run_backend_bench.py --output $(BENCH_BACKEND_OUTPUT) \
		--dataset-root $(BENCH_BACKEND_DATASET_ROOT) \
		--server-cores $(BENCH_BACKEND_SERVER_CORES) \
		--loader-cores "$(BENCH_BACKEND_LOADER_CORES)"

profile-pdns:
	tools/mysql_baseline.sh reset
	python3 tools/dns_bench.py --server 127.0.0.1 --port 5354 --label powerdns-baseline \
		--mode $(BENCH_MODE) --zone $(BENCH_ZONE) --duration $(PROFILE_DURATION) \
		--concurrency $(BENCH_CONCURRENCY) --rate $(PROFILE_RATE) --json
	tools/mysql_baseline.sh report

soak:
	python3 tools/soak.py --server 127.0.0.1 --port 5356 --zone $(BENCH_ZONE) \
		--mode $(BENCH_MODE) --duration-hours $(SOAK_DURATION_HOURS) \
		--concurrency $(BENCH_CONCURRENCY) --rate $(BENCH_RATE)

soak-1h:
	python3 tools/soak.py --server 127.0.0.1 --port 5356 --zone $(BENCH_ZONE) \
		--mode $(BENCH_MODE) --duration-hours 1 \
		--concurrency $(BENCH_CONCURRENCY) --rate $(BENCH_RATE)

fuzz-seeds:
	python3 tools/gen_fuzz_seeds.py

fuzz-check:
	cargo fmt --manifest-path fuzz/Cargo.toml -- --check
	cargo check --manifest-path fuzz/Cargo.toml --bins
	cargo clippy --manifest-path fuzz/Cargo.toml --bins -- -D warnings

fuzz:
	@command -v cargo-fuzz >/dev/null 2>&1 || { \
		echo "cargo-fuzz is not installed; install it with: cargo install cargo-fuzz" >&2; \
		exit 1; \
	}
	cargo fuzz run protocol_decode -- -max_total_time=$(FUZZ_SECONDS)
	cargo fuzz run resolve_request -- -max_total_time=$(FUZZ_SECONDS)

fuzz-10m:
	$(MAKE) fuzz FUZZ_SECONDS=600

deny:
	cargo deny check
	cd fuzz && cargo deny --config ../deny.toml check

secret-scan:
	gitleaks dir . --redact --no-banner

ci-check:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets -- -D warnings
	cargo test --workspace
	cargo clippy -p auth-storage --features sql --all-targets -- -D warnings
	$(MAKE) deny
	$(MAKE) fuzz-check
	docker compose -f deploy/docker-compose.yml config >/dev/null

handler-up:
	docker compose -f deploy/docker-compose.yml --profile handler up -d --build --wait mysql-handler pdns-accelerator-handler

handler-down:
	docker compose -f deploy/docker-compose.yml --profile handler stop pdns-accelerator-handler mysql-handler

handler-reset:
	docker compose -f deploy/docker-compose.yml --profile handler rm -sf mysql-handler pdns-accelerator-handler
	docker volume rm -f $$(docker volume ls -q --filter name=pdns-handler-mysql-data) pdns-handler-socket

fmt:
	cargo fmt --all

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

check: fmt clippy test
	cargo clippy -p auth-storage --features sql --all-targets -- -D warnings

run:
	cargo run -p auth-server -- --listen 127.0.0.1:5353

down:
	docker compose -f deploy/docker-compose.yml down
