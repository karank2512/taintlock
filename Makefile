.PHONY: build release test lint fmt harness bench check release-local clean

build:
	cargo build

release:
	cargo build --release

test:
	timeout 300 cargo test

lint:
	cargo clippy --all-targets -- -D warnings

fmt:
	cargo fmt --check

harness:
	./examples/attack-harness/run_harness.sh

bench:
	./bench/run.sh

check: fmt lint test

release-local: release
	mkdir -p dist
	cp target/release/taintlock dist/taintlock
	shasum -a 256 dist/taintlock > dist/SHA256SUMS
	cat dist/SHA256SUMS

clean:
	cargo clean
	rm -rf dist
