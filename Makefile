VERSION := $(shell sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)

.PHONY: build clean install dev docker linux debg test coverage

## build     -- Compile release binary to dist/pqc (or dist/pqc.exe on Windows)
build:
	cargo build --release
	mkdir -p dist
	cp target/release/pqc dist/pqc 2>/dev/null || cp target/release/pqc.exe dist/pqc.exe

## clean     -- Remove build artifacts
clean:
	cargo clean
	rm -rf dist

## docker    -- Build the Linux amd64 builder image
docker:
	docker build --platform linux/amd64 -t pqc-build .

## linux     -- Produce dist/pqc-linux-amd64 via Docker
linux: docker
	mkdir -p dist
	docker run --platform linux/amd64 --rm -v "$$(pwd)/dist:/out" pqc-build \
		cp /build/target/release/pqc /out/pqc-linux-amd64

## deb       -- Build dist/pqc_<version>_amd64.deb via Docker
deb: linux
	docker run --platform linux/amd64 --rm -v "$$(pwd)/dist:/out" pqc-build sh -c '\
		mkdir -p /tmp/pkg/usr/bin /tmp/pkg/DEBIAN \
		&& cp /build/target/release/pqc /tmp/pkg/usr/bin/pqc \
		&& printf "\
Package: pqc\n\
Version: $(VERSION)\n\
Architecture: amd64\n\
Section: utils\n\
Priority: optional\n\
Depends: \n\
Installed-Size: $(shell echo $$((6 * 1024)))\n\
Maintainer: pqc contributors\n\
Homepage: https://gitlab.lan/rmp/pqc\n\
Description: Post-quantum cryptography analyzer for TLS/SSL services\n\
 Connects to network services, interrogates the TLS handshake, and\n\
 reports risk levels (CRIT/HIGH/MED/LOW/SAFE) for each cryptographic\n\
 component with recommendations for NIST post-quantum alternatives\n\
 (ML-KEM, ML-DSA, SLH-DSA).\n" > /tmp/pkg/DEBIAN/control \
		&& dpkg-deb --root-owner-group --build /tmp/pkg \
		   /out/pqc_$(VERSION)_amd64.deb'

## test      -- Run all tests (unit + integration)
test:
	cargo test

## cover   -- Generate HTML test coverage report via cargo-llvm-cov
##              Requires: cargo install cargo-llvm-cov
##              For Homebrew LLVM: brew install llvm
##              For rustup LLVM:   rustup component add llvm-tools-preview
cover:
	$(eval LLVM_PREFIX := $(shell brew --prefix llvm 2>/dev/null))
	$(if $(wildcard $(LLVM_PREFIX)/bin/llvm-cov), \
		LLVM_COV=$(LLVM_PREFIX)/bin/llvm-cov LLVM_PROFDATA=$(LLVM_PREFIX)/bin/llvm-profdata cargo llvm-cov --html, \
		cargo llvm-cov --html)
	@echo "Coverage report: target/llvm-cov/html/index.html"

## install   -- Install pqc via cargo to ~/.cargo/bin
install:
	cargo install --path .
