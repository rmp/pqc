PYTHON  ?= python3
VENV    := .venv
BIN     := $(VENV)/bin
VERSION := $(shell sed -n 's/^version = "\(.*\)"/\1/p' pyproject.toml)

.PHONY: build clean install dev docker linux deb

## build     -- Package into a single portable executable (dist/pqc)
build: $(BIN)/pyinstaller
	$(BIN)/python build.py

## clean     -- Remove build artifacts
clean:
	$(BIN)/python build.py --clean 2>/dev/null || true

## install   -- Install pqc in editable mode
install: $(VENV)
	$(BIN)/pip install -e .

## dev       -- Install pqc with build dependencies
dev: $(VENV)
	$(BIN)/pip install -e ".[build]"

$(VENV):
	$(PYTHON) -m venv $(VENV)

$(BIN)/pyinstaller: $(VENV)
	$(BIN)/pip install -e ".[build]"

## docker    -- Build the Linux amd64 builder image
docker:
	docker build --platform linux/amd64 -t pqc-build .

## linux     -- Produce dist/pqc-linux-amd64 via Docker
linux: docker
	mkdir -p dist
	docker run --platform linux/amd64 --rm -v "$$(pwd)/dist:/out" pqc-build \
		cp /build/dist/pqc /out/pqc-linux-amd64

## deb       -- Build dist/pqc_<version>_amd64.deb via Docker
deb: linux
	docker run --platform linux/amd64 --rm -v "$$(pwd)/dist:/out" pqc-build sh -c '\
		mkdir -p /tmp/pkg/usr/bin /tmp/pkg/DEBIAN \
		&& cp /build/dist/pqc /tmp/pkg/usr/bin/pqc \
		&& printf "\
Package: pqc\n\
Version: $(VERSION)\n\
Architecture: amd64\n\
Section: utils\n\
Priority: optional\n\
Depends: libc6\n\
Installed-Size: $(shell echo $$((13 * 1024)))\n\
Maintainer: pqc contributors\n\
Homepage: https://github.com/rmp/pqc\n\
Description: Post-quantum cryptography analyzer for TLS/SSL services\n\
 Connects to network services, interrogates the TLS handshake, and\n\
 reports risk levels (CRIT/HIGH/MED/LOW/SAFE) for each cryptographic\n\
 component with recommendations for NIST post-quantum alternatives\n\
 (ML-KEM, ML-DSA, SLH-DSA).\n" > /tmp/pkg/DEBIAN/control \
		&& dpkg-deb --root-owner-group --build /tmp/pkg \
		   /out/pqc_$(VERSION)_amd64.deb'
