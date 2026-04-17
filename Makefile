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
