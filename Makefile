PYTHON ?= python3
VENV   := .venv
BIN    := $(VENV)/bin

.PHONY: build clean install dev test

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
