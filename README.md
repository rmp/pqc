# pqc - Post-Quantum Cryptography Analyzer

A command-line tool that assesses the quantum-computing vulnerability of TLS/SSL services. It connects to network services, interrogates the TLS handshake, and reports the risk level of each cryptographic component with recommendations for post-quantum alternatives.

## Installation

### Prerequisites

- **Python 3.10 or later** is required.
- A working **pip** (bundled with Python on all platforms).
- The `cryptography` package (installed automatically) requires OpenSSL headers at build time on some systems. Pre-built wheels are available for most platforms.

### macOS

Python 3.10+ is available via [Homebrew](https://brew.sh):

```bash
brew install python@3.13
```

Then install pqc:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

> **Note:** macOS system Python (3.9) is too old. Use Homebrew or [pyenv](https://github.com/pyenv/pyenv) for 3.10+.

### Linux (Debian / Ubuntu)

```bash
sudo apt update
sudo apt install python3 python3-venv python3-pip
```

If `python3 --version` reports < 3.10, install a newer version:

```bash
sudo apt install python3.12 python3.12-venv
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e .
```

On RHEL / Fedora:

```bash
sudo dnf install python3 python3-pip
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

If the `cryptography` package fails to build from source, install the system OpenSSL development headers:

```bash
# Debian/Ubuntu
sudo apt install libssl-dev libffi-dev python3-dev

# RHEL/Fedora
sudo dnf install openssl-devel libffi-devel python3-devel
```

### Windows

Install Python 3.10+ from [python.org](https://www.python.org/downloads/). During installation, check **"Add Python to PATH"**.

Then open Command Prompt or PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -e .
```

> **Notes:**
> - Pre-built wheels for `cryptography` are available on PyPI for Windows x86-64 and ARM64. Source builds require the [Visual C++ Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) and a [Rust toolchain](https://rustup.rs/).
> - For best display quality (colours, Unicode symbols), use [Windows Terminal](https://aka.ms/terminal). Classic `cmd.exe` works but falls back to ASCII symbols.
> - If you see garbled output in `cmd.exe`, run `chcp 65001` first to switch to UTF-8.

### Verifying the installation

```bash
pqc --version
pqc --show-backend   # prints the OpenSSL/LibreSSL version in use
```

## Building a portable executable

Build a single-file executable that can be distributed without requiring Python on the target machine.

### macOS / Linux

```bash
make dev      # install pqc + build dependencies into .venv
make build    # produces dist/pqc
make clean    # remove build artifacts
```

### Windows (PowerShell)

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -e ".[build]"
python build.py            # produces dist\pqc.exe
python build.py --clean    # remove build artifacts
```

### Any platform (generic)

```bash
pip install -e ".[build]"
python build.py
```

The output is a self-contained executable in `dist/` -- copy it to any machine with the same OS and architecture.

## Usage

```
pqc [options] HOST[:PORT] [HOST[:PORT] ...]
```

### Quick scan (default)

```bash
pqc example.com
pqc example.com:8443
pqc example.com github.com cloudflare.com
```

### Full cipher enumeration

```bash
pqc --full example.com
```

### Options

| Flag | Description |
|---|---|
| `--full` | Enumerate all accepted cipher suites (slower) |
| `--json` | Output results as JSON |
| `--no-color` | Disable coloured terminal output |
| `--timeout SEC` | Connection timeout in seconds (default: 10) |
| `--starttls PROTO` | STARTTLS upgrade for smtp, imap, pop3, ftp |
| `--show-backend` | Print the SSL library version and exit |
| `-V, --version` | Show version |

### Environment variables

| Variable | Effect |
|---|---|
| `NO_COLOR` | Disable colour output (see [no-color.org](https://no-color.org)) |
| `FORCE_COLOR` | Force colour output even when not a TTY |

### STARTTLS examples

```bash
pqc --starttls smtp mail.example.com:587
pqc --starttls imap mail.example.com:143
```

## Risk levels

Each cryptographic component is rated on a five-level scale:

| Level | Meaning |
|---|---|
| **CRIT** | Broken or directly vulnerable to quantum attack (Shor's algorithm) |
| **HIGH** | Weak classically and further degraded by quantum (Grover's algorithm) |
| **MED** | Functional today but insufficient post-quantum security margin |
| **LOW** | Acceptable but not optimal; upgrade recommended |
| **SAFE** | Quantum-resistant with adequate security margin |

## What it assesses

- **Protocols**: TLS 1.0 through 1.3
- **Key exchange**: RSA, DHE, ECDHE, X25519 and their PQC exposure via Shor's algorithm
- **Authentication**: RSA, ECDSA, EdDSA signature vulnerability
- **Symmetric ciphers**: Key length vs Grover's algorithm (AES-128 = 64-bit effective quantum security)
- **Cipher modes**: AEAD (GCM, Poly1305) vs non-AEAD (CBC)
- **Hashes/MACs**: Collision resistance under quantum (SHA-256 = ~85-bit quantum)
- **Certificates**: Signature algorithm and public key type quantum vulnerability

## Post-quantum recommendations

The tool recommends migration to NIST-standardized post-quantum algorithms:

- **ML-KEM** (FIPS 203) for key encapsulation, replacing ECDHE/DHE/RSA key exchange
- **ML-DSA** (FIPS 204) for digital signatures, replacing RSA/ECDSA/EdDSA
- **SLH-DSA** (FIPS 205) as a hash-based signature alternative
- **AES-256** for symmetric encryption (128-bit effective under Grover's)
- **SHA-384+** for hashing (128-bit+ collision resistance under quantum)

## Architecture

```
src/pqc/
  cli.py        Command-line interface and orchestration
  scanner.py    TLS connection, protocol probing, cipher enumeration, cert extraction
  analyzer.py   Cipher suite parsing and risk assessment against knowledge base
  reporter.py   Terminal (coloured) and JSON output formatting
  knowledge.py  PQC risk database mapping algorithms to risk levels
  models.py     Data structures shared across modules
```

## Cross-platform notes

| Feature | macOS | Linux | Windows |
|---|---|---|---|
| TLS scanning | OpenSSL / LibreSSL | OpenSSL | OpenSSL (bundled by `cryptography`) |
| TLS 1.0/1.1 probing | Depends on OpenSSL build | Depends on OpenSSL build | Depends on OpenSSL build |
| Coloured output | Terminal.app, iTerm2 | Most terminals | Windows Terminal, PowerShell 7+ |
| Unicode symbols | Always | Always | Windows Terminal; ASCII fallback elsewhere |
| STARTTLS | All protocols | All protocols | All protocols |

The tool auto-detects terminal capabilities and falls back gracefully:
- ANSI colours are disabled when the output is not a TTY, when `NO_COLOR` is set, or on Windows terminals that do not support VT100.
- Unicode symbols (`✓`, `✗`, `○`) fall back to ASCII (`V`, `X`, `o`) when stdout encoding is not UTF-8.
- TLS 1.0/1.1 probes are skipped automatically if the local OpenSSL build has removed support for those versions.

## Requirements

- Python 3.10+
- `cryptography` >= 42.0 (for certificate analysis)
