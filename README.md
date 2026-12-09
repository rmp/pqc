# pqc - Post-Quantum Cryptography Analyzer

A command-line tool that assesses the quantum-computing vulnerability of TLS and SSH services. It connects to network services, completes real handshakes, and reports the risk level of each cryptographic component with recommendations for post-quantum alternatives.

Every probe is an unauthenticated handshake: the tool never logs in and changes nothing on the target.

## Installation

### Prerequisites

- A **Rust toolchain** (stable, 2021 edition): install with [rustup](https://rustup.rs/), or `brew install rust` on macOS.
- **perl** and **make**, used to compile the vendored OpenSSL. Both are present on macOS and most Linux systems; on Debian/Ubuntu: `sudo apt install build-essential perl`.

OpenSSL is compiled from source and linked statically (the `vendored` feature in `Cargo.toml`), so no system OpenSSL headers are needed and the binary has no OpenSSL runtime dependency. The post-quantum checks need OpenSSL 3.5 or later, which the vendored build provides.

### Build and install

```bash
make build      # release binary in dist/pqc (dist/pqc.exe on Windows)
make install    # or: cargo install --path .   -> ~/.cargo/bin/pqc
make test       # unit and integration tests
make clean
```

### Linux packages

```bash
make linux      # dist/pqc-linux-amd64, built in Docker
make deb        # dist/pqc_<version>_amd64.deb
```

### Windows

Install Rust with [rustup](https://rustup.rs/) (MSVC toolchain) and [Strawberry Perl](https://strawberryperl.com/) for the OpenSSL build, then run `cargo build --release`. For colours and Unicode symbols use Windows Terminal; classic `cmd.exe` falls back to ASCII.

### Verifying the installation

```bash
pqc --version
pqc --show-backend   # prints the OpenSSL version in use
```

## Usage

```
pqc [options] TARGET [TARGET ...]
pqc [options] --targets-file FILE
```

### Targets

| Form | Meaning |
|---|---|
| `host` or `host:port` | TLS, port 443 by default |
| `ssh://host[:port]` | SSH algorithm probe, port 22 |
| `smtp://host[:port]` | TLS after SMTP STARTTLS, port 25 |
| `imap://` `pop3://` `ftp://` | TLS after the protocol's upgrade, ports 143, 110, 21 |
| `ldap://host[:port]` | TLS after LDAP StartTLS, port 389 |
| `postgres://host[:port]` | TLS after a PostgreSQL SSLRequest, port 5432 |
| `[2001:db8::1]:8443` | IPv6 literals go in brackets |

### Examples

```bash
pqc example.com
pqc example.com:8443 github.com cloudflare.com
pqc ssh://bastion.example.com
pqc smtp://mail.example.com:587 postgres://db.example.com
pqc --full example.com                       # enumerate every cipher suite
pqc -f targets.txt -j 8 --json > scan.json   # a fleet, eight at a time
pqc -f targets.txt --fail-on kex,legacy      # gate a pipeline
```

A targets file has one target per line. Blank lines and anything after `#` are ignored; `-` reads standard input.

```
# production
www.example.com
api.example.com:8443
ssh://bastion.example.com   # jump host
smtp://mx.example.com
```

### Options

| Flag | Description |
|---|---|
| `-f, --targets-file FILE` | Read targets from a file (`-` for standard input) |
| `-j, --jobs N` | Targets scanned at the same time (default: 4) |
| `--fail-on CONDITIONS` | Exit 1 if any target matches; comma-separated `kex`, `legacy`, `unreachable` |
| `--full` | Enumerate all accepted cipher suites (slower; many connections) |
| `--json` | Output results as JSON (an array when there are several targets) |
| `--no-color` | Disable coloured terminal output |
| `--timeout SEC` | Connection timeout in seconds (default: 10) |
| `--starttls PROTO` | STARTTLS upgrade for targets given without a scheme |
| `--show-backend` | Print the SSL library version and exit |
| `-V, --version` | Show version |

### Exit status

| Status | Meaning |
|---|---|
| 0 | Scan completed and no `--fail-on` condition matched |
| 1 | A `--fail-on` condition matched on at least one target |
| 2 | Usage error |

`--fail-on` conditions:

- `kex`: the server completes no post-quantum key exchange.
- `legacy`: a weakness exploitable today, such as TLS 1.0/1.1, RSA key transport, SHA-1 SSH key exchange or an `ssh-dss` host key.
- `unreachable`: no handshake completed.

### Environment variables

| Variable | Effect |
|---|---|
| `NO_COLOR` | Disable colour output (see [no-color.org](https://no-color.org)) |
| `FORCE_COLOR` | Force colour output even when not a TTY |

## Reading the result

Each report opens with two verdicts and an overall rating:

- **Key exchange** answers "can traffic recorded today be decrypted later?". It is SAFE when the server completes a handshake with an ML-KEM group (TLS) or offers a post-quantum method (SSH). This is fixable today.
- **Signatures** covers the certificate chain, the handshake signature and SSH host keys. Public certificate authorities do not issue post-quantum certificates yet, so this is CRIT for almost every server and is not something an operator can fix alone.
- **Overall** is the worst rating of any component, so it is CRIT wherever Signatures is.

Use the key-exchange verdict, or `--fail-on kex`, to track migration progress.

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
- **Key exchange**: the group actually negotiated in TLS 1.3 (for example `X25519MLKEM768` or `x25519`), and which of five ML-KEM groups the server accepts when each is offered alone; RSA, DHE and ECDHE in TLS 1.2 suites
- **Authentication**: the signature scheme used to sign the handshake, plus RSA, ECDSA and EdDSA in suite names
- **Symmetric ciphers**: Key length vs Grover's algorithm (AES-128 = 64-bit effective quantum security)
- **Cipher modes**: AEAD (GCM, Poly1305) vs non-AEAD (CBC)
- **Hashes/MACs**: Collision resistance under quantum (SHA-256 = ~85-bit quantum)
- **Certificates**: Signature algorithm and public key type of the leaf and of every certificate the server sends after it
- **SSH**: key-exchange methods, host key algorithms and ciphers from the server's KEXINIT message

## Post-quantum recommendations

The tool recommends migration to NIST-standardized post-quantum algorithms:

- **ML-KEM** (FIPS 203) for key encapsulation, replacing ECDHE/DHE/RSA key exchange
- **ML-DSA** (FIPS 204) for digital signatures, replacing RSA/ECDSA/EdDSA
- **SLH-DSA** (FIPS 205) as a hash-based signature alternative
- **AES-256** for symmetric encryption (128-bit effective under Grover's)
- **SHA-384+** for hashing (128-bit+ collision resistance under quantum)

## Architecture

```
src/
  main.rs       Command-line interface, target parsing, parallel scanning, exit status
  scanner.rs    TLS connection, STARTTLS upgrades, protocol and group probing, cipher enumeration, certificates
  ssh.rs        SSH identification string and KEXINIT parsing
  analyzer.rs   Risk assessment of scan results against the knowledge base
  reporter.rs   Terminal (coloured) and JSON output formatting
  knowledge.rs  PQC risk database mapping algorithms to risk levels
  models.rs     Data structures shared across modules
```

## Notes and limits

- The key-exchange probe makes about ten TLS connections per target (four protocol versions, one default handshake, five ML-KEM groups). `--full` makes many more.
- A server marked SAFE for key exchange protects a session only when the client offers ML-KEM as well.
- For SSH the client chooses the key-exchange method, so the tool reports what the server offers, not what a given client would negotiate.
- TLS 1.0/1.1 probes report "not offered" when the OpenSSL build cannot speak those versions.
- ANSI colours are disabled when the output is not a TTY, when `NO_COLOR` is set, or on Windows terminals without VT100 support. Unicode symbols fall back to ASCII when stdout is not UTF-8.
