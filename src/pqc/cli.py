"""Command-line interface for the PQC analyzer."""

from __future__ import annotations

import argparse
import sys

from pqc import __version__
from pqc.analyzer import analyze
from pqc.reporter import report_json, report_text
from pqc.scanner import STARTTLS_HANDLERS, scan, ssl_backend_info


def _configure_stdio() -> None:
    """Ensure stdout/stderr can handle UTF-8 on all platforms.

    On Windows the default console encoding is often cp1252 or similar,
    which cannot represent Unicode symbols.  Reconfigure to UTF-8 when
    possible (Python 3.7+).
    """
    if sys.platform != "win32":
        return
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _parse_target(target: str) -> tuple[str, int]:
    """Parse 'host[:port]' into (host, port) with default port 443."""
    if target.startswith("["):
        bracket_end = target.find("]")
        if bracket_end == -1:
            raise argparse.ArgumentTypeError(f"Invalid IPv6 target: {target}")
        host = target[1:bracket_end]
        rest = target[bracket_end + 1:]
        if rest.startswith(":"):
            return host, int(rest[1:])
        return host, 443

    if target.count(":") == 1:
        host, port_str = target.split(":")
        return host, int(port_str)

    return target, 443


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqc",
        description="Post-Quantum Cryptography analyzer for TLS/SSL services",
    )
    parser.add_argument(
        "targets",
        nargs="*",
        metavar="HOST[:PORT]",
        help="target host(s) to scan (default port: 443)",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="enumerate all accepted cipher suites (slower)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="output results as JSON",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="disable coloured output",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10,
        metavar="SEC",
        help="connection timeout in seconds (default: 10)",
    )
    parser.add_argument(
        "--starttls",
        choices=sorted(STARTTLS_HANDLERS),
        metavar="PROTO",
        help="use STARTTLS for the given protocol (smtp, imap, pop3, ftp)",
    )
    parser.add_argument(
        "--show-backend",
        action="store_true",
        help="print the SSL backend version and exit",
    )
    parser.add_argument(
        "-V", "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    _configure_stdio()

    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.show_backend:
        print(f"SSL backend: {ssl_backend_info()}")
        return

    if not args.targets:
        parser.error("the following arguments are required: HOST[:PORT]")

    if args.no_color or args.json_output:
        use_color: bool | None = False
    else:
        use_color = None  # auto-detect via terminal capabilities
    results = []

    for target_str in args.targets:
        try:
            host, port = _parse_target(target_str)
        except (ValueError, argparse.ArgumentTypeError) as exc:
            print(f"Error: invalid target '{target_str}': {exc}", file=sys.stderr)
            continue

        if not args.json_output:
            print(f"Scanning {host}:{port}...", file=sys.stderr, flush=True)

        try:
            scan_result = scan(
                host=host,
                port=port,
                timeout=args.timeout,
                full=args.full,
                starttls=args.starttls,
            )
        except KeyboardInterrupt:
            print("\nScan interrupted.", file=sys.stderr)
            sys.exit(130)
        except OSError as exc:
            print(f"Error connecting to {host}:{port}: {exc}", file=sys.stderr)
            continue

        analysis = analyze(scan_result)

        if scan_result.errors:
            for err in scan_result.errors:
                print(f"  Warning: {err}", file=sys.stderr)

        if args.json_output:
            results.append(analysis)
        else:
            print(report_text(analysis, color=use_color))

    if args.json_output:
        if len(results) == 1:
            print(report_json(results[0]))
        elif results:
            import json
            from dataclasses import asdict
            from pqc.reporter import _risk_serializer
            combined = [asdict(r) for r in results]
            print(json.dumps(combined, indent=2, default=_risk_serializer))
