"""Format analysis results for terminal and JSON output."""

from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict

from pqc.models import (
    Analysis,
    CertAnalysis,
    CipherAnalysis,
    ComponentRisk,
    ProtocolRisk,
    Risk,
    RiskAssessment,
)


# ---------------------------------------------------------------------------
# Cross-platform terminal support
# ---------------------------------------------------------------------------

def _enable_windows_ansi() -> bool:
    """Enable VT100 escape sequences on Windows 10+.

    Returns True if ANSI codes are usable after this call.
    """
    if sys.platform != "win32":
        return True
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        STD_OUTPUT_HANDLE = -11
        ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
        handle = kernel32.GetStdHandle(STD_OUTPUT_HANDLE)
        mode = ctypes.c_ulong()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        if not kernel32.SetConsoleMode(
            handle, mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING
        ):
            return False
        return True
    except Exception:
        return False


def _supports_color() -> bool:
    """Detect whether the terminal supports ANSI colour codes."""
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    if not hasattr(sys.stdout, "isatty") or not sys.stdout.isatty():
        return False
    if sys.platform == "win32":
        if os.environ.get("WT_SESSION"):
            return True
        return _enable_windows_ansi()
    return True


def _supports_unicode() -> bool:
    """Detect whether stdout can render Unicode box-drawing and symbols."""
    encoding = getattr(sys.stdout, "encoding", "") or ""
    return "utf" in encoding.lower()


# ---------------------------------------------------------------------------
# ANSI colour definitions
# ---------------------------------------------------------------------------

class _Color:
    RED_BOLD = "\033[1;31m"
    RED = "\033[31m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    GREEN = "\033[32m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"


_RISK_COLOR = {
    Risk.CRIT: _Color.RED_BOLD,
    Risk.HIGH: _Color.RED,
    Risk.MED: _Color.YELLOW,
    Risk.LOW: _Color.BLUE,
    Risk.SAFE: _Color.GREEN,
}

_UNICODE_ICONS = {
    Risk.CRIT: "\u2717",  # ✗
    Risk.HIGH: "!",
    Risk.MED: "~",
    Risk.LOW: "\u25cb",   # ○
    Risk.SAFE: "\u2713",  # ✓
}

_ASCII_ICONS = {
    Risk.CRIT: "X",
    Risk.HIGH: "!",
    Risk.MED: "~",
    Risk.LOW: "o",
    Risk.SAFE: "V",
}


class _Palette:
    """Manages colour and symbol output respecting terminal capabilities."""

    def __init__(self, color: bool, unicode: bool):
        self._color = color
        self._icons = _UNICODE_ICONS if unicode else _ASCII_ICONS
        self._rule = "\u2500" if unicode else "-"  # ─ or -

    def risk(self, level: Risk) -> str:
        if not self._color:
            return ""
        return _RISK_COLOR.get(level, "")

    def bold(self) -> str:
        return _Color.BOLD if self._color else ""

    def dim(self) -> str:
        return _Color.DIM if self._color else ""

    def reset(self) -> str:
        return _Color.RESET if self._color else ""

    def risk_tag(self, level: Risk) -> str:
        return f"{self.risk(level)}{level.value:4s}{self.reset()}"

    def risk_icon(self, level: Risk) -> str:
        return self._icons.get(level, " ")

    def rule(self, width: int = 50) -> str:
        return self._rule * width


# ---------------------------------------------------------------------------
# Terminal report sections
# ---------------------------------------------------------------------------

def _header(pal: _Palette, analysis: Analysis) -> str:
    lines = [
        "",
        f"{pal.bold()}pqc - Post-Quantum Cryptography Analyzer{pal.reset()}",
        "=" * 50,
        "",
        f"  Target:  {analysis.host}:{analysis.port}",
        f"  Scanned: {analysis.scan_time}",
    ]
    if analysis.overall_risk:
        tag = pal.risk_tag(analysis.overall_risk)
        icon = pal.risk_icon(analysis.overall_risk)
        lines.append(f"  Overall: {tag} {icon}")
    else:
        lines.append("  Overall: N/A (connection failed)")
    lines.append("")
    return "\n".join(lines)


def _section(pal: _Palette, title: str) -> str:
    return f"{pal.bold()}{title}{pal.reset()}\n{pal.rule()}"


def _protocols(pal: _Palette, protocols: list[ProtocolRisk]) -> str:
    lines = [_section(pal, "PROTOCOLS")]
    for p in protocols:
        if p.supported:
            tag = pal.risk_tag(p.assessment.level)
            icon = pal.risk_icon(p.assessment.level)
            reason = p.assessment.reason
            lines.append(f"  {p.protocol:<8s} supported    {tag} {icon} {reason}")
        else:
            lines.append(f"  {pal.dim()}{p.protocol:<8s} not offered{pal.reset()}")
    return "\n".join(lines)


def _component_line(pal: _Palette, comp: ComponentRisk) -> str:
    tag = pal.risk_tag(comp.assessment.level)
    icon = pal.risk_icon(comp.assessment.level)
    value = comp.value[:28]
    return (
        f"    {comp.component:<16s}{value:<30s}"
        f"{tag} {icon} {comp.assessment.reason}"
    )


def _ciphers(pal: _Palette, ciphers: list[CipherAnalysis]) -> str:
    lines = [_section(pal, "CIPHER SUITES")]
    for ca in ciphers:
        marker = " [negotiated]" if ca.is_negotiated else ""
        lines.append(
            f"\n  {pal.bold()}{ca.name}{pal.reset()}"
            f" ({ca.protocol}, {ca.bits} bits){marker}"
        )
        lines.append(_component_line(pal, ca.key_exchange))
        lines.append(_component_line(pal, ca.authentication))
        lines.append(_component_line(pal, ca.encryption))
        lines.append(_component_line(pal, ca.mac))
    return "\n".join(lines)


def _certificate(pal: _Palette, cert: CertAnalysis) -> str:
    lines = [
        _section(pal, "CERTIFICATE"),
        f"  Subject:   {cert.subject}",
        f"  Issuer:    {cert.issuer}",
        f"  Valid:     {cert.not_before} to {cert.not_after}",
    ]
    if cert.san:
        lines.append(f"  SANs:      {', '.join(cert.san[:5])}")
        if len(cert.san) > 5:
            lines.append(f"             ... and {len(cert.san) - 5} more")
    lines.append(f"  {_component_line(pal, cert.key_risk).strip()}")
    lines.append(f"  {_component_line(pal, cert.sig_risk).strip()}")
    return "\n".join(lines)


def _summary(pal: _Palette, analysis: Analysis) -> str:
    counts: dict[Risk, int] = {r: 0 for r in Risk}
    for proto in analysis.protocols:
        if proto.assessment:
            counts[proto.assessment.level] += 1
    for ca in analysis.cipher_analyses:
        for comp in (ca.key_exchange, ca.authentication, ca.encryption, ca.mac):
            counts[comp.assessment.level] += 1
    if analysis.cert_analysis:
        counts[analysis.cert_analysis.key_risk.assessment.level] += 1
        counts[analysis.cert_analysis.sig_risk.assessment.level] += 1

    parts = []
    for level in Risk:
        parts.append(f"{pal.risk_tag(level)} {counts[level]}")
    return _section(pal, "RISK SUMMARY") + "\n  " + "   ".join(parts)


def _recommendations(pal: _Palette, recs: list[RiskAssessment]) -> str:
    lines = [_section(pal, "RECOMMENDATIONS")]
    if not recs:
        lines.append(
            f"  {pal.risk(Risk.SAFE)}"
            f"No recommendations -- all components quantum-safe!"
            f"{pal.reset()}"
        )
        return "\n".join(lines)
    for r in recs:
        if r.recommendation:
            tag = pal.risk_tag(r.level)
            lines.append(f"  {tag}  {r.recommendation}")
    return "\n".join(lines)


def report_text(analysis: Analysis, color: bool | None = None) -> str:
    """Produce a human-readable terminal report."""
    if color is None:
        color = _supports_color()
    pal = _Palette(color=color, unicode=_supports_unicode())

    sections = [_header(pal, analysis)]

    if not analysis.protocols and not analysis.cipher_analyses:
        lines = [_section(pal, "CONNECTION FAILED")]
        lines.append(
            f"  {pal.risk(Risk.CRIT)}"
            f"Could not establish any TLS connection to the target."
            f"{pal.reset()}"
        )
        sections.append("\n".join(lines))
        sections.append("")
        return "\n\n".join(sections)

    if analysis.protocols:
        sections.append(_protocols(pal, analysis.protocols))

    if analysis.cipher_analyses:
        sections.append(_ciphers(pal, analysis.cipher_analyses))

    if analysis.cert_analysis:
        sections.append(_certificate(pal, analysis.cert_analysis))

    sections.append(_summary(pal, analysis))
    sections.append(_recommendations(pal, analysis.recommendations))
    sections.append("")

    return "\n\n".join(sections)


# ---------------------------------------------------------------------------
# JSON report
# ---------------------------------------------------------------------------

def _risk_serializer(obj):
    if isinstance(obj, Risk):
        return obj.value
    raise TypeError(f"Object of type {type(obj)} is not JSON serializable")


def report_json(analysis: Analysis) -> str:
    """Produce a JSON report."""
    data = asdict(analysis)
    return json.dumps(data, indent=2, default=_risk_serializer)
