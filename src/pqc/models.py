from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Risk(Enum):
    CRIT = "CRIT"
    HIGH = "HIGH"
    MED = "MED"
    LOW = "LOW"
    SAFE = "SAFE"

    def __lt__(self, other: Risk) -> bool:
        order = {Risk.CRIT: 0, Risk.HIGH: 1, Risk.MED: 2, Risk.LOW: 3, Risk.SAFE: 4}
        return order[self] < order[other]


@dataclass
class RiskAssessment:
    level: Risk
    reason: str
    recommendation: str | None = None


@dataclass
class CipherInfo:
    name: str
    protocol: str
    bits: int


@dataclass
class CertInfo:
    subject: str
    issuer: str
    not_before: str
    not_after: str
    sig_algorithm: str
    key_type: str
    key_size: int
    san: list[str] = field(default_factory=list)


@dataclass
class ScanResult:
    host: str
    port: int
    protocols: dict[str, bool]
    negotiated: CipherInfo | None = None
    ciphers: list[CipherInfo] = field(default_factory=list)
    certificate: CertInfo | None = None
    errors: list[str] = field(default_factory=list)


@dataclass
class ComponentRisk:
    component: str
    value: str
    assessment: RiskAssessment


@dataclass
class CipherAnalysis:
    name: str
    protocol: str
    bits: int
    key_exchange: ComponentRisk
    authentication: ComponentRisk
    encryption: ComponentRisk
    mac: ComponentRisk
    is_negotiated: bool = False


@dataclass
class CertAnalysis:
    subject: str
    issuer: str
    not_before: str
    not_after: str
    san: list[str]
    key_risk: ComponentRisk
    sig_risk: ComponentRisk


@dataclass
class ProtocolRisk:
    protocol: str
    supported: bool
    assessment: RiskAssessment | None


@dataclass
class Analysis:
    host: str
    port: int
    scan_time: str
    protocols: list[ProtocolRisk]
    cipher_analyses: list[CipherAnalysis]
    cert_analysis: CertAnalysis | None
    recommendations: list[RiskAssessment]
    overall_risk: Risk | None
