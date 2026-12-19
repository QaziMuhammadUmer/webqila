"""Canonical finding normalization, CWE/OWASP mapping, deduplication, and risk scoring."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
from typing import Dict, Iterable, List, Optional, Tuple

from scanners.webqila.detectors import RawFinding
from scanners.webqila.scope import normalize_url

VERIFICATION_RANK: Dict[str, int] = {"INFO": 1, "SUSPECTED": 2, "CONFIRMED": 3}
SEVERITY_WEIGHT: Dict[str, float] = {
    "CRITICAL": 25.0,
    "HIGH": 15.0,
    "MEDIUM": 7.0,
    "LOW": 2.5,
    "INFO": 0.5,
}

# Authoritative mapping for native WebQila detector codes -> (CWE, OWASP 2021, default verification_status)
DETECTOR_METADATA: Dict[str, Tuple[str, str, str]] = {
    "WS-SQLI-001": ("CWE-89", "A03:2021 - Injection", "SUSPECTED"),
    "WS-XSS-001": ("CWE-79", "A03:2021 - Injection", "SUSPECTED"),
    "WS-DOM-001": ("CWE-79", "A03:2021 - Injection", "SUSPECTED"),
    "WS-INJ-002": ("CWE-94", "A03:2021 - Injection", "SUSPECTED"),
    "WS-TIME-001": ("CWE-89", "A03:2021 - Injection", "SUSPECTED"),
    "WS-AUTH-001": ("CWE-287", "A07:2021 - Identification and Authentication Failures", "CONFIRMED"),
    "WS-AC-001": ("CWE-639", "A01:2021 - Broken Access Control", "SUSPECTED"),
    "WS-CSRF-001": ("CWE-352", "A01:2021 - Broken Access Control", "SUSPECTED"),
    "WS-HDR-001": ("CWE-693", "A05:2021 - Security Misconfiguration", "CONFIRMED"),
    "WS-CKI-001": ("CWE-614", "A05:2021 - Security Misconfiguration", "CONFIRMED"),
    "WS-CORS-001": ("CWE-942", "A05:2021 - Security Misconfiguration", "CONFIRMED"),
    "WS-TLS-001": ("CWE-326", "A02:2021 - Cryptographic Failures", "CONFIRMED"),
    "WS-PATH-001": ("CWE-22", "A01:2021 - Broken Access Control", "SUSPECTED"),
    "WS-UPL-001": ("CWE-434", "A04:2021 - Insecure Design", "SUSPECTED"),
    "WS-INFO-001": ("CWE-200", "A05:2021 - Security Misconfiguration", "CONFIRMED"),
    "WS-CFG-001": ("CWE-538", "A05:2021 - Security Misconfiguration", "CONFIRMED"),
    "WS-API-001": ("CWE-200", "A05:2021 - Security Misconfiguration", "CONFIRMED"),
    "WS-API-002": ("CWE-213", "A01:2021 - Broken Access Control", "SUSPECTED"),
}


@dataclass
class NormalizedFinding:
    fingerprint: str
    title: str
    cwe: str
    owasp_category: str
    severity: str
    confidence_score: float
    verification_status: str  # CONFIRMED | SUSPECTED | INFO
    affected_url: str
    http_method: str
    parameter_name: Optional[str]
    detection_engine: str  # webqila | zap | nuclei
    detector_code: str
    category: str
    description: str
    evidence_type: str
    evidence_title: str
    evidence_content: str
    detection_explanation: str
    reproduction_notes: str
    remediation: str
    detected_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    )
    corroborating_engines: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.corroborating_engines:
            self.corroborating_engines = [self.detection_engine]


def compute_canonical_fingerprint(
    target_id: int,
    *,
    cwe: str,
    http_method: str,
    endpoint_url: str,
    parameter_name: Optional[str] = None,
    detector_code: Optional[str] = None,
) -> str:
    """Stable SHA-256 fingerprint for cross-engine deduplication."""
    try:
        canonical = normalize_url(endpoint_url)
    except ValueError:
        canonical = endpoint_url.strip()
    dedup_key = cwe.upper() if cwe and cwe != "CWE-0" else (detector_code or "UNKNOWN").upper()
    material = "|".join(
        [
            str(target_id),
            dedup_key,
            http_method.upper(),
            canonical,
            (parameter_name or "").lower(),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def normalize_raw_finding(
    target_id: int,
    raw: RawFinding,
    *,
    detection_engine: str = "webqila",
) -> NormalizedFinding:
    """Convert a native detector RawFinding into the canonical NormalizedFinding schema."""
    cwe, owasp, default_verif = DETECTOR_METADATA.get(
        raw.detector_code, ("CWE-0", "A05:2021 - Security Misconfiguration", "SUSPECTED")
    )
    verif = default_verif if raw.severity != "INFO" else "INFO"
    fp = compute_canonical_fingerprint(
        target_id,
        cwe=cwe,
        http_method=raw.http_method,
        endpoint_url=raw.endpoint_url,
        parameter_name=raw.parameter_name,
        detector_code=raw.detector_code,
    )
    explanation = (
        f"Rule {raw.detector_code} ({detection_engine}) identified {raw.title.lower()} "
        f"on {raw.http_method} {raw.endpoint_url} with {int(round(raw.confidence_score * 100))}% confidence."
    )
    repro = (
        f"Authorized verification: send a safe {raw.http_method} request to {raw.endpoint_url} "
        f"and inspect {raw.evidence_title or 'the response headers/body'} for the reported indicator."
    )
    return NormalizedFinding(
        fingerprint=fp,
        title=raw.title,
        cwe=cwe,
        owasp_category=owasp,
        severity=raw.severity.upper(),
        confidence_score=max(0.0, min(1.0, float(raw.confidence_score))),
        verification_status=verif,
        affected_url=raw.endpoint_url,
        http_method=raw.http_method.upper(),
        parameter_name=raw.parameter_name,
        detection_engine=detection_engine,
        detector_code=raw.detector_code,
        category=raw.vulnerability_category,
        description=raw.description,
        evidence_type=raw.evidence_type,
        evidence_title=raw.evidence_title,
        evidence_content=raw.evidence_content,
        detection_explanation=explanation,
        reproduction_notes=repro,
        remediation=raw.remediation,
    )


def deduplicate_findings(findings: Iterable[NormalizedFinding]) -> List[NormalizedFinding]:
    """Deduplicate findings by fingerprint across engines while retaining corroborating engine attribution."""
    merged: Dict[str, NormalizedFinding] = {}
    for item in findings:
        existing = merged.get(item.fingerprint)
        if existing is None:
            merged[item.fingerprint] = item
            continue
        for eng in item.corroborating_engines:
            if eng not in existing.corroborating_engines:
                existing.corroborating_engines.append(eng)
        # Upgrade confidence / verification status if a corroborating engine provides stronger signal
        if VERIFICATION_RANK.get(item.verification_status, 0) > VERIFICATION_RANK.get(existing.verification_status, 0):
            existing.verification_status = item.verification_status
        if item.confidence_score > existing.confidence_score:
            existing.confidence_score = item.confidence_score
        # Slight corroboration boost when multiple independent engines agree
        if len(existing.corroborating_engines) > 1:
            existing.confidence_score = min(0.99, round(existing.confidence_score + 0.05, 2))
    return sorted(
        merged.values(),
        key=lambda f: (-SEVERITY_WEIGHT.get(f.severity, 0), -f.confidence_score, f.title),
    )


def compute_risk_score(findings: Iterable[NormalizedFinding]) -> Dict[str, object]:
    """Transparent 0-100 posture risk score derived from severity, confidence, and verification status."""
    raw_total = 0.0
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        sev = f.severity.upper()
        counts[sev] = counts.get(sev, 0) + 1
        verif_factor = 1.0 if f.verification_status == "CONFIRMED" else (0.75 if f.verification_status == "SUSPECTED" else 0.25)
        raw_total += SEVERITY_WEIGHT.get(sev, 0.0) * max(0.3, f.confidence_score) * verif_factor

    score = min(100, int(round(raw_total)))
    if score >= 75:
        band = "CRITICAL"
    elif score >= 50:
        band = "HIGH"
    elif score >= 25:
        band = "MEDIUM"
    elif score > 0:
        band = "LOW"
    else:
        band = "NONE"

    return {"score": score, "band": band, "counts": counts}
