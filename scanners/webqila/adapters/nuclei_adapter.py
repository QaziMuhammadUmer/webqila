"""Optional ProjectDiscovery Nuclei integration adapter (isolated subprocess, allowlisted flags).

Licensing note: ProjectDiscovery Nuclei is licensed under MIT. WebQila does not bundle or
redistribute Nuclei; operators install Nuclei independently and ensure authorized template use.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import shutil
import subprocess
from typing import Any, Dict, Iterable, List, Optional

from scanners.webqila.normalization import (
    NormalizedFinding,
    compute_canonical_fingerprint,
)
from scanners.webqila.scope import ScopePolicy, normalize_url

_ALLOWED_SEVERITIES = {"info", "low", "medium", "high", "critical"}
_NUCLEI_SEV_MAP = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
}


@dataclass
class NucleiAdapterResult:
    engine: str
    available: bool
    status: str  # COMPLETED | UNAVAILABLE | ERROR
    findings: List[NormalizedFinding] = field(default_factory=list)
    message: str = ""
    raw_count: int = 0
    version: Optional[str] = None


def get_nuclei_version(binary_path: Optional[str] = None) -> Optional[str]:
    """Verify installed Nuclei version via shell=False with strict timeout."""
    exe = binary_path or shutil.which("nuclei")
    if not exe or not shutil.which(exe):
        return None
    try:
        proc = subprocess.run(
            [exe, "-version"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        for line in output.splitlines():
            clean = line.strip()
            if clean:
                return clean[:80]
    except (subprocess.TimeoutExpired, OSError):
        return None
    return None


def check_nuclei_availability(binary_path: Optional[str] = None) -> tuple[bool, str]:
    """Check whether the Nuclei CLI binary is installed on PATH or at the explicit path."""
    path = binary_path or shutil.which("nuclei")
    if path and shutil.which(path):
        ver = get_nuclei_version(path)
        if ver:
            return True, f"Detected Nuclei binary: {path} ({ver})"
        return True, f"Detected Nuclei binary: {path} (version probe returned no output)"
    return False, "ProjectDiscovery Nuclei binary ('nuclei') is not installed on this host."


def normalize_nuclei_jsonl(
    target_id: int,
    lines: Iterable[str],
    policy: ScopePolicy,
) -> List[NormalizedFinding]:
    """Parse Nuclei JSONL output into WebQila NormalizedFinding objects scoped to target policy."""
    findings: List[NormalizedFinding] = []
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        try:
            rec: Dict[str, Any] = json.loads(line)
        except ValueError:
            continue
        matched_url = str(rec.get("matched-at") or rec.get("host") or "").strip()
        if not matched_url:
            continue
        try:
            canon_url = normalize_url(matched_url)
        except ValueError:
            continue
        ok, _ = policy.is_in_scope(canon_url, resolve_dns=False)
        if not ok:
            continue

        info = rec.get("info") if isinstance(rec.get("info"), dict) else {}
        classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
        cwe_list = classification.get("cwe-id") or []
        cwe = str(cwe_list[0]).upper() if isinstance(cwe_list, list) and cwe_list else "CWE-0"
        if not cwe.startswith("CWE-"):
            cwe = "CWE-0"

        sev_raw = str(info.get("severity") or "info").strip().lower()
        severity = _NUCLEI_SEV_MAP.get(sev_raw, "INFO")
        template_id = str(rec.get("template-id") or "nuclei-finding")
        title = str(info.get("name") or template_id)
        verif = "INFO" if severity == "INFO" else "SUSPECTED"
        fp = compute_canonical_fingerprint(
            target_id,
            cwe=cwe,
            http_method="GET",
            endpoint_url=canon_url,
            detector_code=f"NUCLEI-{template_id}",
        )
        extracted = rec.get("extracted-results")
        ev_text = ", ".join(str(x) for x in extracted[:5]) if isinstance(extracted, list) else ""
        findings.append(
            NormalizedFinding(
                fingerprint=fp,
                title=title[:255],
                cwe=cwe,
                owasp_category="Nuclei Template Finding",
                severity=severity,
                confidence_score=0.80 if severity != "INFO" else 0.70,
                verification_status=verif,
                affected_url=canon_url,
                http_method="GET",
                parameter_name=None,
                detection_engine="nuclei",
                detector_code=f"NUCLEI-{template_id}",
                category="EXTERNAL_NUCLEI",
                description=str(info.get("description") or title)[:1000],
                evidence_type="HTTP_RESPONSE",
                evidence_title=f"Nuclei template '{template_id}'",
                evidence_content=(ev_text or f"Matched by Nuclei template {template_id} at {canon_url}")[:400],
                detection_explanation=f"External engine Nuclei matched template '{template_id}' on {canon_url}.",
                reproduction_notes=f"Authorized verification: review Nuclei template '{template_id}' checks against {canon_url}.",
                remediation=str(info.get("remediation") or "Review the template finding and apply appropriate hardening.")[:1000],
            )
        )
    return findings


def run_nuclei_scan(
    *,
    target_id: int,
    base_url: str,
    policy: ScopePolicy,
    rate_limit: int = 5,
    timeout_sec: float = 60.0,
    severities: Optional[List[str]] = None,
    binary_path: Optional[str] = None,
) -> NucleiAdapterResult:
    """Run Nuclei via shell=False with strict allowlisted flags against an authorized in-scope URL."""
    available, avail_msg = check_nuclei_availability(binary_path)
    if not available:
        return NucleiAdapterResult(engine="nuclei", available=False, status="UNAVAILABLE", message=avail_msg)

    ok_scope, scope_reason = policy.is_in_scope(base_url, resolve_dns=True)
    if not ok_scope:
        return NucleiAdapterResult(
            engine="nuclei",
            available=True,
            status="ERROR",
            message=f"Target blocked by scope policy: {scope_reason}",
        )

    exe = binary_path or shutil.which("nuclei") or "nuclei"
    detected_version = get_nuclei_version(exe)
    safe_rate = max(1, min(int(rate_limit), 20))
    safe_timeout = max(5, min(int(timeout_sec), 300))
    sev_filter = [s.lower() for s in (severities or ["low", "medium", "high", "critical"]) if s.lower() in _ALLOWED_SEVERITIES]
    if not sev_filter:
        sev_filter = ["medium", "high", "critical"]

    # Strictly allowlisted flags, no shell interpretation
    cmd = [
        exe,
        "-u",
        base_url,
        "-jsonl",
        "-silent",
        "-no-color",
        "-rate-limit",
        str(safe_rate),
        "-timeout",
        "10",
        "-severity",
        ",".join(sev_filter),
    ]
    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            timeout=safe_timeout,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        return NucleiAdapterResult(
            engine="nuclei",
            available=True,
            status="ERROR",
            version=detected_version,
            message=f"Nuclei execution failed or timed out: {exc}",
        )

    lines = (proc.stdout or "").splitlines()
    normalized = normalize_nuclei_jsonl(target_id, lines, policy)
    return NucleiAdapterResult(
        engine="nuclei",
        available=True,
        status="COMPLETED",
        findings=normalized,
        raw_count=len([ln for ln in lines if ln.strip()]),
        version=detected_version,
        message=f"Nuclei ({detected_version or 'unknown version'}) completed with {len(normalized)} in-scope finding(s).",
    )
