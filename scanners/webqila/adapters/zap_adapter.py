"""Optional OWASP ZAP integration adapter (strictly non-mandatory, isolated, normalized).

Licensing note: OWASP ZAP is licensed under Apache-2.0. WebQila does not bundle or
redistribute ZAP; operators install ZAP separately and connect to an authorized instance.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
import shutil
from typing import Any, Dict, Iterable, List, Optional
from urllib.error import URLError
from urllib.parse import urlencode, urlparse
from urllib.request import Request, build_opener

from scanners.webqila.normalization import (
    NormalizedFinding,
    compute_canonical_fingerprint,
)
from scanners.webqila.scope import ScopePolicy, normalize_url

_ZAP_RISK_TO_SEVERITY = {
    "3": "HIGH",
    "2": "MEDIUM",
    "1": "LOW",
    "0": "INFO",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "informational": "INFO",
}

_ZAP_CONFIDENCE_SCORE = {
    "3": 0.92,
    "2": 0.78,
    "1": 0.58,
    "high": 0.92,
    "medium": 0.78,
    "low": 0.58,
}


@dataclass
class AdapterResult:
    engine: str
    available: bool
    status: str  # COMPLETED | UNAVAILABLE | ERROR
    findings: List[NormalizedFinding] = field(default_factory=list)
    message: str = ""
    raw_count: int = 0
    version: Optional[str] = None


def get_zap_version(api_url: str, api_key: str = "", timeout_sec: float = 5.0) -> Optional[str]:
    """Query an authorized ZAP daemon API for its installed version string."""
    params: Dict[str, str] = {}
    if api_key:
        params["apikey"] = api_key
    qs = f"?{urlencode(params)}" if params else ""
    req = Request(f"{api_url.rstrip('/')}/JSON/core/view/version/{qs}", method="GET")
    try:
        with build_opener().open(req, timeout=timeout_sec) as resp:
            data = json.loads(resp.read(16_384).decode("utf-8", errors="replace"))
            ver = data.get("version") if isinstance(data, dict) else None
            return str(ver) if ver else None
    except (URLError, TimeoutError, OSError, ValueError):
        return None


def _get_zap_env(new_name: str, old_name: str) -> str:
    if new_name in os.environ:
        return os.environ[new_name]
    if old_name in os.environ:
        return os.environ[old_name]
    return ""


def check_zap_availability(api_url: Optional[str] = None) -> tuple[bool, str]:
    """Check whether an external OWASP ZAP API endpoint or binary is available."""
    configured_url = (api_url or _get_zap_env("WEBQILA_ZAP_API_URL", "WEBSENTRY_ZAP_API_URL")).strip()
    if configured_url:
        parsed = urlparse(configured_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return False, "WEBQILA_ZAP_API_URL is invalid."
        return True, f"Configured ZAP API endpoint: {parsed.scheme}://{parsed.netloc}"
    for candidate in ("zaproxy", "zap.sh", "zap-cli"):
        if shutil.which(candidate):
            return True, f"Detected local ZAP binary '{candidate}' (API URL still required for headless scans)."
    return False, "OWASP ZAP is not installed or WEBQILA_ZAP_API_URL is not configured."


def normalize_zap_alerts(
    target_id: int,
    alerts: Iterable[Dict[str, Any]],
    policy: ScopePolicy,
) -> List[NormalizedFinding]:
    """Normalize OWASP ZAP alert JSON records into WebQila NormalizedFinding objects."""
    normalized: List[NormalizedFinding] = []
    for alert in alerts:
        raw_url = str(alert.get("url") or "").strip()
        if not raw_url:
            continue
        try:
            canon_url = normalize_url(raw_url)
        except ValueError:
            continue
        ok, _ = policy.is_in_scope(canon_url, resolve_dns=False)
        if not ok:
            continue
        cwe_num = str(alert.get("cweid") or "").strip()
        cwe = f"CWE-{cwe_num}" if cwe_num.isdigit() and int(cwe_num) > 0 else "CWE-0"
        risk_key = str(alert.get("riskcode", alert.get("risk", "2"))).strip().lower()
        severity = _ZAP_RISK_TO_SEVERITY.get(risk_key, "MEDIUM")
        conf_key = str(alert.get("confidence", "2")).strip().lower()
        confidence = _ZAP_CONFIDENCE_SCORE.get(conf_key, 0.72)
        verif = "CONFIRMED" if confidence >= 0.9 else ("INFO" if severity == "INFO" else "SUSPECTED")
        method = str(alert.get("method") or "GET").upper()
        param = str(alert.get("param") or "").strip() or None
        plugin_id = str(alert.get("pluginId") or "ZAP")
        title = str(alert.get("alert") or alert.get("name") or "ZAP Security Alert")

        fp = compute_canonical_fingerprint(
            target_id,
            cwe=cwe,
            http_method=method,
            endpoint_url=canon_url,
            parameter_name=param,
            detector_code=f"ZAP-{plugin_id}",
        )
        evidence_text = str(alert.get("evidence") or "")[:400]
        normalized.append(
            NormalizedFinding(
                fingerprint=fp,
                title=title[:255],
                cwe=cwe,
                owasp_category="OWASP ZAP Finding",
                severity=severity,
                confidence_score=confidence,
                verification_status=verif,
                affected_url=canon_url,
                http_method=method,
                parameter_name=param,
                detection_engine="zap",
                detector_code=f"ZAP-{plugin_id}",
                category="EXTERNAL_ZAP",
                description=str(alert.get("description") or title)[:1000],
                evidence_type="HTTP_RESPONSE",
                evidence_title="OWASP ZAP alert evidence",
                evidence_content=evidence_text or f"Reported by OWASP ZAP plugin {plugin_id} on {canon_url}",
                detection_explanation=f"External engine OWASP ZAP (plugin {plugin_id}) flagged {title}.",
                reproduction_notes=f"Re-verify using authorized {method} request to {canon_url}"
                + (f" (parameter: {param})." if param else "."),
                remediation=str(alert.get("solution") or "Review the finding and apply recommended hardening.")[:1000],
            )
        )
    return normalized


def run_zap_scan(
    *,
    target_id: int,
    base_url: str,
    policy: ScopePolicy,
    api_url: Optional[str] = None,
    api_key: Optional[str] = None,
    timeout_sec: float = 15.0,
) -> AdapterResult:
    """Query an authorized OWASP ZAP daemon API for alerts matching target scope.

    Never fakes results when ZAP is unavailable. Only fetches alerts scoped to target_url.
    """
    configured_url = (api_url or _get_zap_env("WEBQILA_ZAP_API_URL", "WEBSENTRY_ZAP_API_URL")).strip().rstrip("/")
    if not configured_url:
        _, reason = check_zap_availability(api_url)
        return AdapterResult(engine="zap", available=False, status="UNAVAILABLE", message=reason)

    parsed_api = urlparse(configured_url)
    if parsed_api.scheme not in {"http", "https"} or not parsed_api.hostname:
        return AdapterResult(
            engine="zap",
            available=False,
            status="UNAVAILABLE",
            message="Invalid WEBQILA_ZAP_API_URL configuration.",
        )

    key = api_key if api_key is not None else _get_zap_env("WEBQILA_ZAP_API_KEY", "WEBSENTRY_ZAP_API_KEY")
    version = get_zap_version(configured_url, key, timeout_sec=min(timeout_sec, 5.0))
    if not version:
        return AdapterResult(
            engine="zap",
            available=False,
            status="UNAVAILABLE",
            message="Configured ZAP API did not return a valid version response.",
        )

    params: Dict[str, str] = {"baseurl": base_url, "start": "0", "count": "200"}
    if key:
        params["apikey"] = key

    alerts_endpoint = f"{configured_url}/JSON/core/view/alerts/?{urlencode(params)}"
    opener = build_opener()
    req = Request(alerts_endpoint, method="GET", headers={"Accept": "application/json"})
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            payload = json.loads(resp.read(2_000_000).decode("utf-8", errors="replace"))
    except (URLError, TimeoutError, OSError, ValueError) as exc:
        return AdapterResult(
            engine="zap",
            available=False,
            status="ERROR",
            version=version,
            message=f"Unable to retrieve alerts from configured ZAP API: {exc}",
        )

    raw_alerts = payload.get("alerts", []) if isinstance(payload, dict) else []
    normalized = normalize_zap_alerts(target_id, raw_alerts, policy)
    return AdapterResult(
        engine="zap",
        available=True,
        status="COMPLETED",
        findings=normalized,
        raw_count=len(raw_alerts),
        version=version,
        message=f"Retrieved {len(normalized)} in-scope finding(s) from OWASP ZAP {version}.",
    )
