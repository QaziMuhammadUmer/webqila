"""Unified WebQila scan orchestrator coordinating native, OWASP ZAP, and Nuclei engines."""

from __future__ import annotations

from dataclasses import dataclass, field
import time
from typing import Any, Dict, List, Optional, Sequence, Set

from scanners.webqila.adapters.nuclei_adapter import check_nuclei_availability, run_nuclei_scan
from scanners.webqila.adapters.zap_adapter import check_zap_availability, run_zap_scan
from scanners.webqila.auth_session import AuthSession
from scanners.webqila.normalization import (
    NormalizedFinding,
    compute_risk_score,
    deduplicate_findings,
)
from scanners.webqila.runner import HttpFetcher, ScanExecutionReport, run_scan
from scanners.webqila.scope import ScopePolicy

SUPPORTED_ENGINES = ("webqila", "zap", "nuclei", "combined")


@dataclass
class EngineRunSummary:
    engine: str
    status: str  # COMPLETED | UNAVAILABLE | ERROR | SKIPPED
    duration_ms: int
    findings_count: int
    message: str


@dataclass
class OrchestratedScanResult:
    target_id: int
    base_url: str
    requested_mode: str
    native_report: Optional[ScanExecutionReport] = None
    findings: List[NormalizedFinding] = field(default_factory=list)
    engine_summaries: List[EngineRunSummary] = field(default_factory=list)
    risk_score: Dict[str, object] = field(default_factory=lambda: {"score": 0, "band": "NONE", "counts": {}})


def get_engine_statuses() -> List[Dict[str, Any]]:
    """Return honest real-time availability for WebQila, OWASP ZAP, and ProjectDiscovery Nuclei."""
    zap_ok, zap_msg = check_zap_availability()
    nuclei_ok, nuclei_msg = check_nuclei_availability()
    return [
        {
            "engine": "webqila",
            "name": "WebQila Native Engine",
            "available": True,
            "status": "AVAILABLE",
            "license": "Proprietary / Project Internal",
            "details": "Built-in DNS-pinned crawler and 17 non-destructive HTTP/API/TLS detectors.",
        },
        {
            "engine": "zap",
            "name": "OWASP ZAP Adapter",
            "available": zap_ok,
            "status": "AVAILABLE" if zap_ok else "UNAVAILABLE",
            "license": "Apache-2.0 (external, not bundled)",
            "details": zap_msg,
        },
        {
            "engine": "nuclei",
            "name": "ProjectDiscovery Nuclei Adapter",
            "available": nuclei_ok,
            "status": "AVAILABLE" if nuclei_ok else "UNAVAILABLE",
            "license": "MIT (external, not bundled)",
            "details": nuclei_msg,
        },
    ]


def run_orchestrated_scan(
    *,
    target_id: int,
    base_url: str,
    policy: ScopePolicy,
    engine_mode: str = "webqila",
    enabled_categories: Sequence[str] = (),
    disabled_detector_codes: Optional[Set[str]] = None,
    max_pages: int = 25,
    max_depth: int = 3,
    max_requests_per_sec: int = 5,
    request_timeout_sec: float = 10.0,
    max_duration_sec: Optional[float] = None,
    session: Optional[AuthSession] = None,
    should_cancel: Optional[Any] = None,
    on_progress: Optional[Any] = None,
    fetcher: Optional[HttpFetcher] = None,
) -> OrchestratedScanResult:
    """Coordinate requested engine(s), normalize outputs, deduplicate cross-engine findings, and score risk."""
    mode = (engine_mode or "webqila").strip().lower()
    if mode not in SUPPORTED_ENGINES:
        mode = "webqila"

    run_native = mode in {"webqila", "combined"}
    run_zap = mode in {"zap", "combined"}
    run_nuclei = mode in {"nuclei", "combined"}

    result = OrchestratedScanResult(target_id=target_id, base_url=base_url, requested_mode=mode)
    collected: List[NormalizedFinding] = []

    if run_native:
        t0 = time.monotonic()
        native = run_scan(
            target_id=target_id,
            base_url=base_url,
            policy=policy,
            enabled_categories=enabled_categories,
            disabled_detector_codes=disabled_detector_codes,
            max_pages=max_pages,
            max_depth=max_depth,
            max_requests_per_sec=max_requests_per_sec,
            request_timeout_sec=request_timeout_sec,
            max_duration_sec=max_duration_sec,
            session=session,
            should_cancel=should_cancel,
            on_progress=on_progress,
            fetcher=fetcher,
        )
        dur = int((time.monotonic() - t0) * 1000)
        result.native_report = native
        collected.extend(native.normalized_findings)
        if native.cancelled:
            status = "CANCELLED"
        elif native.timed_out:
            status = "ERROR"
        elif native.pages_visited == 0 and native.errors:
            status = "ERROR"
        else:
            status = "COMPLETED"
        result.engine_summaries.append(
            EngineRunSummary(
                engine="webqila",
                status=status,
                duration_ms=dur,
                findings_count=len(native.normalized_findings),
                message=f"Crawled {native.pages_visited} page(s), discovered {len(native.endpoints)} endpoint(s).",
            )
        )

    if run_zap:
        t0 = time.monotonic()
        zap_res = run_zap_scan(
            target_id=target_id,
            base_url=base_url,
            policy=policy,
            timeout_sec=max(5.0, min(request_timeout_sec, 60.0)),
        )
        dur = int((time.monotonic() - t0) * 1000)
        collected.extend(zap_res.findings)
        result.engine_summaries.append(
            EngineRunSummary(
                engine="zap",
                status=zap_res.status,
                duration_ms=dur,
                findings_count=len(zap_res.findings),
                message=zap_res.message,
            )
        )

    if run_nuclei:
        t0 = time.monotonic()
        nuc_res = run_nuclei_scan(
            target_id=target_id,
            base_url=base_url,
            policy=policy,
            rate_limit=max_requests_per_sec,
            timeout_sec=max(15.0, min(request_timeout_sec * 6, 180.0)),
        )
        dur = int((time.monotonic() - t0) * 1000)
        collected.extend(nuc_res.findings)
        result.engine_summaries.append(
            EngineRunSummary(
                engine="nuclei",
                status=nuc_res.status,
                duration_ms=dur,
                findings_count=len(nuc_res.findings),
                message=nuc_res.message,
            )
        )

    result.findings = deduplicate_findings(collected)
    result.risk_score = compute_risk_score(result.findings)
    return result
