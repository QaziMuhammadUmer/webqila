"""Safe, non-destructive WebQila scan runner using DNS-pinned HTTP, recursive crawling, and modular detectors."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import time
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

from scanners.webqila.advanced_detectors import ADVANCED_DETECTORS
from scanners.webqila.auth_session import AuthSession
from scanners.webqila.crawler import extract_js_endpoints, extract_links_and_forms, extract_query_param_names
from scanners.webqila.detectors import (
    DEFAULT_DETECTORS,
    BaseDetector,
    HttpResponseSample,
    RawFinding,
    compute_finding_fingerprint,
)
from scanners.webqila.http_client import (
    FetchedHttpResponse,
    pinned_http_request,
    sanitize_body_snippet,
    sanitize_headers_for_evidence,
)
from scanners.webqila.normalization import (
    NormalizedFinding,
    compute_risk_score,
    deduplicate_findings,
    normalize_raw_finding,
)
from scanners.webqila.scope import ScopePolicy, endpoint_hash, normalize_url

ALL_DETECTORS: Tuple[BaseDetector, ...] = DEFAULT_DETECTORS + ADVANCED_DETECTORS

DETECTOR_CATEGORY_MAP: Dict[str, str] = {
    d.detector_code: d.category for d in ALL_DETECTORS
}


@dataclass
class DiscoveredEndpointRecord:
    canonical_url: str
    normalized_path: str
    http_method: str
    endpoint_hash: str
    status_code: int
    content_type: str


@dataclass
class TestExecutionRecord:
    detector_code: str
    endpoint_url: str
    status: str  # PASSED | VULNERABLE | ERROR | SKIPPED (matches chk_exec_status)
    duration_ms: int
    finding_count: int
    sanitized_request: str
    sanitized_response: str
    error_message: Optional[str] = None


@dataclass
class RecordedFinding:
    fingerprint: str
    endpoint_url: str
    finding: RawFinding


@dataclass
class ScanExecutionReport:
    target_id: int
    base_url: str
    pages_visited: int = 0
    endpoints: List[DiscoveredEndpointRecord] = field(default_factory=list)
    executions: List[TestExecutionRecord] = field(default_factory=list)
    findings: List[RecordedFinding] = field(default_factory=list)
    normalized_findings: List[NormalizedFinding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    risk_score: Dict[str, object] = field(default_factory=lambda: {"score": 0, "band": "NONE", "counts": {}})
    cancelled: bool = False
    timed_out: bool = False
    crawl_coverage: Dict[str, int] = field(default_factory=dict)


HttpFetcher = Callable[[str, float, ScopePolicy], FetchedHttpResponse]


def default_safe_http_fetch(
    url: str,
    timeout_sec: float,
    policy: ScopePolicy,
    *,
    session: Optional[AuthSession] = None,
) -> FetchedHttpResponse:
    """Perform a DNS-pinned, non-destructive HTTP GET with full SSRF and redirect enforcement."""
    return pinned_http_request(
        url,
        method="GET",
        session=session,
        timeout_sec=timeout_sec,
        policy=policy,
    )


def run_scan(
    *,
    target_id: int,
    base_url: str,
    policy: ScopePolicy,
    enabled_categories: Sequence[str],
    disabled_detector_codes: Optional[Set[str]] = None,
    max_pages: int = 25,
    max_depth: int = 3,
    max_requests_per_sec: int = 5,
    request_timeout_sec: float = 10.0,
    max_duration_sec: Optional[float] = None,
    session: Optional[AuthSession] = None,
    should_cancel: Optional[Callable[[], bool]] = None,
    on_progress: Optional[Callable[[int], None]] = None,
    fetcher: Optional[HttpFetcher] = None,
) -> ScanExecutionReport:
    """Recursively crawl in-scope endpoints with cancellation, timeout, progress, and coverage reporting."""
    disabled = disabled_detector_codes or set()
    enabled_set = set(enabled_categories)
    active_detectors = [
        d
        for d in ALL_DETECTORS
        if (d.category or DETECTOR_CATEGORY_MAP.get(d.detector_code, "")) in enabled_set
        and d.detector_code not in disabled
    ]

    report = ScanExecutionReport(target_id=target_id, base_url=base_url)
    min_interval = 1.0 / max(1, min(max_requests_per_sec, 50))
    last_req_ts = 0.0
    scan_started_ts = time.monotonic()
    bounded_max_pages = max(1, min(max_pages, 500))
    bounded_max_depth = max(0, min(max_depth, 8))

    start_url = normalize_url(base_url)
    ok_start, start_reason = policy.is_in_scope(start_url, resolve_dns=fetcher is None)
    if not ok_start:
        report.errors.append(f"Target blocked by scope policy: {start_reason}")
        return report

    queue: deque[Tuple[str, int]] = deque([(start_url, 0)])
    visited: Set[str] = set()
    seen_fingerprints: Set[str] = set()
    seen_endpoint_hashes: Set[str] = set()
    raw_normalized: List[NormalizedFinding] = []
    discovered_params: Set[str] = set()
    forms_count = 0
    api_hints_count = 0
    js_routes_count = 0

    def _fetch(target_url: str) -> FetchedHttpResponse:
        if fetcher is not None:
            return fetcher(target_url, request_timeout_sec, policy)
        return default_safe_http_fetch(target_url, request_timeout_sec, policy, session=session)

    while queue and report.pages_visited < bounded_max_pages:
        if should_cancel and should_cancel():
            report.cancelled = True
            report.errors.append("Scan cancelled by operator request.")
            break
        if max_duration_sec is not None and (time.monotonic() - scan_started_ts) >= max_duration_sec:
            report.timed_out = True
            report.errors.append(f"Scan exceeded maximum allowed duration ({max_duration_sec}s).")
            break

        current_url, depth = queue.popleft()
        if current_url in visited:
            continue
        visited.add(current_url)
        discovered_params.update(extract_query_param_names(current_url))

        if fetcher is None:
            now = time.monotonic()
            wait_s = min_interval - (now - last_req_ts)
            if wait_s > 0:
                time.sleep(wait_s)
            last_req_ts = time.monotonic()

        try:
            resp = _fetch(current_url)
        except Exception as exc:  # noqa: BLE001 — record per-page error and continue crawl
            report.errors.append(str(exc))
            continue

        report.pages_visited += 1
        if on_progress:
            pct = min(95, 10 + int((report.pages_visited / bounded_max_pages) * 80))
            on_progress(pct)

        parsed = urlparse(resp.url)
        norm_path = parsed.path or "/"
        ep_hash = endpoint_hash(getattr(resp, "method", "GET"), resp.url)
        content_type = ""
        for hk, hv in resp.headers.items():
            if hk.lower() == "content-type":
                content_type = hv.split(";")[0].strip().lower()
                break

        if ep_hash not in seen_endpoint_hashes:
            seen_endpoint_hashes.add(ep_hash)
            report.endpoints.append(
                DiscoveredEndpointRecord(
                    canonical_url=resp.url,
                    normalized_path=norm_path,
                    http_method=getattr(resp, "method", "GET"),
                    endpoint_hash=ep_hash,
                    status_code=resp.status_code,
                    content_type=content_type or "unknown",
                )
            )

        if "html" in content_type or "<html" in resp.body[:512].lower():
            if session and not session.is_expired():
                session.extract_csrf_from_html(resp.body)
            extraction = extract_links_and_forms(resp.url, resp.body, policy)
            discovered_params.update(extraction.query_params)
            if depth < bounded_max_depth:
                for link in extraction.links:
                    if link not in visited and len(visited) + len(queue) < bounded_max_pages * 3:
                        queue.append((link, depth + 1))
                for script_url in extraction.script_urls[:10]:
                    if script_url not in visited and len(visited) + len(queue) < bounded_max_pages * 3:
                        queue.append((script_url, depth + 1))
            for api_ep in extraction.api_endpoints:
                a_hash = endpoint_hash("GET", api_ep)
                if a_hash not in seen_endpoint_hashes:
                    seen_endpoint_hashes.add(a_hash)
                    api_hints_count += 1
                    a_parsed = urlparse(api_ep)
                    report.endpoints.append(
                        DiscoveredEndpointRecord(
                            canonical_url=api_ep,
                            normalized_path=a_parsed.path or "/",
                            http_method="GET",
                            endpoint_hash=a_hash,
                            status_code=0,
                            content_type="api-hint",
                        )
                    )
                    if depth < bounded_max_depth and api_ep not in visited and len(visited) + len(queue) < bounded_max_pages * 3:
                        queue.append((api_ep, depth + 1))
            for form in extraction.forms:
                f_hash = endpoint_hash(form.method, form.action_url)
                if f_hash not in seen_endpoint_hashes:
                    seen_endpoint_hashes.add(f_hash)
                    forms_count += 1
                    f_parsed = urlparse(form.action_url)
                    report.endpoints.append(
                        DiscoveredEndpointRecord(
                            canonical_url=form.action_url,
                            normalized_path=f_parsed.path or "/",
                            http_method=form.method,
                            endpoint_hash=f_hash,
                            status_code=0,
                            content_type="form",
                        )
                    )
        elif "javascript" in content_type or norm_path.lower().endswith(".js"):
            js_eps = extract_js_endpoints(resp.url, resp.body, policy)
            for api_ep in js_eps:
                a_hash = endpoint_hash("GET", api_ep)
                if a_hash not in seen_endpoint_hashes:
                    seen_endpoint_hashes.add(a_hash)
                    js_routes_count += 1
                    a_parsed = urlparse(api_ep)
                    report.endpoints.append(
                        DiscoveredEndpointRecord(
                            canonical_url=api_ep,
                            normalized_path=a_parsed.path or "/",
                            http_method="GET",
                            endpoint_hash=a_hash,
                            status_code=0,
                            content_type="js-route",
                        )
                    )

        sample = HttpResponseSample(
            url=resp.url,
            method=getattr(resp, "method", "GET"),
            status_code=resp.status_code,
            headers=resp.headers,
            cookie_headers=resp.cookie_headers,
            body=resp.body,
            is_authenticated_request=bool(session and session.is_configured() and not session.is_expired()),
            tls_version=getattr(resp, "tls_version", None),
        )
        sanitized_req = f"{sample.method} {parsed.path or '/'}{'?' + parsed.query if parsed.query else ''} HTTP/1.1"
        safe_headers = sanitize_headers_for_evidence(resp.headers)
        sanitized_resp = f"HTTP {resp.status_code} | headers={safe_headers} | body={sanitize_body_snippet(resp.body, 220)}"

        for detector in active_detectors:
            t_det = time.monotonic()
            try:
                findings = detector.analyze(sample)
                dur_ms = int((time.monotonic() - t_det) * 1000)
                exec_status = "VULNERABLE" if findings else "PASSED"
                report.executions.append(
                    TestExecutionRecord(
                        detector_code=detector.detector_code,
                        endpoint_url=resp.url,
                        status=exec_status,
                        duration_ms=dur_ms,
                        finding_count=len(findings),
                        sanitized_request=sanitized_req,
                        sanitized_response=sanitized_resp,
                    )
                )
                for f in findings:
                    fp = compute_finding_fingerprint(target_id, f)
                    if fp not in seen_fingerprints:
                        seen_fingerprints.add(fp)
                        report.findings.append(
                            RecordedFinding(fingerprint=fp, endpoint_url=resp.url, finding=f)
                        )
                    raw_normalized.append(normalize_raw_finding(target_id, f, detection_engine="webqila"))
            except Exception as exc:  # noqa: BLE001
                report.executions.append(
                    TestExecutionRecord(
                        detector_code=detector.detector_code,
                        endpoint_url=resp.url,
                        status="ERROR",
                        duration_ms=int((time.monotonic() - t_det) * 1000),
                        finding_count=0,
                        sanitized_request=sanitized_req,
                        sanitized_response="",
                        error_message=str(exc),
                    )
                )

    report.crawl_coverage = {
        "pages_visited": report.pages_visited,
        "endpoints_discovered": len(report.endpoints),
        "forms_discovered": forms_count,
        "api_hints_discovered": api_hints_count,
        "js_routes_discovered": js_routes_count,
        "query_params_discovered": len(discovered_params),
        "queue_remaining": len(queue),
    }
    report.normalized_findings = deduplicate_findings(raw_normalized)
    report.risk_score = compute_risk_score(report.normalized_findings)
    return report
