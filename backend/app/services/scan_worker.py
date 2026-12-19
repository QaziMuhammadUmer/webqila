"""Background WebQila orchestrated scan executor persisting endpoints, findings, evidence, and engine summaries."""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal
import hashlib
from typing import Dict, Optional, Set

from backend.app.core.config import get_settings
from backend.app.db.bootstrap import ensure_reference_data
from backend.app.db.session import SessionLocal
from backend.app.models.entities import (
    AuditLog,
    Endpoint,
    Evidence,
    Scan,
    ScanTest,
    Target,
    TestExecution,
    Vulnerability,
)
from scanners.webqila.auth_session import AuthSession, session_registry
from scanners.webqila.orchestrator import run_orchestrated_scan
from scanners.webqila.scope import ScopePolicy, endpoint_hash, parse_scope_prefixes


def _utcnow_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _build_ephemeral_session(
    bearer_token: Optional[str] = None,
    cookie_header: Optional[str] = None,
) -> Optional[AuthSession]:
    """Construct an in-memory AuthSession from ephemeral scan options (never logged or saved)."""
    if not bearer_token and not cookie_header:
        return None
    sess = AuthSession(bearer_token=bearer_token.strip() if bearer_token else None)
    if cookie_header:
        for pair in cookie_header.split(";"):
            if "=" in pair:
                k, v = pair.split("=", 1)
                if k.strip():
                    sess.cookies[k.strip()] = v.strip()
    return sess if sess.is_configured() else None


def _is_scan_cancelled(scan_id: int) -> bool:
    """Check latest persisted scan status in a short-lived read session to avoid stale ORM cache."""
    check_db = SessionLocal()
    try:
        row = check_db.query(Scan.scan_status).filter(Scan.scan_id == scan_id).first()
        return bool(row and row[0] == "CANCELLED")
    except Exception:  # noqa: BLE001
        return False
    finally:
        check_db.close()


def _update_scan_progress(scan_id: int, percent: int) -> None:
    """Persist monotonic progress percentage (clamped 10..95) without clobbering a cancelled scan."""
    prog_db = SessionLocal()
    try:
        s = prog_db.get(Scan, scan_id)
        if not s or s.scan_status != "RUNNING":
            return
        clamped = max(10, min(95, int(percent)))
        if clamped > int(s.progress_percent or 0):
            s.progress_percent = clamped
            prog_db.commit()
    except Exception:  # noqa: BLE001
        prog_db.rollback()
    finally:
        prog_db.close()


def execute_scan_job(
    scan_id: int,
    *,
    engine_mode: str = "webqila",
    max_depth: int = 3,
    timeout_sec: Optional[float] = None,
    auth_bearer_token: Optional[str] = None,
    auth_cookie_header: Optional[str] = None,
) -> None:
    """Execute a queued WebQila orchestrated scan in the background using a dedicated DB session."""
    settings = get_settings()
    db = SessionLocal()
    owner_user_id: Optional[int] = None
    try:
        ensure_reference_data(db)
        scan = db.get(Scan, scan_id)
        if not scan or scan.scan_status == "CANCELLED":
            return
        owner_user_id = scan.triggered_by_user_id
        target = db.get(Target, scan.target_id)
        if not target or target.authorization_status != "AUTHORIZED":
            scan.scan_status = "FAILED"
            scan.error_summary = "Target is missing or no longer authorized."
            scan.completed_at = _utcnow_naive()
            db.commit()
            return

        scan.scan_status = "RUNNING"
        scan.started_at = _utcnow_naive()
        scan.progress_percent = 10
        db.commit()

        # Respect admin-configured detector enablement flags
        all_tests = db.query(ScanTest).all()
        test_by_code: Dict[str, ScanTest] = {t.detector_code: t for t in all_tests}
        disabled_codes: Set[str] = {t.detector_code for t in all_tests if not t.is_enabled}

        policy = ScopePolicy(
            allowed_hosts=(target.normalized_host,),
            allowed_path_prefixes=parse_scope_prefixes(target.scope_pattern),
            allow_private_ip=bool(target.allow_private_ip) and settings.allow_private_lab_targets,
            production_mode=settings.is_production,
        )
        session = _build_ephemeral_session(auth_bearer_token, auth_cookie_header)
        if session is not None:
            session_registry.register(owner_user_id, scan.scan_id, session)
            # Clear raw caller strings from local scope once copied into isolated AuthSession
            auth_bearer_token = None
            auth_cookie_header = None

        effective_timeout = float(timeout_sec) if timeout_sec else settings.scan_request_timeout_sec
        max_duration_sec = max(60.0, effective_timeout * 30.0)
        last_reported_pct = {"value": 10}

        def _on_progress(pct: int) -> None:
            if pct - last_reported_pct["value"] >= 5 or pct >= 95:
                last_reported_pct["value"] = pct
                _update_scan_progress(scan_id, pct)

        orchestrated = run_orchestrated_scan(
            target_id=target.target_id,
            base_url=target.base_url,
            policy=policy,
            engine_mode=engine_mode,
            enabled_categories=list(scan.enabled_checks or []),
            disabled_detector_codes=disabled_codes,
            max_pages=min(int(scan.max_pages or 100), 500),
            max_depth=max(0, min(int(max_depth), 8)),
            max_requests_per_sec=max(1, min(int(target.max_requests_per_sec or 5), 50)),
            request_timeout_sec=max(2.0, min(effective_timeout, 60.0)),
            max_duration_sec=max_duration_sec,
            session=session,
            should_cancel=lambda: _is_scan_cancelled(scan_id),
            on_progress=_on_progress,
        )

        now = _utcnow_naive()
        endpoint_id_by_url: Dict[str, int] = {}
        native_report = orchestrated.native_report

        if native_report:
            for ep in native_report.endpoints:
                existing_ep = (
                    db.query(Endpoint)
                    .filter(
                        Endpoint.target_id == target.target_id,
                        Endpoint.endpoint_hash == ep.endpoint_hash,
                    )
                    .first()
                )
                if existing_ep:
                    existing_ep.last_scan_id = scan.scan_id
                    existing_ep.last_http_status = ep.status_code or existing_ep.last_http_status
                    existing_ep.content_type = ep.content_type
                    existing_ep.last_seen_at = now
                    endpoint_id_by_url[ep.canonical_url] = existing_ep.endpoint_id
                else:
                    new_ep = Endpoint(
                        target_id=target.target_id,
                        last_scan_id=scan.scan_id,
                        http_method=ep.http_method,
                        normalized_path=ep.normalized_path[:512],
                        full_url=ep.canonical_url[:1024],
                        endpoint_hash=ep.endpoint_hash,
                        last_http_status=ep.status_code or None,
                        content_type=ep.content_type[:120],
                        first_seen_at=now,
                        last_seen_at=now,
                    )
                    db.add(new_ep)
                    db.flush()
                    endpoint_id_by_url[ep.canonical_url] = new_ep.endpoint_id

            for ex in native_report.executions:
                test_row = test_by_code.get(ex.detector_code)
                if not test_row:
                    continue
                db.add(
                    TestExecution(
                        scan_id=scan.scan_id,
                        test_id=test_row.test_id,
                        endpoint_id=endpoint_id_by_url.get(ex.endpoint_url),
                        execution_status=ex.status,
                        duration_ms=ex.duration_ms,
                        error_detail=ex.error_message[:512] if ex.error_message else None,
                        executed_at=now,
                    )
                )

        new_or_updated_vulns = 0
        for nf in orchestrated.findings:
            code_key = nf.detector_code[:40]
            test_row = test_by_code.get(code_key)
            if not test_row:
                # Register external ZAP/Nuclei rule identifier lazily without altering schema
                test_row = ScanTest(
                    detector_code=code_key,
                    category=nf.category[:40],
                    test_name=nf.title[:150],
                    default_severity=nf.severity[:15],
                    is_enabled=1,
                    remediation_template=nf.remediation,
                )
                db.add(test_row)
                db.flush()
                test_by_code[code_key] = test_row

            ep_id = endpoint_id_by_url.get(nf.affected_url)
            if ep_id is None:
                ep_hash = endpoint_hash(nf.http_method, nf.affected_url)
                existing_ep = (
                    db.query(Endpoint)
                    .filter(Endpoint.target_id == target.target_id, Endpoint.endpoint_hash == ep_hash)
                    .first()
                )
                if existing_ep:
                    ep_id = existing_ep.endpoint_id
                else:
                    path = nf.affected_url.split("://", 1)[-1].split("/", 1)
                    norm_path = "/" + path[1].split("?", 1)[0] if len(path) > 1 else "/"
                    new_ep = Endpoint(
                        target_id=target.target_id,
                        last_scan_id=scan.scan_id,
                        http_method=nf.http_method[:10],
                        normalized_path=norm_path[:512],
                        full_url=nf.affected_url[:1024],
                        endpoint_hash=ep_hash,
                        last_http_status=None,
                        content_type=nf.detection_engine[:120],
                        first_seen_at=now,
                        last_seen_at=now,
                    )
                    db.add(new_ep)
                    db.flush()
                    ep_id = new_ep.endpoint_id
                endpoint_id_by_url[nf.affected_url] = ep_id

            existing_v = (
                db.query(Vulnerability)
                .filter(
                    Vulnerability.target_id == target.target_id,
                    Vulnerability.fingerprint == nf.fingerprint,
                )
                .first()
            )
            if existing_v:
                existing_v.last_scan_id = scan.scan_id
                existing_v.last_detected_at = now
                existing_v.occurrence_count += 1
                if existing_v.status == "FIXED":
                    existing_v.status = "REOPENED"
                    existing_v.resolved_at = None
            else:
                meta_desc = (
                    f"{nf.description}\n\n"
                    f"[Classification: {nf.cwe} | {nf.owasp_category} | "
                    f"Status: {nf.verification_status} | Engine: {','.join(nf.corroborating_engines)}]"
                )
                vuln = Vulnerability(
                    target_id=target.target_id,
                    test_id=test_row.test_id,
                    endpoint_id=ep_id,
                    last_scan_id=scan.scan_id,
                    fingerprint=nf.fingerprint,
                    title=nf.title[:255],
                    description=meta_desc,
                    severity=nf.severity,
                    confidence_score=Decimal(str(round(float(nf.confidence_score), 2))),
                    status="OPEN",
                    occurrence_count=1,
                    remediation_guidance=nf.remediation or test_row.remediation_template,
                    first_detected_at=now,
                    last_detected_at=now,
                )
                db.add(vuln)
                db.flush()
                content = nf.evidence_content or f"Detected at {nf.affected_url}"
                db.add(
                    Evidence(
                        vulnerability_id=vuln.vulnerability_id,
                        evidence_type=nf.evidence_type[:30],
                        title=(nf.evidence_title or nf.title)[:180],
                        content_sanitized=content,
                        content_hash=hashlib.sha256(content.encode("utf-8")).hexdigest(),
                        captured_at=now,
                    )
                )
                new_or_updated_vulns += 1

        # Refresh check in case an admin or owner cancelled the scan mid-run
        db.refresh(scan)
        if scan.scan_status == "CANCELLED" or (native_report and native_report.cancelled):
            scan.scan_status = "CANCELLED"
            scan.completed_at = scan.completed_at or _utcnow_naive()
            scan.endpoints_discovered = len(native_report.endpoints) if native_report else len(endpoint_id_by_url)
            scan.vulns_found = new_or_updated_vulns
            db.add(
                AuditLog(
                    organization_id=target.organization_id,
                    actor_user_id=scan.triggered_by_user_id,
                    action_type="SCAN_CANCELLED",
                    entity_type="scans",
                    entity_id=scan.scan_id,
                    outcome="SUCCESS",
                    details_json={
                        "engine_mode": engine_mode,
                        "endpoints": scan.endpoints_discovered,
                        "crawl_coverage": getattr(native_report, "crawl_coverage", {}) if native_report else {},
                    },
                )
            )
            db.commit()
            return

        engine_notes = [f"{s.engine}:{s.status}" for s in orchestrated.engine_summaries]
        all_errors = list(native_report.errors[:5]) if native_report else []
        for s in orchestrated.engine_summaries:
            if s.status in {"ERROR", "UNAVAILABLE"} and s.message:
                all_errors.append(f"{s.engine}: {s.message}")

        timed_out = bool(native_report and native_report.timed_out)
        if timed_out and not any("timed out" in e.lower() for e in all_errors):
            all_errors.append(f"WebQila scan exceeded max duration ({int(max_duration_sec)}s).")

        any_completed = any(s.status == "COMPLETED" for s in orchestrated.engine_summaries)
        scan.endpoints_discovered = len(native_report.endpoints) if native_report else len(endpoint_id_by_url)
        scan.vulns_found = new_or_updated_vulns
        scan.progress_percent = 100
        scan.completed_at = _utcnow_naive()
        scan.error_summary = "; ".join(all_errors[:5]) if all_errors else None
        scan.scan_status = "COMPLETED" if (any_completed and not timed_out) else "FAILED"

        db.add(
            AuditLog(
                organization_id=target.organization_id,
                actor_user_id=scan.triggered_by_user_id,
                action_type="SCAN_COMPLETED" if scan.scan_status == "COMPLETED" else "SCAN_FAILED",
                entity_type="scans",
                entity_id=scan.scan_id,
                outcome="SUCCESS" if scan.scan_status == "COMPLETED" else "FAILURE",
                details_json={
                    "engine_mode": engine_mode,
                    "engines": engine_notes,
                    "pages_visited": native_report.pages_visited if native_report else 0,
                    "crawl_coverage": getattr(native_report, "crawl_coverage", {}) if native_report else {},
                    "timed_out": timed_out,
                    "endpoints": scan.endpoints_discovered,
                    "new_findings": new_or_updated_vulns,
                    "risk_score": orchestrated.risk_score.get("score", 0),
                },
            )
        )
        db.commit()
    except Exception as exc:  # noqa: BLE001 — record failure state cleanly
        db.rollback()
        failed_scan = db.get(Scan, scan_id)
        if failed_scan:
            failed_scan.scan_status = "FAILED"
            failed_scan.error_summary = str(exc)[:500]
            failed_scan.completed_at = _utcnow_naive()
            db.commit()
    finally:
        if owner_user_id is not None:
            session_registry.revoke(owner_user_id, scan_id)
        db.close()
