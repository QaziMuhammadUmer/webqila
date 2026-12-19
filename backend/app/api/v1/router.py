"""Versioned FastAPI REST router for WebQila (/api/v1/) with strict RBAC, owner isolation, SSRF guards, and parameterized SQL."""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Query, Request, status
from sqlalchemy import bindparam, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.core.config import get_settings
from backend.app.core.rate_limit import rate_limiter
from backend.app.core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from backend.app.db.bootstrap import ensure_reference_data
from backend.app.db.session import get_db
from backend.app.services.scan_worker import execute_scan_job
from backend.app.models.entities import (
    AuditLog,
    Endpoint,
    Evidence,
    Organization,
    OrganizationMembership,
    RemediationTask,
    Scan,
    ScanTest,
    SystemSetting,
    Target,
    User,
    UserRole,
    Vulnerability,
)
from backend.app.schemas.api import (
    LoginRequest,
    RegisterRequest,
    RemediationCreate,
    RetestRequest,
    ScanCreate,
    TargetAuthorizationUpdate,
    TargetCreate,
    TokenResponse,
    VulnStatusUpdate,
)
from scanners.webqila.normalization import DETECTOR_METADATA
from scanners.webqila.orchestrator import get_engine_statuses
from scanners.webqila.scope import CLOUD_METADATA_HOSTS, is_ip_blocked

# Prefix is applied dynamically in main.py from settings.api_prefix (WEBQILA_API_PREFIX)
router = APIRouter()


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _enforce_rate_limit(request: Request, bucket: str, limit: int) -> None:
    if not rate_limiter.allow(f"{bucket}:{_client_ip(request)}", limit=limit, window_seconds=60):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests. Please wait before trying again.",
        )


def get_current_user(
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
) -> User:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token.")
    token = authorization.split(" ", 1)[1].strip()
    settings = get_settings()
    payload = decode_access_token(token, settings.jwt_secret_key, is_production=settings.is_production)
    if not payload or "sub" not in payload:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token.")
    try:
        user_id = int(payload["sub"])
    except (TypeError, ValueError):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token subject.")
    user = db.get(User, user_id)
    if not user or user.is_active != 1 or user.account_status != "ACTIVE":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Account inactive, suspended, or missing.")
    return user


def _active_memberships(db: Session, user: User) -> List[tuple[OrganizationMembership, UserRole]]:
    return (
        db.query(OrganizationMembership, UserRole)
        .join(UserRole, UserRole.role_id == OrganizationMembership.role_id)
        .filter(
            OrganizationMembership.user_id == user.user_id,
            OrganizationMembership.membership_status == "ACTIVE",
        )
        .all()
    )


def _accessible_org_ids(db: Session, user: User, required_perm: Optional[str] = None) -> Set[int]:
    if user.is_platform_admin == 1:
        return {o_id for (o_id,) in db.query(Organization.organization_id).all()}
    org_ids: Set[int] = set()
    for mem, role in _active_memberships(db, user):
        if required_perm is None or getattr(role, required_perm, 0) == 1:
            org_ids.add(mem.organization_id)
    return org_ids


def _require_org_permission(db: Session, user: User, org_id: int, required_perm: Optional[str] = None) -> None:
    if user.is_platform_admin == 1:
        return
    if org_id not in _accessible_org_ids(db, user, required_perm=required_perm):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient organization permissions for this action.",
        )


def _require_target_access(user: User, target: Target) -> None:
    """Enforce that non-admin users can access ONLY their own targets."""
    if user.is_platform_admin == 1:
        return
    if target.owner_user_id != user.user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have access to this target.",
        )


def _validate_target_url_policy(base_url: str, allow_private_ip: bool) -> tuple[str, str, int, str]:
    settings = get_settings()
    if allow_private_ip and (settings.is_production or not settings.allow_private_lab_targets):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Private IP targets are disabled in this server configuration.",
        )
    parsed = urlparse(base_url.strip())
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise HTTPException(status_code=400, detail="base_url must be a valid HTTP or HTTPS URL.")
    if parsed.username or parsed.password:
        raise HTTPException(status_code=400, detail="Credentials inside target URLs are not permitted.")
    host = parsed.hostname.lower()
    if host in CLOUD_METADATA_HOSTS:
        raise HTTPException(status_code=403, detail="Blocked cloud metadata endpoint.")
    effective_allow_private = bool(allow_private_ip and settings.allow_private_lab_targets and not settings.is_production)
    try:
        ipaddress.ip_address(host)
        if is_ip_blocked(host, allow_private=effective_allow_private):
            raise HTTPException(status_code=403, detail="Target IP address is blocked by network policy.")
    except ValueError:
        if host == "localhost" and not effective_allow_private:
            raise HTTPException(status_code=403, detail="Loopback hostname 'localhost' is blocked by network policy.")
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    return base_url.strip(), host, port, parsed.scheme.upper()


# --- Health ---
@router.get("/health", tags=["Health"])
def health_check() -> Dict[str, str]:
    return {"status": "ok", "service": "webqila-api"}


def _probe_database_health(db: Session) -> Dict[str, str]:
    """Dialect-aware health probe supporting SQLite dev and MySQL HeatWave without exposing credentials or paths."""
    dialect = db.get_bind().dialect.name.lower()
    if dialect == "sqlite":
        row = db.execute(text("SELECT sqlite_version() AS version")).mappings().first()
        return {"status": "ok", "dialect": "sqlite", "version": str(row["version"]) if row else "unknown"}
    if dialect in {"mysql", "mariadb"}:
        row = db.execute(text("SELECT VERSION() AS version")).mappings().first()
        return {"status": "ok", "dialect": dialect, "version": str(row["version"]) if row else "unknown"}
    db.execute(text("SELECT 1"))
    return {"status": "ok", "dialect": dialect, "version": "unknown"}


@router.get("/health/db", tags=["Health"])
def db_health_check(db: Session = Depends(get_db)) -> Dict[str, Any]:
    return _probe_database_health(db)


@router.get("/scanner/engines", tags=["Scanner"])
def list_scanner_engines(user: User = Depends(get_current_user)) -> List[Dict[str, Any]]:
    """Return real availability status of native WebQila, OWASP ZAP, and ProjectDiscovery Nuclei."""
    return get_engine_statuses()


# --- Authentication ---
@router.post("/auth/register", response_model=TokenResponse, tags=["Auth"])
def register(payload: RegisterRequest, request: Request, db: Session = Depends(get_db)) -> TokenResponse:
    _enforce_rate_limit(request, "auth_register", get_settings().rate_limit_auth_per_min)
    ensure_reference_data(db)
    reg_setting = db.get(SystemSetting, "registration_enabled")
    if reg_setting and reg_setting.setting_value is False:
        raise HTTPException(status_code=403, detail="Self-registration is currently disabled by administrator.")
    email = payload.email.lower().strip()
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=409, detail="Email is already registered.")
    # Always force least-privilege non-admin account on self-registration
    user = User(
        email=email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        is_active=1,
        account_status="ACTIVE",
        is_platform_admin=0,
    )
    db.add(user)
    db.flush()
    viewer_role = db.query(UserRole).filter(UserRole.role_code == "VIEWER").first()
    personal_org = Organization(
        organization_name=f"{user.full_name}'s Workspace"[:150],
        slug=f"workspace-{user.user_id}",
        contact_email=email,
        is_active=1,
    )
    db.add(personal_org)
    db.flush()
    if viewer_role:
        db.add(
            OrganizationMembership(
                organization_id=personal_org.organization_id,
                user_id=user.user_id,
                role_id=viewer_role.role_id,
                membership_status="ACTIVE",
            )
        )
    db.add(
        AuditLog(
            organization_id=personal_org.organization_id,
            actor_user_id=user.user_id,
            action_type="USER_REGISTERED",
            entity_type="users",
            entity_id=user.user_id,
            outcome="SUCCESS",
            source_ip=_client_ip(request),
            details_json={"role_assigned": viewer_role.role_code if viewer_role else None},
        )
    )
    db.commit()
    db.refresh(user)
    settings = get_settings()
    token = create_access_token(
        str(user.user_id),
        {"email": user.email},
        settings.jwt_secret_key,
        settings.jwt_expire_minutes,
        is_production=settings.is_production,
    )
    return TokenResponse(access_token=token, expires_in=settings.jwt_expire_minutes * 60)


@router.post("/auth/login", response_model=TokenResponse, tags=["Auth"])
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)) -> TokenResponse:
    _enforce_rate_limit(request, "auth_login", get_settings().rate_limit_auth_per_min)
    email = payload.email.lower().strip()
    user = db.query(User).filter(User.email == email).first()
    if (
        not user
        or user.is_active != 1
        or user.account_status != "ACTIVE"
        or not verify_password(payload.password, user.password_hash)
    ):
        db.add(
            AuditLog(
                actor_user_id=user.user_id if user else None,
                action_type="USER_LOGIN_FAILED",
                entity_type="users",
                entity_id=user.user_id if user else None,
                outcome="DENIED",
                source_ip=_client_ip(request),
            )
        )
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    user.last_login_at = datetime.now(timezone.utc).replace(tzinfo=None)
    db.add(
        AuditLog(
            actor_user_id=user.user_id,
            action_type="USER_LOGIN_SUCCESS",
            entity_type="users",
            entity_id=user.user_id,
            outcome="SUCCESS",
            source_ip=_client_ip(request),
        )
    )
    db.commit()
    settings = get_settings()
    token = create_access_token(
        str(user.user_id),
        {"email": user.email},
        settings.jwt_secret_key,
        settings.jwt_expire_minutes,
        is_production=settings.is_production,
    )
    return TokenResponse(access_token=token, expires_in=settings.jwt_expire_minutes * 60)


@router.get("/auth/me", tags=["Auth"])
def get_me(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> Dict[str, Any]:
    memberships = [
        {
            "organization_id": mem.organization_id,
            "role_code": role.role_code,
            "permissions": {
                "can_manage_org": bool(role.can_manage_org),
                "can_authorize_targets": bool(role.can_authorize_targets),
                "can_launch_scans": bool(role.can_launch_scans),
                "can_manage_vulns": bool(role.can_manage_vulns),
                "can_view_audit_logs": bool(role.can_view_audit_logs),
            },
        }
        for mem, role in _active_memberships(db, user)
    ]
    return {
        "user_id": user.user_id,
        "email": user.email,
        "full_name": user.full_name,
        "account_status": user.account_status,
        "is_platform_admin": bool(user.is_platform_admin),
        "memberships": memberships,
    }


@router.get("/organizations", tags=["Organizations"])
def list_organizations(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> List[Dict[str, Any]]:
    org_ids = _accessible_org_ids(db, user)
    if not org_ids:
        return []
    rows = db.query(Organization).filter(Organization.organization_id.in_(org_ids)).order_by(Organization.organization_name.asc()).all()
    return [{"organization_id": o.organization_id, "organization_name": o.organization_name, "slug": o.slug} for o in rows]


# --- Targets (user-scoped to owner unless admin) ---
@router.get("/dashboard/stats", tags=["Dashboard"])
def get_dashboard_stats(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    t_q = db.query(Target)
    s_q = db.query(Scan).join(Target, Target.target_id == Scan.target_id)
    v_q = db.query(Vulnerability).join(Target, Target.target_id == Vulnerability.target_id)
    if not user.is_platform_admin:
        t_q = t_q.filter(Target.owner_user_id == user.user_id)
        s_q = s_q.filter(Target.owner_user_id == user.user_id)
        v_q = v_q.filter(Target.owner_user_id == user.user_id)
    targets = t_q.all()
    scans = s_q.all()
    vulns = v_q.all()
    open_vulns = [v for v in vulns if v.status not in {"FIXED", "FALSE_POSITIVE", "ACCEPTED_RISK"}]
    return {
        "total_targets": len(targets),
        "authorized_targets": sum(1 for t in targets if t.authorization_status == "AUTHORIZED"),
        "total_scans": len(scans),
        "completed_scans": sum(1 for s in scans if s.scan_status == "COMPLETED"),
        "running_scans": sum(1 for s in scans if s.scan_status in {"RUNNING", "QUEUED"}),
        "open_vulnerabilities": len(open_vulns),
        "critical_vulnerabilities": sum(1 for v in open_vulns if v.severity == "CRITICAL"),
        "high_vulnerabilities": sum(1 for v in open_vulns if v.severity == "HIGH"),
    }


@router.get("/targets", tags=["Targets"])
def list_targets(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> List[Dict[str, Any]]:
    q = db.query(Target)
    if user.is_platform_admin != 1:
        q = q.filter(Target.owner_user_id == user.user_id)
    rows = q.order_by(Target.created_at.desc()).all()
    return [
        {
            "target_id": t.target_id,
            "organization_id": t.organization_id,
            "target_name": t.target_name,
            "base_url": t.base_url,
            "normalized_host": t.normalized_host,
            "port": t.port,
            "protocol": t.protocol,
            "environment": t.environment,
            "scope_pattern": t.scope_pattern,
            "verification_method": t.verification_method,
            "authorization_status": t.authorization_status,
            "max_requests_per_sec": t.max_requests_per_sec,
            "allow_private_ip": bool(t.allow_private_ip),
            "authorized_at": t.authorized_at.isoformat()[:10] if t.authorized_at else None,
        }
        for t in rows
    ]


@router.post("/targets", status_code=201, tags=["Targets"])
def create_target(
    payload: TargetCreate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    _require_org_permission(db, user, payload.organization_id)
    base_url, host, port, protocol = _validate_target_url_policy(payload.base_url, payload.allow_private_ip)
    target = Target(
        organization_id=payload.organization_id,
        owner_user_id=user.user_id,
        authorized_by_user_id=user.user_id,
        target_name=payload.target_name.strip(),
        base_url=base_url,
        normalized_host=host,
        port=port,
        protocol=protocol,
        environment=payload.environment,
        scope_pattern=payload.scope_pattern,
        verification_method=payload.verification_method,
        authorization_status="PENDING",
        allow_private_ip=1 if payload.allow_private_ip else 0,
        max_requests_per_sec=payload.max_requests_per_sec,
        notes=payload.notes,
    )
    db.add(target)
    try:
        db.flush()
        db.add(
            AuditLog(
                organization_id=payload.organization_id,
                actor_user_id=user.user_id,
                action_type="TARGET_CREATED",
                entity_type="targets",
                entity_id=target.target_id,
                outcome="SUCCESS",
                details_json={"host": host, "allow_private_ip": bool(payload.allow_private_ip)},
            )
        )
        db.commit()
        db.refresh(target)
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Target scope already exists for this organization.") from exc
    return {"target_id": target.target_id, "authorization_status": target.authorization_status, "normalized_host": target.normalized_host}


@router.patch("/targets/{target_id}/authorization", tags=["Targets"])
def update_target_authorization(
    target_id: int,
    payload: TargetAuthorizationUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    target = db.get(Target, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found.")
    _require_target_access(user, target)
    _require_org_permission(db, user, target.organization_id, required_perm="can_authorize_targets")
    if payload.authorization_status == "AUTHORIZED":
        _validate_target_url_policy(target.base_url, bool(target.allow_private_ip))
        target.authorized_at = datetime.now(timezone.utc).replace(tzinfo=None)
        target.authorized_by_user_id = user.user_id
    target.authorization_status = payload.authorization_status
    db.add(
        AuditLog(
            organization_id=target.organization_id,
            actor_user_id=user.user_id,
            action_type=f"TARGET_{payload.authorization_status}",
            entity_type="targets",
            entity_id=target.target_id,
            outcome="SUCCESS",
        )
    )
    db.commit()
    return {"target_id": target.target_id, "authorization_status": target.authorization_status}


@router.delete("/targets/{target_id}", status_code=204, tags=["Targets"])
def delete_target(
    target_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> None:
    target = db.get(Target, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found.")
    _require_target_access(user, target)
    org_id = target.organization_id
    try:
        db.delete(target)
        db.add(
            AuditLog(
                organization_id=org_id,
                actor_user_id=user.user_id,
                action_type="TARGET_DELETED",
                entity_type="targets",
                entity_id=target_id,
                outcome="SUCCESS",
            )
        )
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Cannot delete target with existing scan history.") from exc


# --- Scans (user-scoped to owner targets unless admin) ---
@router.get("/scans", tags=["Scans"])
def list_scans(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> List[Dict[str, Any]]:
    q = db.query(Scan, Target.target_name).join(Target, Target.target_id == Scan.target_id)
    if user.is_platform_admin != 1:
        q = q.filter(Target.owner_user_id == user.user_id)
    rows = q.order_by(Scan.queued_at.desc()).limit(100).all()
    results: List[Dict[str, Any]] = []
    for s, target_name in rows:
        duration_sec = int((s.completed_at - s.started_at).total_seconds()) if (s.started_at and s.completed_at) else None
        results.append({
            "scan_id": s.scan_id,
            "target_id": s.target_id,
            "target_name": target_name,
            "scan_profile": s.scan_profile,
            "enabled_checks": list(s.enabled_checks or []),
            "scan_status": s.scan_status,
            "progress_percent": s.progress_percent,
            "endpoints_discovered": s.endpoints_discovered,
            "vulns_found": s.vulns_found,
            "is_demo_result": bool(s.is_demo_result),
            "queued_at": s.queued_at.isoformat()[:16].replace("T", " "),
            "duration_seconds": duration_sec,
        })
    return results


@router.post("/scans", status_code=201, tags=["Scans"])
def launch_scan(
    payload: ScanCreate,
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    _enforce_rate_limit(request, "launch_scan", get_settings().rate_limit_scans_per_min)
    target = db.get(Target, payload.target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found.")
    _require_target_access(user, target)
    _require_org_permission(db, user, target.organization_id, required_perm="can_launch_scans")
    if target.authorization_status != "AUTHORIZED":
        raise HTTPException(status_code=403, detail="Target must be explicitly AUTHORIZED before scanning.")
    now_naive = datetime.now(timezone.utc).replace(tzinfo=None)
    if target.expires_at and target.expires_at <= now_naive:
        raise HTTPException(status_code=403, detail="Target authorization has expired.")
    _validate_target_url_policy(target.base_url, bool(target.allow_private_ip))

    scan = Scan(
        target_id=target.target_id,
        triggered_by_user_id=user.user_id,
        scan_profile=payload.scan_profile,
        enabled_checks=list(payload.enabled_checks),
        scan_status="QUEUED",
        max_pages=payload.max_pages,
        is_demo_result=0,
    )
    db.add(scan)
    db.flush()
    db.add(
        AuditLog(
            organization_id=target.organization_id,
            actor_user_id=user.user_id,
            action_type="SCAN_QUEUED",
            entity_type="scans",
            entity_id=scan.scan_id,
            outcome="SUCCESS",
            source_ip=_client_ip(request),
            details_json={
                "target_id": target.target_id,
                "engine": payload.engine,
                "max_depth": payload.max_depth,
                "checks": list(payload.enabled_checks),
                "authenticated_scan": bool(payload.auth_bearer_token or payload.auth_cookie_header),
            },
        )
    )
    db.commit()
    background_tasks.add_task(
        execute_scan_job,
        scan.scan_id,
        engine_mode=payload.engine,
        max_depth=payload.max_depth,
        timeout_sec=payload.timeout_sec,
        auth_bearer_token=payload.auth_bearer_token,
        auth_cookie_header=payload.auth_cookie_header,
    )
    return {"scan_id": scan.scan_id, "scan_status": scan.scan_status, "engine": payload.engine}


@router.post("/scans/{scan_id}/cancel", tags=["Scans"])
def cancel_scan(
    scan_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    target = db.get(Target, scan.target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found.")
    _require_target_access(user, target)
    if scan.scan_status not in {"QUEUED", "RUNNING"}:
        raise HTTPException(
            status_code=409,
            detail=f"Cannot cancel scan in status '{scan.scan_status}'.",
        )
    scan.scan_status = "CANCELLED"
    scan.completed_at = datetime.now(timezone.utc).replace(tzinfo=None)
    scan.error_summary = f"Cancelled by {user.email}."
    db.add(
        AuditLog(
            organization_id=target.organization_id,
            actor_user_id=user.user_id,
            action_type="SCAN_CANCELLED",
            entity_type="scans",
            entity_id=scan.scan_id,
            outcome="SUCCESS",
            source_ip=_client_ip(request),
            details_json={"target_id": target.target_id},
        )
    )
    db.commit()
    return {"scan_id": scan.scan_id, "scan_status": scan.scan_status}


# --- Vulnerabilities & Evidence (user-scoped to owner targets unless admin) ---
@router.get("/vulnerabilities", tags=["Vulnerabilities"])
def list_vulnerabilities(
    severity: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> List[Dict[str, Any]]:
    q = (
        db.query(Vulnerability, ScanTest, Target.target_name, Endpoint)
        .join(Target, Target.target_id == Vulnerability.target_id)
        .join(ScanTest, ScanTest.test_id == Vulnerability.test_id)
        .outerjoin(Endpoint, Endpoint.endpoint_id == Vulnerability.endpoint_id)
    )
    if user.is_platform_admin != 1:
        q = q.filter(Target.owner_user_id == user.user_id)
    if severity:
        q = q.filter(Vulnerability.severity == severity.upper())
    if category:
        q = q.filter(ScanTest.category == category.upper())
    if status_filter:
        q = q.filter(Vulnerability.status == status_filter.upper())
    rows = q.order_by(Vulnerability.last_detected_at.desc()).limit(200).all()

    results: List[Dict[str, Any]] = []
    for v, st, target_name, ep in rows:
        evs = db.query(Evidence).filter(Evidence.vulnerability_id == v.vulnerability_id).all()
        cwe, owasp, default_verif = DETECTOR_METADATA.get(
            st.detector_code, ("CWE-0", "A05:2021 - Security Misconfiguration", "SUSPECTED")
        )
        engine_name = (
            "zap"
            if st.detector_code.startswith("ZAP-")
            else ("nuclei" if st.detector_code.startswith("NUCLEI-") else "webqila")
        )
        verif = "INFO" if v.severity == "INFO" else default_verif
        results.append({
            "vulnerability_id": v.vulnerability_id,
            "target_id": v.target_id,
            "target_name": target_name,
            "detector_code": st.detector_code,
            "category": st.category,
            "cwe": cwe,
            "owasp_category": owasp,
            "verification_status": verif,
            "detection_engine": engine_name,
            "title": v.title,
            "description": v.description,
            "severity": v.severity,
            "confidence_score": float(v.confidence_score),
            "status": v.status,
            "occurrence_count": v.occurrence_count,
            "endpoint": f"{ep.http_method} {ep.normalized_path}" if ep else "—",
            "remediation_guidance": v.remediation_guidance,
            "first_detected_at": v.first_detected_at.isoformat()[:10],
            "last_detected_at": v.last_detected_at.isoformat()[:10],
            "evidence": [
                {
                    "evidence_id": e.evidence_id,
                    "evidence_type": e.evidence_type,
                    "title": e.title,
                    "content_sanitized": e.content_sanitized,
                }
                for e in evs
            ],
        })
    return results


@router.patch("/vulnerabilities/{vulnerability_id}/status", tags=["Vulnerabilities"])
def update_vulnerability_status(
    vulnerability_id: int,
    payload: VulnStatusUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    vuln = db.get(Vulnerability, vulnerability_id)
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found.")
    target = db.get(Target, vuln.target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found.")
    _require_target_access(user, target)
    _require_org_permission(db, user, target.organization_id, required_perm="can_manage_vulns")
    prev = vuln.status
    vuln.status = payload.status
    vuln.resolved_at = datetime.now(timezone.utc).replace(tzinfo=None) if payload.status == "FIXED" else None
    db.add(
        AuditLog(
            organization_id=target.organization_id,
            actor_user_id=user.user_id,
            action_type="VULN_STATUS_UPDATED",
            entity_type="vulnerabilities",
            entity_id=vuln.vulnerability_id,
            outcome="SUCCESS",
            details_json={"from": prev, "to": payload.status},
        )
    )
    db.commit()
    return {"vulnerability_id": vuln.vulnerability_id, "previous_status": prev, "status": vuln.status}


@router.post("/vulnerabilities/{vulnerability_id}/retest", tags=["Vulnerabilities"])
def record_retest(
    vulnerability_id: int,
    payload: RetestRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    vuln = db.get(Vulnerability, vulnerability_id)
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found.")
    target = db.get(Target, vuln.target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found.")
    _require_target_access(user, target)
    _require_org_permission(db, user, target.organization_id, required_perm="can_manage_vulns")
    if payload.task_id is not None:
        task = db.get(RemediationTask, payload.task_id)
        if not task or task.vulnerability_id != vulnerability_id:
            raise HTTPException(status_code=400, detail="Task does not belong to this vulnerability.")
    else:
        task = None
    dialect = db.get_bind().dialect.name.lower()
    if dialect in {"mysql", "mariadb"}:
        db.execute(
            text("CALL sp_record_retest_result(:vuln_id, :task_id, :user_id, :outcome, :notes)"),
            {
                "vuln_id": vulnerability_id,
                "task_id": payload.task_id,
                "user_id": user.user_id,
                "outcome": payload.outcome,
                "notes": payload.notes or "",
            },
        )
    else:
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        if payload.outcome == "FIXED":
            vuln.status = "FIXED"
            vuln.resolved_at = now
            if task:
                task.task_status = "VERIFIED_FIXED"
                task.completed_at = now
        else:
            vuln.status = "REOPENED"
            vuln.resolved_at = None
            if task:
                task.task_status = "IN_PROGRESS"
        if task and payload.notes:
            task.resolution_notes = payload.notes
        db.add(
            AuditLog(
                organization_id=target.organization_id,
                actor_user_id=user.user_id,
                action_type="RETEST_RECORDED",
                entity_type="vulnerabilities",
                entity_id=vulnerability_id,
                outcome="SUCCESS",
                details_json={"outcome": payload.outcome, "task_id": payload.task_id},
            )
        )
    db.commit()
    return {"vulnerability_id": vulnerability_id, "outcome": payload.outcome}


# --- Remediation ---
@router.get("/remediation", tags=["Remediation"])
def list_remediation(db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> List[Dict[str, Any]]:
    q = (
        db.query(RemediationTask)
        .join(Vulnerability, Vulnerability.vulnerability_id == RemediationTask.vulnerability_id)
        .join(Target, Target.target_id == Vulnerability.target_id)
    )
    if user.is_platform_admin != 1:
        q = q.filter(Target.owner_user_id == user.user_id)
    rows = q.order_by(RemediationTask.created_at.desc()).all()
    return [
        {
            "task_id": t.task_id,
            "vulnerability_id": t.vulnerability_id,
            "title": t.title,
            "priority": t.priority,
            "task_status": t.task_status,
            "due_date": t.due_date.isoformat() if t.due_date else "",
        }
        for t in rows
    ]


@router.post("/remediation", status_code=201, tags=["Remediation"])
def create_remediation(
    payload: RemediationCreate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    vuln = db.get(Vulnerability, payload.vulnerability_id)
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found.")
    target = db.get(Target, vuln.target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found.")
    _require_target_access(user, target)
    _require_org_permission(db, user, target.organization_id, required_perm="can_manage_vulns")
    task = RemediationTask(
        vulnerability_id=payload.vulnerability_id,
        assigned_to_user_id=payload.assigned_to_user_id,
        created_by_user_id=user.user_id,
        title=payload.title,
        priority=payload.priority,
        due_date=payload.due_date,
    )
    db.add(task)
    db.flush()
    db.add(
        AuditLog(
            organization_id=target.organization_id,
            actor_user_id=user.user_id,
            action_type="REMEDIATION_CREATED",
            entity_type="remediation_tasks",
            entity_id=task.task_id,
            outcome="SUCCESS",
            details_json={"vulnerability_id": payload.vulnerability_id},
        )
    )
    db.commit()
    db.refresh(task)
    return {"task_id": task.task_id, "task_status": task.task_status}


# --- Audit Logs (user sees own events unless admin) ---
@router.get("/audit-logs", tags=["Audit"])
def list_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> List[Dict[str, Any]]:
    q = db.query(AuditLog, User.full_name).outerjoin(User, User.user_id == AuditLog.actor_user_id)
    if user.is_platform_admin != 1:
        q = q.filter(AuditLog.actor_user_id == user.user_id)
    rows = q.order_by(AuditLog.created_at.desc()).limit(limit).all()
    return [
        {
            "audit_log_id": log.audit_log_id,
            "actor_name": actor_name or "System",
            "action_type": log.action_type,
            "entity_type": log.entity_type,
            "outcome": log.outcome,
            "created_at": log.created_at.isoformat()[:16].replace("T", " "),
        }
        for log, actor_name in rows
    ]


# --- 10 WebQila SQL Reports (owner-scoped for users, platform-wide in /admin/reports) ---
_REPORT_SQL: Dict[str, str] = {
    "scans-per-target": """
        SELECT t.target_name, t.environment, COUNT(s.scan_id) AS total_scans
        FROM targets t LEFT JOIN scans s ON s.target_id = t.target_id
        WHERE t.organization_id IN :org_ids AND t.owner_user_id = :owner_user_id
        GROUP BY t.target_id, t.target_name, t.environment ORDER BY total_scans DESC
    """,
    "vulns-by-severity": """
        SELECT v.severity, COUNT(*) AS vuln_count
        FROM vulnerabilities v INNER JOIN targets t ON t.target_id = v.target_id
        WHERE t.organization_id IN :org_ids AND t.owner_user_id = :owner_user_id
        GROUP BY v.severity ORDER BY FIELD(v.severity, 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')
    """,
    "vulns-by-category": """
        SELECT st.category, COUNT(v.vulnerability_id) AS vuln_count
        FROM vulnerabilities v
        INNER JOIN targets t ON t.target_id = v.target_id
        INNER JOIN scan_tests st ON st.test_id = v.test_id
        WHERE t.organization_id IN :org_ids AND t.owner_user_id = :owner_user_id
        GROUP BY st.category ORDER BY vuln_count DESC
    """,
    "critical-high-open": """
        SELECT t.target_name, v.title, v.severity, v.status, e.normalized_path
        FROM vulnerabilities v
        INNER JOIN targets t ON t.target_id = v.target_id
        LEFT JOIN endpoints e ON e.endpoint_id = v.endpoint_id
        WHERE t.organization_id IN :org_ids AND t.owner_user_id = :owner_user_id
          AND v.severity IN ('CRITICAL', 'HIGH')
          AND v.status NOT IN ('FIXED', 'FALSE_POSITIVE', 'ACCEPTED_RISK')
        ORDER BY FIELD(v.severity, 'CRITICAL', 'HIGH'), v.last_detected_at DESC
    """,
    "top-endpoints": """
        SELECT e.http_method, e.normalized_path, COUNT(v.vulnerability_id) AS vuln_count
        FROM endpoints e
        INNER JOIN targets t ON t.target_id = e.target_id
        INNER JOIN vulnerabilities v ON v.endpoint_id = e.endpoint_id
        WHERE t.organization_id IN :org_ids AND t.owner_user_id = :owner_user_id
        GROUP BY e.endpoint_id, e.http_method, e.normalized_path ORDER BY vuln_count DESC LIMIT 10
    """,
    "unscanned-targets": """
        SELECT t.target_name, t.base_url, t.environment
        FROM targets t
        WHERE t.organization_id IN :org_ids AND t.owner_user_id = :owner_user_id
          AND t.authorization_status = 'AUTHORIZED'
          AND NOT EXISTS (SELECT 1 FROM scans s WHERE s.target_id = t.target_id AND s.scan_status = 'COMPLETED')
    """,
    "open-remediation": """
        SELECT rt.task_id, rt.title, rt.priority, rt.task_status, u.full_name AS assigned_to, rt.due_date
        FROM remediation_tasks rt
        INNER JOIN vulnerabilities v ON v.vulnerability_id = rt.vulnerability_id
        INNER JOIN targets t ON t.target_id = v.target_id
        LEFT JOIN users u ON u.user_id = rt.assigned_to_user_id
        WHERE t.organization_id IN :org_ids AND t.owner_user_id = :owner_user_id
          AND rt.task_status IN ('OPEN', 'IN_PROGRESS', 'READY_FOR_RETEST')
        ORDER BY FIELD(rt.priority, 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'), rt.due_date ASC
    """,
    "avg-scan-duration": """
        SELECT v.scan_profile, COUNT(*) AS completed_scans, ROUND(AVG(v.duration_seconds), 1) AS avg_duration_sec
        FROM v_scan_summary v INNER JOIN targets t ON t.target_id = v.target_id
        WHERE v.organization_id IN :org_ids AND t.owner_user_id = :owner_user_id
          AND v.scan_status = 'COMPLETED' AND v.duration_seconds IS NOT NULL
        GROUP BY v.scan_profile
    """,
    "fixed-vs-unresolved": """
        SELECT t.target_name,
               SUM(CASE WHEN v.status = 'FIXED' THEN 1 ELSE 0 END) AS fixed_count,
               SUM(CASE WHEN v.status NOT IN ('FIXED', 'FALSE_POSITIVE', 'ACCEPTED_RISK') THEN 1 ELSE 0 END) AS unresolved_count
        FROM targets t LEFT JOIN vulnerabilities v ON v.target_id = t.target_id
        WHERE t.organization_id IN :org_ids AND t.owner_user_id = :owner_user_id
        GROUP BY t.target_id, t.target_name
    """,
    "monthly-scans": """
        SELECT DATE_FORMAT(s.queued_at, '%Y-%m') AS scan_month, COUNT(*) AS total_scans,
               SUM(CASE WHEN s.scan_status = 'COMPLETED' THEN 1 ELSE 0 END) AS completed_scans,
               SUM(CASE WHEN s.scan_status = 'FAILED' THEN 1 ELSE 0 END) AS failed_scans
        FROM scans s INNER JOIN targets t ON t.target_id = s.target_id
        WHERE t.organization_id IN :org_ids AND t.owner_user_id = :owner_user_id
        GROUP BY DATE_FORMAT(s.queued_at, '%Y-%m') ORDER BY scan_month ASC
    """,
}


_REPORT_SQL_SQLITE: Dict[str, str] = {
    "vulns-by-severity": """
        SELECT v.severity, COUNT(*) AS vuln_count
        FROM vulnerabilities v INNER JOIN targets t ON t.target_id = v.target_id
        WHERE t.organization_id IN :org_ids AND t.owner_user_id = :owner_user_id
        GROUP BY v.severity
        ORDER BY CASE v.severity WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3 WHEN 'LOW' THEN 4 ELSE 5 END
    """,
    "critical-high-open": """
        SELECT t.target_name, v.title, v.severity, v.status, e.normalized_path
        FROM vulnerabilities v
        INNER JOIN targets t ON t.target_id = v.target_id
        LEFT JOIN endpoints e ON e.endpoint_id = v.endpoint_id
        WHERE t.organization_id IN :org_ids AND t.owner_user_id = :owner_user_id
          AND v.severity IN ('CRITICAL', 'HIGH')
          AND v.status NOT IN ('FIXED', 'FALSE_POSITIVE', 'ACCEPTED_RISK')
        ORDER BY CASE v.severity WHEN 'CRITICAL' THEN 1 ELSE 2 END, v.last_detected_at DESC
    """,
    "open-remediation": """
        SELECT rt.task_id, rt.title, rt.priority, rt.task_status, u.full_name AS assigned_to, rt.due_date
        FROM remediation_tasks rt
        INNER JOIN vulnerabilities v ON v.vulnerability_id = rt.vulnerability_id
        INNER JOIN targets t ON t.target_id = v.target_id
        LEFT JOIN users u ON u.user_id = rt.assigned_to_user_id
        WHERE t.organization_id IN :org_ids AND t.owner_user_id = :owner_user_id
          AND rt.task_status IN ('OPEN', 'IN_PROGRESS', 'READY_FOR_RETEST')
        ORDER BY CASE rt.priority WHEN 'CRITICAL' THEN 1 WHEN 'HIGH' THEN 2 WHEN 'MEDIUM' THEN 3 ELSE 4 END, rt.due_date ASC
    """,
    "avg-scan-duration": """
        SELECT s.scan_profile, COUNT(*) AS completed_scans,
               ROUND(AVG((julianday(s.completed_at) - julianday(s.started_at)) * 86400.0), 1) AS avg_duration_sec
        FROM scans s INNER JOIN targets t ON t.target_id = s.target_id
        WHERE t.organization_id IN :org_ids AND t.owner_user_id = :owner_user_id
          AND s.scan_status = 'COMPLETED' AND s.started_at IS NOT NULL AND s.completed_at IS NOT NULL
        GROUP BY s.scan_profile
    """,
    "monthly-scans": """
        SELECT strftime('%Y-%m', s.queued_at) AS scan_month, COUNT(*) AS total_scans,
               SUM(CASE WHEN s.scan_status = 'COMPLETED' THEN 1 ELSE 0 END) AS completed_scans,
               SUM(CASE WHEN s.scan_status = 'FAILED' THEN 1 ELSE 0 END) AS failed_scans
        FROM scans s INNER JOIN targets t ON t.target_id = s.target_id
        WHERE t.organization_id IN :org_ids AND t.owner_user_id = :owner_user_id
        GROUP BY strftime('%Y-%m', s.queued_at) ORDER BY scan_month ASC
    """,
}


def get_report_sql(report_key: str, dialect_name: str) -> Optional[str]:
    if dialect_name.lower() == "sqlite" and report_key in _REPORT_SQL_SQLITE:
        return _REPORT_SQL_SQLITE[report_key]
    return _REPORT_SQL.get(report_key)


@router.get("/reports/{report_key}", tags=["Reports"])
def run_report(
    report_key: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> Dict[str, Any]:
    dialect = db.get_bind().dialect.name
    sql = get_report_sql(report_key, dialect)
    if not sql:
        raise HTTPException(status_code=404, detail=f"Unknown report key '{report_key}'.")
    org_ids = tuple(_accessible_org_ids(db, user))
    if not org_ids:
        return {"report": report_key, "row_count": 0, "rows": []}
    if user.is_platform_admin == 1:
        platform_sql = sql.replace("AND t.owner_user_id = :owner_user_id", "")
        stmt = text(platform_sql).bindparams(bindparam("org_ids", expanding=True))
        rows = [dict(r) for r in db.execute(stmt, {"org_ids": list(org_ids)}).mappings().all()]
    else:
        stmt = text(sql).bindparams(bindparam("org_ids", expanding=True))
        rows = [
            dict(r)
            for r in db.execute(stmt, {"org_ids": list(org_ids), "owner_user_id": user.user_id}).mappings().all()
        ]
    return {"report": report_key, "row_count": len(rows), "rows": rows}
