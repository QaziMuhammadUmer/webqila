"""Dedicated server-side RBAC Admin API router (/api/v1/admin/*) for WebQila."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.app.api.v1.router import (
    _client_ip,
    _validate_target_url_policy,
    get_current_user,
    get_report_sql,
)
from backend.app.core.config import get_settings
from backend.app.core.security import hash_password
from backend.app.db.session import get_db
from backend.app.models.entities import (
    AuditLog,
    Endpoint,
    Organization,
    OrganizationMembership,
    Scan,
    ScanTest,
    SystemSetting,
    Target,
    User,
    UserRole,
    Vulnerability,
)
from backend.app.schemas.api import (
    AdminUserCreate,
    AdminUserUpdate,
    ScannerModuleUpdate,
    SystemSettingsUpdate,
    TargetAuthorizationUpdate,
    VulnStatusUpdate,
)

# Prefix is applied dynamically in main.py from settings.api_prefix + "/admin"
admin_router = APIRouter(tags=["Admin"])


def require_admin(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> User:
    """Strictly enforce platform administrator privileges server-side; log denied attempts."""
    if user.is_platform_admin != 1 or user.account_status != "ACTIVE" or user.is_active != 1:
        db.add(
            AuditLog(
                actor_user_id=user.user_id,
                action_type="ADMIN_ACCESS_DENIED",
                entity_type="admin_api",
                entity_id=None,
                outcome="DENIED",
                source_ip=_client_ip(request),
                details_json={"path": request.url.path},
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required.",
        )
    return user


def _log_admin(
    db: Session,
    admin: User,
    request: Request,
    action_type: str,
    entity_type: str,
    entity_id: Optional[int],
    details: Optional[Dict[str, Any]] = None,
    org_id: Optional[int] = None,
) -> None:
    db.add(
        AuditLog(
            organization_id=org_id,
            actor_user_id=admin.user_id,
            action_type=action_type,
            entity_type=entity_type,
            entity_id=entity_id,
            outcome="SUCCESS",
            source_ip=_client_ip(request),
            details_json=details,
        )
    )


# 1. Admin Dashboard (live platform-wide statistics)
@admin_router.get("/dashboard")
def admin_dashboard(
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> Dict[str, Any]:
    users_all = db.query(User).all()
    targets_all = db.query(Target).all()
    scans_all = db.query(Scan).all()
    vulns_all = db.query(Vulnerability).all()
    open_vulns = [v for v in vulns_all if v.status not in {"FIXED", "FALSE_POSITIVE", "ACCEPTED_RISK"}]
    recent_logs = (
        db.query(AuditLog, User.full_name)
        .outerjoin(User, User.user_id == AuditLog.actor_user_id)
        .order_by(AuditLog.created_at.desc())
        .limit(8)
        .all()
    )
    return {
        "users": {
            "total": len(users_all),
            "active": sum(1 for u in users_all if u.account_status == "ACTIVE"),
            "suspended": sum(1 for u in users_all if u.account_status == "SUSPENDED"),
            "deactivated": sum(1 for u in users_all if u.account_status == "DEACTIVATED"),
            "admins": sum(1 for u in users_all if u.is_platform_admin == 1),
        },
        "targets": {
            "total": len(targets_all),
            "authorized": sum(1 for t in targets_all if t.authorization_status == "AUTHORIZED"),
            "pending": sum(1 for t in targets_all if t.authorization_status == "PENDING"),
            "revoked": sum(1 for t in targets_all if t.authorization_status == "REVOKED"),
        },
        "scans": {
            "total": len(scans_all),
            "queued": sum(1 for s in scans_all if s.scan_status == "QUEUED"),
            "running": sum(1 for s in scans_all if s.scan_status == "RUNNING"),
            "completed": sum(1 for s in scans_all if s.scan_status == "COMPLETED"),
            "failed": sum(1 for s in scans_all if s.scan_status == "FAILED"),
        },
        "vulnerabilities": {
            "total": len(vulns_all),
            "open": len(open_vulns),
            "critical": sum(1 for v in open_vulns if v.severity == "CRITICAL"),
            "high": sum(1 for v in open_vulns if v.severity == "HIGH"),
            "medium": sum(1 for v in open_vulns if v.severity == "MEDIUM"),
            "low": sum(1 for v in open_vulns if v.severity == "LOW"),
        },
        "recent_audit_logs": [
            {
                "audit_log_id": log.audit_log_id,
                "actor_name": name or "System",
                "action_type": log.action_type,
                "entity_type": log.entity_type,
                "outcome": log.outcome,
                "created_at": log.created_at.isoformat()[:16].replace("T", " "),
            }
            for log, name in recent_logs
        ],
    }


# 2. User Management
@admin_router.get("/users")
def admin_list_users(
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> List[Dict[str, Any]]:
    users = db.query(User).order_by(User.created_at.desc()).all()
    results: List[Dict[str, Any]] = []
    for u in users:
        mem_row = (
            db.query(OrganizationMembership, UserRole.role_code)
            .join(UserRole, UserRole.role_id == OrganizationMembership.role_id)
            .filter(OrganizationMembership.user_id == u.user_id)
            .first()
        )
        role_code = mem_row[1] if mem_row else "VIEWER"
        org_id = mem_row[0].organization_id if mem_row else None
        target_count = db.query(Target).filter(Target.owner_user_id == u.user_id).count()
        scan_count = db.query(Scan).filter(Scan.triggered_by_user_id == u.user_id).count()
        results.append({
            "user_id": u.user_id,
            "full_name": u.full_name,
            "email": u.email,
            "role_code": role_code,
            "organization_id": org_id,
            "account_status": u.account_status,
            "is_platform_admin": bool(u.is_platform_admin),
            "target_count": target_count,
            "scan_count": scan_count,
            "last_login_at": u.last_login_at.isoformat()[:16].replace("T", " ") if u.last_login_at else None,
            "created_at": u.created_at.isoformat()[:10],
        })
    return results


@admin_router.post("/users", status_code=201)
def admin_create_user(
    payload: AdminUserCreate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> Dict[str, Any]:
    email = payload.email.lower().strip()
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(status_code=409, detail="Email is already registered.")
    org = db.get(Organization, payload.organization_id)
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found.")
    role = db.query(UserRole).filter(UserRole.role_code == payload.role_code).first()
    if not role:
        raise HTTPException(status_code=400, detail="Invalid role code.")
    user = User(
        email=email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        is_active=1,
        account_status="ACTIVE",
        is_platform_admin=1 if payload.is_platform_admin else 0,
    )
    db.add(user)
    db.flush()
    db.add(
        OrganizationMembership(
            organization_id=org.organization_id,
            user_id=user.user_id,
            role_id=role.role_id,
            membership_status="ACTIVE",
        )
    )
    _log_admin(
        db,
        admin,
        request,
        "ADMIN_USER_CREATED",
        "users",
        user.user_id,
        {"email": email, "role": payload.role_code, "is_platform_admin": payload.is_platform_admin},
        org_id=org.organization_id,
    )
    db.commit()
    return {"user_id": user.user_id, "email": user.email, "role_code": payload.role_code}


@admin_router.patch("/users/{user_id}")
def admin_update_user(
    user_id: int,
    payload: AdminUserUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> Dict[str, Any]:
    target_user = db.get(User, user_id)
    if not target_user:
        raise HTTPException(status_code=404, detail="User not found.")

    if target_user.user_id == admin.user_id:
        if payload.account_status and payload.account_status != "ACTIVE":
            raise HTTPException(status_code=400, detail="Admins cannot suspend or deactivate their own account.")
        if payload.is_platform_admin is False:
            raise HTTPException(status_code=400, detail="Admins cannot remove their own admin privileges.")

    changes: Dict[str, Any] = {}
    if payload.full_name is not None:
        target_user.full_name = payload.full_name.strip()
        changes["full_name"] = target_user.full_name
    if payload.account_status is not None:
        target_user.account_status = payload.account_status
        target_user.is_active = 1 if payload.account_status == "ACTIVE" else 0
        changes["account_status"] = payload.account_status
    if payload.is_platform_admin is not None:
        target_user.is_platform_admin = 1 if payload.is_platform_admin else 0
        changes["is_platform_admin"] = payload.is_platform_admin
    if payload.role_code is not None:
        role = db.query(UserRole).filter(UserRole.role_code == payload.role_code).first()
        if not role:
            raise HTTPException(status_code=400, detail="Invalid role code.")
        mem = db.query(OrganizationMembership).filter(OrganizationMembership.user_id == target_user.user_id).first()
        if mem:
            mem.role_id = role.role_id
        else:
            default_org = db.query(Organization).order_by(Organization.organization_id.asc()).first()
            if default_org:
                db.add(
                    OrganizationMembership(
                        organization_id=default_org.organization_id,
                        user_id=target_user.user_id,
                        role_id=role.role_id,
                        membership_status="ACTIVE",
                    )
                )
        changes["role_code"] = payload.role_code

    _log_admin(db, admin, request, "ADMIN_USER_UPDATED", "users", target_user.user_id, changes)
    db.commit()
    return {"user_id": target_user.user_id, "updated": changes}


# 3. Target Management (all users)
@admin_router.get("/targets")
def admin_list_targets(
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> List[Dict[str, Any]]:
    rows = (
        db.query(Target, User.full_name, User.email)
        .join(User, User.user_id == Target.owner_user_id)
        .order_by(Target.created_at.desc())
        .all()
    )
    return [
        {
            "target_id": t.target_id,
            "organization_id": t.organization_id,
            "owner_user_id": t.owner_user_id,
            "owner_name": owner_name,
            "owner_email": owner_email,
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
        for t, owner_name, owner_email in rows
    ]


@admin_router.patch("/targets/{target_id}/authorization")
def admin_update_target_auth(
    target_id: int,
    payload: TargetAuthorizationUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> Dict[str, Any]:
    target = db.get(Target, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found.")
    if payload.authorization_status == "AUTHORIZED":
        _validate_target_url_policy(target.base_url, bool(target.allow_private_ip))
        target.authorized_at = datetime.now(timezone.utc).replace(tzinfo=None)
        target.authorized_by_user_id = admin.user_id
    target.authorization_status = payload.authorization_status
    _log_admin(
        db,
        admin,
        request,
        f"ADMIN_TARGET_{payload.authorization_status}",
        "targets",
        target.target_id,
        {"host": target.normalized_host},
        org_id=target.organization_id,
    )
    db.commit()
    return {"target_id": target.target_id, "authorization_status": target.authorization_status}


# 4. Scan Management (all users)
@admin_router.get("/scans")
def admin_list_scans(
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> List[Dict[str, Any]]:
    rows = (
        db.query(Scan, Target.target_name, User.full_name)
        .join(Target, Target.target_id == Scan.target_id)
        .join(User, User.user_id == Scan.triggered_by_user_id)
        .order_by(Scan.queued_at.desc())
        .limit(200)
        .all()
    )
    return [
        {
            "scan_id": s.scan_id,
            "target_id": s.target_id,
            "target_name": target_name,
            "triggered_by": actor_name,
            "scan_profile": s.scan_profile,
            "enabled_checks": list(s.enabled_checks or []),
            "scan_status": s.scan_status,
            "progress_percent": s.progress_percent,
            "vulns_found": s.vulns_found,
            "is_demo_result": bool(s.is_demo_result),
            "queued_at": s.queued_at.isoformat()[:16].replace("T", " "),
            "duration_seconds": int((s.completed_at - s.started_at).total_seconds())
            if (s.started_at and s.completed_at)
            else None,
        }
        for s, target_name, actor_name in rows
    ]


@admin_router.post("/scans/{scan_id}/cancel")
def admin_cancel_scan(
    scan_id: int,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> Dict[str, Any]:
    scan = db.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan job not found.")
    if scan.scan_status not in {"QUEUED", "RUNNING"}:
        raise HTTPException(status_code=400, detail="Only queued or running scans can be cancelled.")
    scan.scan_status = "CANCELLED"
    scan.completed_at = datetime.now(timezone.utc).replace(tzinfo=None)
    _log_admin(db, admin, request, "ADMIN_SCAN_CANCELLED", "scans", scan.scan_id)
    db.commit()
    return {"scan_id": scan.scan_id, "scan_status": scan.scan_status}


# 5. Vulnerability Overview (all users)
@admin_router.get("/vulnerabilities")
def admin_list_vulnerabilities(
    severity: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> List[Dict[str, Any]]:
    q = (
        db.query(Vulnerability, ScanTest, Target.target_name, User.full_name, Endpoint)
        .join(Target, Target.target_id == Vulnerability.target_id)
        .join(User, User.user_id == Target.owner_user_id)
        .join(ScanTest, ScanTest.test_id == Vulnerability.test_id)
        .outerjoin(Endpoint, Endpoint.endpoint_id == Vulnerability.endpoint_id)
    )
    if severity:
        q = q.filter(Vulnerability.severity == severity.upper())
    rows = q.order_by(Vulnerability.last_detected_at.desc()).limit(300).all()
    return [
        {
            "vulnerability_id": v.vulnerability_id,
            "target_name": target_name,
            "owner_name": owner_name,
            "detector_code": st.detector_code,
            "category": st.category,
            "title": v.title,
            "severity": v.severity,
            "status": v.status,
            "endpoint": f"{ep.http_method} {ep.normalized_path}" if ep else "—",
            "last_detected_at": v.last_detected_at.isoformat()[:10],
        }
        for v, st, target_name, owner_name, ep in rows
    ]


@admin_router.patch("/vulnerabilities/{vulnerability_id}/status")
def admin_update_vuln_status(
    vulnerability_id: int,
    payload: VulnStatusUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> Dict[str, Any]:
    vuln = db.get(Vulnerability, vulnerability_id)
    if not vuln:
        raise HTTPException(status_code=404, detail="Vulnerability not found.")
    prev = vuln.status
    vuln.status = payload.status
    vuln.resolved_at = datetime.now(timezone.utc).replace(tzinfo=None) if payload.status == "FIXED" else None
    _log_admin(
        db,
        admin,
        request,
        "ADMIN_VULN_STATUS_UPDATED",
        "vulnerabilities",
        vuln.vulnerability_id,
        {"from": prev, "to": payload.status},
    )
    db.commit()
    return {"vulnerability_id": vuln.vulnerability_id, "status": vuln.status}


# 6. Platform-Wide Reports
@admin_router.get("/reports/{report_key}")
def admin_run_report(
    report_key: str,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> Dict[str, Any]:
    base_sql = get_report_sql(report_key, db.get_bind().dialect.name)
    if not base_sql:
        raise HTTPException(status_code=404, detail=f"Unknown report key '{report_key}'.")
    org_ids = [o_id for (o_id,) in db.query(Organization.organization_id).all()]
    if not org_ids:
        return {"report": report_key, "row_count": 0, "rows": []}
    from sqlalchemy import bindparam

    platform_sql = base_sql.replace("AND t.owner_user_id = :owner_user_id", "")
    platform_stmt = text(platform_sql).bindparams(bindparam("org_ids", expanding=True))
    rows = [dict(r) for r in db.execute(platform_stmt, {"org_ids": org_ids}).mappings().all()]
    return {"report": report_key, "row_count": len(rows), "rows": rows}


# 7. Scanner Configuration
@admin_router.get("/scanner-config")
def admin_get_scanner_config(
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> List[Dict[str, Any]]:
    tests = db.query(ScanTest).order_by(ScanTest.category.asc(), ScanTest.detector_code.asc()).all()
    return [
        {
            "test_id": t.test_id,
            "detector_code": t.detector_code,
            "category": t.category,
            "test_name": t.test_name,
            "default_severity": t.default_severity,
            "is_enabled": bool(t.is_enabled),
        }
        for t in tests
    ]


@admin_router.patch("/scanner-config/{test_id}")
def admin_update_scanner_module(
    test_id: int,
    payload: ScannerModuleUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> Dict[str, Any]:
    test_mod = db.get(ScanTest, test_id)
    if not test_mod:
        raise HTTPException(status_code=404, detail="Scanner module not found.")
    changes: Dict[str, Any] = {}
    if payload.is_enabled is not None:
        test_mod.is_enabled = 1 if payload.is_enabled else 0
        changes["is_enabled"] = payload.is_enabled
    if payload.default_severity is not None:
        test_mod.default_severity = payload.default_severity
        changes["default_severity"] = payload.default_severity
    _log_admin(db, admin, request, "SCANNER_MODULE_UPDATED", "scan_tests", test_mod.test_id, changes)
    db.commit()
    return {"test_id": test_mod.test_id, "detector_code": test_mod.detector_code, "updated": changes}


# 8. Audit Logs
@admin_router.get("/audit-logs")
def admin_list_audit_logs(
    outcome: Optional[str] = Query(default=None),
    limit: int = Query(default=150, ge=1, le=500),
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> List[Dict[str, Any]]:
    q = db.query(AuditLog, User.full_name).outerjoin(User, User.user_id == AuditLog.actor_user_id)
    if outcome:
        q = q.filter(AuditLog.outcome == outcome.upper())
    rows = q.order_by(AuditLog.created_at.desc()).limit(limit).all()
    return [
        {
            "audit_log_id": log.audit_log_id,
            "actor_name": name or "System",
            "action_type": log.action_type,
            "entity_type": log.entity_type,
            "entity_id": log.entity_id,
            "outcome": log.outcome,
            "source_ip": log.source_ip or "—",
            "details": log.details_json,
            "created_at": log.created_at.isoformat()[:16].replace("T", " "),
        }
        for log, name in rows
    ]


# 9. System Settings
@admin_router.get("/settings")
def admin_get_settings(
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> Dict[str, Any]:
    env_cfg = get_settings()
    rows = db.query(SystemSetting).order_by(SystemSetting.setting_key.asc()).all()
    return {
        "runtime": {
            "env": env_cfg.env,
            "is_production": env_cfg.is_production,
            "allow_private_lab_targets_env": env_cfg.allow_private_lab_targets,
        },
        "settings": [
            {
                "setting_key": r.setting_key,
                "setting_value": r.setting_value,
                "description": r.description,
                "updated_at": r.updated_at.isoformat()[:16].replace("T", " "),
            }
            for r in rows
        ],
    }


@admin_router.put("/settings")
def admin_update_settings(
    payload: SystemSettingsUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> Dict[str, Any]:
    env_cfg = get_settings()
    updates = payload.model_dump(exclude_unset=True)
    if env_cfg.is_production and updates.get("allow_private_lab_targets") is True:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Private lab targets cannot be enabled in production.",
        )
    for key, val in updates.items():
        row = db.get(SystemSetting, key)
        if row:
            row.setting_value = val
            row.updated_by_user_id = admin.user_id
        else:
            db.add(
                SystemSetting(
                    setting_key=key,
                    setting_value=val,
                    description=f"Managed setting: {key}",
                    updated_by_user_id=admin.user_id,
                )
            )
    _log_admin(db, admin, request, "SYSTEM_SETTINGS_UPDATED", "system_settings", None, updates)
    db.commit()
    return {"updated": updates}
