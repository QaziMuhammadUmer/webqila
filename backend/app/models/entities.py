"""SQLAlchemy 2.x ORM models synchronized 1:1 with database/schema/001_webqila_mysql_heatwave.sql.

Includes explicit CheckConstraint, UniqueConstraint, and Index definitions so SQLite
dev migrations and MySQL HeatWave production DDL share identical relational rules.
"""

from __future__ import annotations

from datetime import date, datetime
from decimal import Decimal
from typing import Any, Optional

from sqlalchemy import (
    CHAR,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.mysql import BIGINT, INTEGER, MEDIUMTEXT, SMALLINT, TINYINT
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.db.session import Base

# Exact MySQL HeatWave column types in production, portable SQLite variants in local dev
UID = BIGINT(unsigned=True).with_variant(Integer, "sqlite")
INT_U = INTEGER(unsigned=True).with_variant(Integer, "sqlite")
SMALL_U = SMALLINT(unsigned=True).with_variant(Integer, "sqlite")
FLAG = TINYINT(1).with_variant(Integer, "sqlite")
PCT_U = TINYINT(unsigned=True).with_variant(Integer, "sqlite")
LONG_TEXT = MEDIUMTEXT().with_variant(Text, "sqlite")


class Organization(Base):
    __tablename__ = "organizations"
    __table_args__ = (
        CheckConstraint("is_active IN (0, 1)", name="chk_orgs_active"),
    )
    organization_id: Mapped[int] = mapped_column(UID, primary_key=True, autoincrement=True)
    organization_name: Mapped[str] = mapped_column(String(150), nullable=False)
    slug: Mapped[str] = mapped_column(String(100), nullable=False, unique=True)
    contact_email: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[int] = mapped_column(FLAG, nullable=False, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=False), server_default=func.now())


class UserRole(Base):
    __tablename__ = "user_roles"
    __table_args__ = (
        CheckConstraint(
            "role_code IN ('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER', 'AUDITOR', 'VIEWER')",
            name="chk_roles_code",
        ),
    )
    role_id: Mapped[int] = mapped_column(UID, primary_key=True, autoincrement=True)
    role_code: Mapped[str] = mapped_column(String(40), nullable=False, unique=True)
    role_name: Mapped[str] = mapped_column(String(80), nullable=False)
    can_manage_org: Mapped[int] = mapped_column(FLAG, nullable=False, default=0)
    can_authorize_targets: Mapped[int] = mapped_column(FLAG, nullable=False, default=0)
    can_launch_scans: Mapped[int] = mapped_column(FLAG, nullable=False, default=0)
    can_manage_vulns: Mapped[int] = mapped_column(FLAG, nullable=False, default=0)
    can_view_audit_logs: Mapped[int] = mapped_column(FLAG, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=False), server_default=func.now())


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("is_active IN (0, 1)", name="chk_users_active"),
        CheckConstraint("account_status IN ('ACTIVE', 'SUSPENDED', 'DEACTIVATED')", name="chk_users_status"),
        CheckConstraint("is_platform_admin IN (0, 1)", name="chk_users_platform_admin"),
    )
    user_id: Mapped[int] = mapped_column(UID, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    full_name: Mapped[str] = mapped_column(String(150), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[int] = mapped_column(FLAG, nullable=False, default=1)
    account_status: Mapped[str] = mapped_column(String(20), nullable=False, default="ACTIVE")
    is_platform_admin: Mapped[int] = mapped_column(FLAG, nullable=False, default=0)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=False))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=False), server_default=func.now())


class OrganizationMembership(Base):
    __tablename__ = "organization_memberships"
    __table_args__ = (
        UniqueConstraint("organization_id", "user_id", name="uq_org_mem_pair"),
        CheckConstraint("membership_status IN ('ACTIVE', 'INVITED', 'SUSPENDED')", name="chk_mem_status"),
    )
    membership_id: Mapped[int] = mapped_column(UID, primary_key=True, autoincrement=True)
    organization_id: Mapped[int] = mapped_column(UID, ForeignKey("organizations.organization_id", ondelete="CASCADE"), nullable=False)
    user_id: Mapped[int] = mapped_column(UID, ForeignKey("users.user_id", ondelete="CASCADE"), nullable=False)
    role_id: Mapped[int] = mapped_column(UID, ForeignKey("user_roles.role_id", ondelete="RESTRICT"), nullable=False)
    membership_status: Mapped[str] = mapped_column(String(20), nullable=False, default="ACTIVE")
    joined_at: Mapped[datetime] = mapped_column(DateTime(timezone=False), server_default=func.now())


class Target(Base):
    __tablename__ = "targets"
    __table_args__ = (
        UniqueConstraint("organization_id", "protocol", "normalized_host", "port", "scope_pattern", name="uq_targets_org_scope"),
        Index("idx_targets_auth_status", "authorization_status"),
        Index("idx_targets_owner", "owner_user_id"),
        CheckConstraint("protocol IN ('HTTP', 'HTTPS')", name="chk_targets_proto"),
        CheckConstraint("environment IN ('LAB', 'DEVELOPMENT', 'STAGING', 'PRODUCTION')", name="chk_targets_env"),
        CheckConstraint("authorization_status IN ('PENDING', 'AUTHORIZED', 'EXPIRED', 'REVOKED')", name="chk_targets_auth"),
        CheckConstraint("max_requests_per_sec BETWEEN 1 AND 50", name="chk_targets_rps"),
        CheckConstraint("allow_private_ip IN (0, 1)", name="chk_targets_priv"),
    )
    target_id: Mapped[int] = mapped_column(UID, primary_key=True, autoincrement=True)
    organization_id: Mapped[int] = mapped_column(UID, ForeignKey("organizations.organization_id", ondelete="RESTRICT"), nullable=False)
    owner_user_id: Mapped[int] = mapped_column(UID, ForeignKey("users.user_id", ondelete="RESTRICT"), nullable=False)
    authorized_by_user_id: Mapped[int] = mapped_column(UID, ForeignKey("users.user_id", ondelete="RESTRICT"), nullable=False)
    target_name: Mapped[str] = mapped_column(String(150), nullable=False)
    base_url: Mapped[str] = mapped_column(String(512), nullable=False)
    normalized_host: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[int] = mapped_column(SMALL_U, nullable=False, default=443)
    protocol: Mapped[str] = mapped_column(String(10), nullable=False, default="HTTPS")
    environment: Mapped[str] = mapped_column(String(20), nullable=False, default="STAGING")
    scope_pattern: Mapped[str] = mapped_column(String(255), nullable=False, default="/*")
    verification_method: Mapped[str] = mapped_column(String(30), nullable=False, default="MANUAL_APPROVAL")
    authorization_status: Mapped[str] = mapped_column(String(20), nullable=False, default="PENDING")
    allow_private_ip: Mapped[int] = mapped_column(FLAG, nullable=False, default=0)
    max_requests_per_sec: Mapped[int] = mapped_column(SMALL_U, nullable=False, default=5)
    authorized_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=False))
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=False))
    notes: Mapped[Optional[str]] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=False), server_default=func.now())


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (
        Index("idx_scans_target_queued", "target_id", "queued_at"),
        Index("idx_scans_status", "scan_status"),
        CheckConstraint("scan_profile IN ('PASSIVE', 'SAFE_ACTIVE', 'STANDARD', 'RETEST', 'FULL')", name="chk_scans_profile"),
        CheckConstraint("scan_status IN ('QUEUED', 'RUNNING', 'COMPLETED', 'FAILED', 'CANCELLED')", name="chk_scans_status"),
        CheckConstraint("progress_percent BETWEEN 0 AND 100", name="chk_scans_progress"),
        CheckConstraint("is_demo_result IN (0, 1)", name="chk_scans_demo"),
    )
    scan_id: Mapped[int] = mapped_column(UID, primary_key=True, autoincrement=True)
    target_id: Mapped[int] = mapped_column(UID, ForeignKey("targets.target_id", ondelete="RESTRICT"), nullable=False)
    triggered_by_user_id: Mapped[int] = mapped_column(UID, ForeignKey("users.user_id", ondelete="RESTRICT"), nullable=False)
    scan_profile: Mapped[str] = mapped_column(String(25), nullable=False, default="STANDARD")
    enabled_checks: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    scan_status: Mapped[str] = mapped_column(String(20), nullable=False, default="QUEUED")
    progress_percent: Mapped[int] = mapped_column(PCT_U, nullable=False, default=0)
    max_pages: Mapped[int] = mapped_column(INT_U, nullable=False, default=100)
    endpoints_discovered: Mapped[int] = mapped_column(INT_U, nullable=False, default=0)
    vulns_found: Mapped[int] = mapped_column(INT_U, nullable=False, default=0)
    is_demo_result: Mapped[int] = mapped_column(FLAG, nullable=False, default=0)
    queued_at: Mapped[datetime] = mapped_column(DateTime(timezone=False), server_default=func.now())
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=False))
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=False))
    error_summary: Mapped[Optional[str]] = mapped_column(Text)


class Endpoint(Base):
    __tablename__ = "endpoints"
    __table_args__ = (
        UniqueConstraint("target_id", "endpoint_hash", name="uq_endpoints_target_hash"),
        CheckConstraint(
            "http_method IN ('GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS')",
            name="chk_ep_method",
        ),
    )
    endpoint_id: Mapped[int] = mapped_column(UID, primary_key=True, autoincrement=True)
    target_id: Mapped[int] = mapped_column(UID, ForeignKey("targets.target_id", ondelete="CASCADE"), nullable=False)
    last_scan_id: Mapped[Optional[int]] = mapped_column(UID, ForeignKey("scans.scan_id", ondelete="SET NULL"))
    http_method: Mapped[str] = mapped_column(String(10), nullable=False)
    normalized_path: Mapped[str] = mapped_column(String(512), nullable=False)
    full_url: Mapped[str] = mapped_column(String(1024), nullable=False)
    endpoint_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    last_http_status: Mapped[Optional[int]] = mapped_column(SMALL_U)
    content_type: Mapped[Optional[str]] = mapped_column(String(120))
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=False), server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=False), server_default=func.now())


class ScanTest(Base):
    __tablename__ = "scan_tests"
    __table_args__ = (
        CheckConstraint("default_severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')", name="chk_tests_sev"),
        CheckConstraint(
            "category IN ('SQL_INJECTION', 'XSS', 'AUTH_WEAKNESS', 'ACCESS_CONTROL_IDOR', "
            "'CSRF', 'SECURITY_HEADERS_COOKIES', 'PATH_TRAVERSAL', 'FILE_UPLOAD', "
            "'INFO_DISCLOSURE', 'EXTERNAL_ZAP', 'EXTERNAL_NUCLEI')",
            name="chk_tests_cat",
        ),
    )
    test_id: Mapped[int] = mapped_column(UID, primary_key=True, autoincrement=True)
    detector_code: Mapped[str] = mapped_column(String(40), nullable=False, unique=True)
    category: Mapped[str] = mapped_column(String(40), nullable=False)
    test_name: Mapped[str] = mapped_column(String(150), nullable=False)
    default_severity: Mapped[str] = mapped_column(String(15), nullable=False)
    is_enabled: Mapped[int] = mapped_column(FLAG, nullable=False, default=1)
    remediation_template: Mapped[str] = mapped_column(Text, nullable=False)


class TestExecution(Base):
    __tablename__ = "test_executions"
    __table_args__ = (
        Index("idx_exec_scan", "scan_id"),
        CheckConstraint("execution_status IN ('PASSED', 'VULNERABLE', 'SKIPPED', 'ERROR')", name="chk_exec_status"),
    )
    execution_id: Mapped[int] = mapped_column(UID, primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(UID, ForeignKey("scans.scan_id", ondelete="CASCADE"), nullable=False)
    test_id: Mapped[int] = mapped_column(UID, ForeignKey("scan_tests.test_id", ondelete="RESTRICT"), nullable=False)
    endpoint_id: Mapped[Optional[int]] = mapped_column(UID, ForeignKey("endpoints.endpoint_id", ondelete="SET NULL"))
    execution_status: Mapped[str] = mapped_column(String(20), nullable=False)
    duration_ms: Mapped[Optional[int]] = mapped_column(INT_U)
    error_detail: Mapped[Optional[str]] = mapped_column(String(512))
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=False), server_default=func.now())


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    __table_args__ = (
        UniqueConstraint("target_id", "fingerprint", name="uq_vulns_target_fp"),
        Index("idx_vulns_sev_status", "severity", "status"),
        CheckConstraint("severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')", name="chk_vuln_sev"),
        CheckConstraint("confidence_score >= 0.00 AND confidence_score <= 1.00", name="chk_vuln_conf"),
        CheckConstraint(
            "status IN ('OPEN', 'IN_PROGRESS', 'PENDING_RETEST', 'FIXED', 'REOPENED', 'ACCEPTED_RISK', 'FALSE_POSITIVE')",
            name="chk_vuln_status",
        ),
    )
    vulnerability_id: Mapped[int] = mapped_column(UID, primary_key=True, autoincrement=True)
    target_id: Mapped[int] = mapped_column(UID, ForeignKey("targets.target_id", ondelete="CASCADE"), nullable=False)
    test_id: Mapped[int] = mapped_column(UID, ForeignKey("scan_tests.test_id", ondelete="RESTRICT"), nullable=False)
    endpoint_id: Mapped[Optional[int]] = mapped_column(UID, ForeignKey("endpoints.endpoint_id", ondelete="SET NULL"))
    last_scan_id: Mapped[Optional[int]] = mapped_column(UID, ForeignKey("scans.scan_id", ondelete="SET NULL"))
    fingerprint: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(15), nullable=False)
    confidence_score: Mapped[Decimal] = mapped_column(Numeric(5, 2), nullable=False, default=Decimal("0.80"))
    status: Mapped[str] = mapped_column(String(25), nullable=False, default="OPEN")
    occurrence_count: Mapped[int] = mapped_column(INT_U, nullable=False, default=1)
    remediation_guidance: Mapped[str] = mapped_column(Text, nullable=False)
    first_detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=False), server_default=func.now())
    last_detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=False), server_default=func.now())
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=False))


class Evidence(Base):
    __tablename__ = "evidence"
    __table_args__ = (
        Index("idx_evidence_vuln", "vulnerability_id"),
    )
    evidence_id: Mapped[int] = mapped_column(UID, primary_key=True, autoincrement=True)
    vulnerability_id: Mapped[int] = mapped_column(UID, ForeignKey("vulnerabilities.vulnerability_id", ondelete="CASCADE"), nullable=False)
    evidence_type: Mapped[str] = mapped_column(String(30), nullable=False)
    title: Mapped[str] = mapped_column(String(180), nullable=False)
    content_sanitized: Mapped[str] = mapped_column(LONG_TEXT, nullable=False)
    content_hash: Mapped[str] = mapped_column(CHAR(64), nullable=False)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=False), server_default=func.now())


class RemediationTask(Base):
    __tablename__ = "remediation_tasks"
    __table_args__ = (
        Index("idx_rem_status", "task_status"),
        CheckConstraint("priority IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')", name="chk_rem_prio"),
        CheckConstraint("task_status IN ('OPEN', 'IN_PROGRESS', 'READY_FOR_RETEST', 'VERIFIED_FIXED')", name="chk_rem_status"),
    )
    task_id: Mapped[int] = mapped_column(UID, primary_key=True, autoincrement=True)
    vulnerability_id: Mapped[int] = mapped_column(UID, ForeignKey("vulnerabilities.vulnerability_id", ondelete="CASCADE"), nullable=False)
    assigned_to_user_id: Mapped[Optional[int]] = mapped_column(UID, ForeignKey("users.user_id", ondelete="SET NULL"))
    created_by_user_id: Mapped[int] = mapped_column(UID, ForeignKey("users.user_id", ondelete="RESTRICT"), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    priority: Mapped[str] = mapped_column(String(15), nullable=False, default="MEDIUM")
    task_status: Mapped[str] = mapped_column(String(25), nullable=False, default="OPEN")
    due_date: Mapped[Optional[date]] = mapped_column(Date)
    resolution_notes: Mapped[Optional[str]] = mapped_column(Text)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=False))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=False), server_default=func.now())


class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("idx_audit_org_created", "organization_id", "created_at"),
        CheckConstraint("outcome IN ('SUCCESS', 'DENIED', 'FAILURE')", name="chk_audit_outcome"),
    )
    audit_log_id: Mapped[int] = mapped_column(UID, primary_key=True, autoincrement=True)
    organization_id: Mapped[Optional[int]] = mapped_column(UID, ForeignKey("organizations.organization_id", ondelete="SET NULL"))
    actor_user_id: Mapped[Optional[int]] = mapped_column(UID, ForeignKey("users.user_id", ondelete="SET NULL"))
    action_type: Mapped[str] = mapped_column(String(60), nullable=False)
    entity_type: Mapped[str] = mapped_column(String(50), nullable=False)
    entity_id: Mapped[Optional[int]] = mapped_column(UID)
    outcome: Mapped[str] = mapped_column(String(15), nullable=False, default="SUCCESS")
    source_ip: Mapped[Optional[str]] = mapped_column(String(45))
    details_json: Mapped[Optional[dict[str, Any]]] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=False), server_default=func.now())


class SystemSetting(Base):
    __tablename__ = "system_settings"
    setting_key: Mapped[str] = mapped_column(String(80), primary_key=True)
    setting_value: Mapped[Any] = mapped_column(JSON, nullable=False)
    description: Mapped[str] = mapped_column(String(255), nullable=False)
    updated_by_user_id: Mapped[Optional[int]] = mapped_column(UID, ForeignKey("users.user_id", ondelete="SET NULL"))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=False), server_default=func.now(), onupdate=func.now())
