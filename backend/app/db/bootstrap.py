"""Idempotent system reference-data bootstrapper (SQLite dev & MySQL HeatWave prod).

Inserts ONLY RBAC role definitions, WebQila detector catalog entries, and safe
default system settings. NEVER inserts demo users, organizations, targets, scans,
vulnerabilities, evidence, remediation tasks, or audit logs.

Usage:
    python -m backend.app.db.bootstrap
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from backend.app.db.session import SessionLocal
from backend.app.models.entities import ScanTest, SystemSetting, UserRole

REFERENCE_ROLES = (
    ("ADMIN", "Administrator", 1, 1, 1, 1, 1),
    ("SECURITY_ANALYST", "Security Analyst", 0, 1, 1, 1, 1),
    ("DEVELOPER", "Developer", 0, 0, 0, 1, 0),
    ("AUDITOR", "Auditor", 0, 0, 0, 0, 1),
    ("VIEWER", "Viewer", 0, 0, 0, 0, 0),
)

REFERENCE_TESTS = (
    ("WS-SQLI-001", "SQL_INJECTION", "SQL Error Signature Detection", "CRITICAL", "Use parameterized queries and suppress raw database error output."),
    ("WS-XSS-001", "XSS", "Reflected XSS Canary Check", "HIGH", "Apply context-aware HTML escaping and strict Content-Security-Policy."),
    ("WS-AUTH-001", "AUTH_WEAKNESS", "Authentication Hardening Audit", "HIGH", "Serve auth strictly over HTTPS with Cache-Control: no-store."),
    ("WS-AC-001", "ACCESS_CONTROL_IDOR", "Access Control & IDOR Indicator", "HIGH", "Verify session auth and object ownership server-side on every endpoint."),
    ("WS-CSRF-001", "CSRF", "Anti-CSRF Form Token Audit", "MEDIUM", "Include per-session CSRF tokens and SameSite=Lax/Strict cookies."),
    ("WS-HDR-001", "SECURITY_HEADERS_COOKIES", "Missing Security Headers", "MEDIUM", "Configure CSP, HSTS, X-Content-Type-Options, and X-Frame-Options."),
    ("WS-CKI-001", "SECURITY_HEADERS_COOKIES", "Insecure Cookie Attributes", "MEDIUM", "Set Secure, HttpOnly, and SameSite flags on session cookies."),
    ("WS-CORS-001", "SECURITY_HEADERS_COOKIES", "Permissive CORS Policy", "HIGH", "Validate Origin against an explicit allowlist; avoid wildcard + credentials."),
    ("WS-PATH-001", "PATH_TRAVERSAL", "Directory & Path Traversal Check", "CRITICAL", "Disable directory indexing and canonicalize paths against an allowlisted root."),
    ("WS-UPL-001", "FILE_UPLOAD", "File Upload Control Review", "MEDIUM", "Restrict extensions, validate MIME magic bytes, and store outside web root."),
    ("WS-INFO-001", "INFO_DISCLOSURE", "Banner & Debug Leak Detection", "LOW", "Suppress version headers and disable debug trace output in production."),
    ("WS-API-001", "INFO_DISCLOSURE", "GraphQL Introspection Check", "MEDIUM", "Disable GraphQL introspection in production and enforce field-level auth."),
    ("WS-API-002", "ACCESS_CONTROL_IDOR", "API Excessive Data Exposure", "HIGH", "Use explicit response DTO allowlists to exclude secrets and sensitive fields."),
    ("WS-TLS-001", "SECURITY_HEADERS_COOKIES", "TLS & HSTS Hardening Audit", "HIGH", "Disable TLS 1.0/1.1 and set HSTS max-age to at least 180 days."),
    ("WS-CFG-001", "INFO_DISCLOSURE", "Exposed Configuration Signature", "CRITICAL", "Block public access to dotfiles, backups, and diagnostic pages."),
    ("WS-INJ-002", "SQL_INJECTION", "Template/NoSQL/LDAP Error Indicator", "HIGH", "Use safe parameterized APIs and suppress backend parser errors."),
    ("WS-DOM-001", "XSS", "DOM XSS Source/Sink Indicator", "MEDIUM", "Replace unsafe DOM sinks with textContent or strict sanitization."),
)

REFERENCE_SETTINGS = (
    ("max_requests_per_sec", 5, "Global maximum requests per second allowed per target scan."),
    ("max_pages_per_scan", 100, "Default maximum pages crawled per scan job."),
    ("allow_private_lab_targets", False, "Permit private RFC1918 lab targets outside production."),
    ("require_target_authorization", True, "Block scans unless target authorization_status is AUTHORIZED."),
    ("registration_enabled", True, "Allow self-service Viewer account registration."),
    ("audit_retention_days", 90, "Number of days to retain audit log entries."),
    ("session_timeout_minutes", 60, "Access token lifetime in minutes."),
)


def ensure_reference_data(db: Session) -> None:
    """Idempotently populate system roles, detector definitions, and default settings."""
    existing_roles = {r.role_code for r in db.query(UserRole).all()}
    for code, name, m_org, auth_t, l_scan, m_vuln, v_audit in REFERENCE_ROLES:
        if code not in existing_roles:
            db.add(
                UserRole(
                    role_code=code,
                    role_name=name,
                    can_manage_org=m_org,
                    can_authorize_targets=auth_t,
                    can_launch_scans=l_scan,
                    can_manage_vulns=m_vuln,
                    can_view_audit_logs=v_audit,
                )
            )

    existing_tests = {t.detector_code for t in db.query(ScanTest).all()}
    for code, cat, name, sev, rem in REFERENCE_TESTS:
        if code not in existing_tests:
            db.add(
                ScanTest(
                    detector_code=code,
                    category=cat,
                    test_name=name,
                    default_severity=sev,
                    is_enabled=1,
                    remediation_template=rem,
                )
            )

    existing_settings = {s.setting_key for s in db.query(SystemSetting).all()}
    for key, val, desc in REFERENCE_SETTINGS:
        if key not in existing_settings:
            db.add(SystemSetting(setting_key=key, setting_value=val, description=desc))

    db.flush()


def main() -> None:
    db = SessionLocal()
    try:
        ensure_reference_data(db)
        db.commit()
        print("WebQila system reference data initialized (0 demo records inserted).")
    finally:
        db.close()


if __name__ == "__main__":
    main()
