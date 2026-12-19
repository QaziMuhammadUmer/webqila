"""Secure CLI bootstrap utility to create or promote the first WebQila platform administrator.

Usage (interactive password prompt, never exposed on the command line):
    python -m backend.app.db.create_admin --email admin@example.com --name "Platform Admin"

Or pipe a password over stdin for automated provisioning:
    printf '%s' "$ADMIN_PASS" | python -m backend.app.db.create_admin --email admin@example.com --name "Platform Admin" --password-stdin
"""

from __future__ import annotations

import argparse
import getpass
import re
import sys
from typing import Optional

from backend.app.core.security import hash_password
from backend.app.db.bootstrap import ensure_reference_data
from backend.app.db.session import SessionLocal
from backend.app.models.entities import (
    AuditLog,
    Organization,
    OrganizationMembership,
    User,
    UserRole,
)

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def validate_bootstrap_password(password: str) -> Optional[str]:
    """Return an error string if the password does not meet strong bootstrap requirements."""
    if len(password) < 12:
        return "Administrator password must be at least 12 characters long."
    if not re.search(r"[A-Z]", password):
        return "Administrator password must include at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return "Administrator password must include at least one lowercase letter."
    if not re.search(r"\d", password):
        return "Administrator password must include at least one digit."
    return None


def validate_bootstrap_email(email: str) -> str:
    cleaned = email.strip().lower()
    if not EMAIL_RE.match(cleaned) or len(cleaned) > 255:
        raise ValueError("Please provide a valid email address.")
    return cleaned


def bootstrap_admin(
    *,
    email: str,
    full_name: str,
    password: str,
    promote_existing: bool = False,
    org_name: str = "WebQila Administration",
) -> int:
    """Create or optionally promote a platform admin user, assign ADMIN role, and record an audit log."""
    clean_email = validate_bootstrap_email(email)
    clean_name = full_name.strip()
    if len(clean_name) < 2:
        raise ValueError("Full name must be at least 2 characters.")
    pw_err = validate_bootstrap_password(password)
    if pw_err:
        raise ValueError(pw_err)

    db = SessionLocal()
    try:
        ensure_reference_data(db)
        admin_role = db.query(UserRole).filter(UserRole.role_code == "ADMIN").first()
        if not admin_role:
            raise RuntimeError("ADMIN role missing after reference data bootstrap.")

        existing = db.query(User).filter(User.email == clean_email).first()
        if existing:
            if not promote_existing:
                raise RuntimeError(
                    f"User '{clean_email}' already exists. Re-run with --promote to grant platform admin access."
                )
            existing.is_platform_admin = 1
            existing.is_active = 1
            existing.account_status = "ACTIVE"
            existing.password_hash = hash_password(password)
            user = existing
            action_type = "ADMIN_PROMOTED_CLI"
        else:
            user = User(
                email=clean_email,
                full_name=clean_name[:150],
                password_hash=hash_password(password),
                is_active=1,
                account_status="ACTIVE",
                is_platform_admin=1,
            )
            db.add(user)
            db.flush()
            action_type = "ADMIN_BOOTSTRAPPED"

        # Reuse existing legacy 'websentry-admin' org slug if upgrading an older database
        org = (
            db.query(Organization)
            .filter(Organization.slug.in_(["webqila-admin", "websentry-admin"]))
            .first()
        )
        if not org:
            org = Organization(
                organization_name=org_name[:150],
                slug="webqila-admin",
                contact_email=clean_email,
                is_active=1,
            )
            db.add(org)
            db.flush()

        mem = (
            db.query(OrganizationMembership)
            .filter(
                OrganizationMembership.organization_id == org.organization_id,
                OrganizationMembership.user_id == user.user_id,
            )
            .first()
        )
        if mem:
            mem.role_id = admin_role.role_id
            mem.membership_status = "ACTIVE"
        else:
            db.add(
                OrganizationMembership(
                    organization_id=org.organization_id,
                    user_id=user.user_id,
                    role_id=admin_role.role_id,
                    membership_status="ACTIVE",
                )
            )

        db.add(
            AuditLog(
                organization_id=org.organization_id,
                actor_user_id=user.user_id,
                action_type=action_type,
                entity_type="users",
                entity_id=user.user_id,
                outcome="SUCCESS",
                details_json={"email": clean_email, "source": "cli_bootstrap"},
            )
        )
        db.commit()
        return user.user_id
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Securely create or promote the first WebQila platform administrator."
    )
    parser.add_argument("--email", required=True, help="Administrator email address.")
    parser.add_argument("--name", required=True, help="Administrator display name.")
    parser.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read the administrator password from stdin instead of an interactive prompt.",
    )
    parser.add_argument(
        "--promote",
        action="store_true",
        help="Promote an existing user account to platform administrator and rotate password.",
    )
    args = parser.parse_args(argv)

    if args.password_stdin:
        password = sys.stdin.read().rstrip("\r\n")
    else:
        password = getpass.getpass("Enter administrator password (min 12 chars, A-z, 0-9): ")
        confirm = getpass.getpass("Confirm administrator password: ")
        if password != confirm:
            print("Error: passwords do not match.", file=sys.stderr)
            return 1

    try:
        user_id = bootstrap_admin(
            email=args.email,
            full_name=args.name,
            password=password,
            promote_existing=args.promote,
        )
    except Exception as exc:  # noqa: BLE001
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"Platform administrator configured successfully (user_id={user_id}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
