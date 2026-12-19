"""Synchronize check constraints (external engine categories) and secondary indexes.

Revision ID: 0002_sync_constraints_and_indexes
Revises: 0001_websentry_initial
Create Date: 2026-12-18

Safe additive migration for both SQLite dev and MySQL HeatWave 8.0+/8.4 production:
- Expands `scan_tests.chk_tests_cat` to permit `'EXTERNAL_ZAP'` and `'EXTERNAL_NUCLEI'`.
- Ensures secondary performance indexes exist if upgrading from an older ORM snapshot.
"""

from typing import Sequence, Union

from alembic import op
from sqlalchemy import inspect

revision: str = "0002_sync_constraints_and_indexes"
down_revision: Union[str, None] = "0001_websentry_initial"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_NEW_TEST_CAT_EXPR = (
    "category IN ('SQL_INJECTION', 'XSS', 'AUTH_WEAKNESS', 'ACCESS_CONTROL_IDOR', "
    "'CSRF', 'SECURITY_HEADERS_COOKIES', 'PATH_TRAVERSAL', 'FILE_UPLOAD', "
    "'INFO_DISCLOSURE', 'EXTERNAL_ZAP', 'EXTERNAL_NUCLEI')"
)

_OLD_TEST_CAT_EXPR = (
    "category IN ('SQL_INJECTION', 'XSS', 'AUTH_WEAKNESS', 'ACCESS_CONTROL_IDOR', "
    "'CSRF', 'SECURITY_HEADERS_COOKIES', 'PATH_TRAVERSAL', 'FILE_UPLOAD', "
    "'INFO_DISCLOSURE')"
)

_INDEX_SPECS = (
    ("targets", "idx_targets_auth_status", ["authorization_status"]),
    ("targets", "idx_targets_owner", ["owner_user_id"]),
    ("scans", "idx_scans_target_queued", ["target_id", "queued_at"]),
    ("scans", "idx_scans_status", ["scan_status"]),
    ("test_executions", "idx_exec_scan", ["scan_id"]),
    ("vulnerabilities", "idx_vulns_sev_status", ["severity", "status"]),
    ("evidence", "idx_evidence_vuln", ["vulnerability_id"]),
    ("remediation_tasks", "idx_rem_status", ["task_status"]),
    ("audit_logs", "idx_audit_org_created", ["organization_id", "created_at"]),
)


def _ensure_index(table: str, index_name: str, columns: list[str]) -> None:
    insp = inspect(op.get_bind())
    existing = {idx["name"] for idx in insp.get_indexes(table)}
    if index_name not in existing:
        op.create_index(index_name, table, columns, unique=False)


def _drop_index_if_exists(table: str, index_name: str) -> None:
    insp = inspect(op.get_bind())
    existing = {idx["name"] for idx in insp.get_indexes(table)}
    if index_name in existing:
        op.drop_index(index_name, table_name=table)


def upgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name.lower()

    if dialect in {"mysql", "mariadb"}:
        # MySQL 8.0.16+ enforces CHECK constraints and supports DROP CHECK / ADD CONSTRAINT
        op.execute("ALTER TABLE scan_tests DROP CHECK chk_tests_cat")
        op.execute(f"ALTER TABLE scan_tests ADD CONSTRAINT chk_tests_cat CHECK ({_NEW_TEST_CAT_EXPR})")
    elif dialect == "sqlite":
        with op.batch_alter_table("scan_tests", recreate="always") as batch_op:
            batch_op.create_check_constraint("chk_tests_cat", _NEW_TEST_CAT_EXPR)

    for table, index_name, cols in _INDEX_SPECS:
        _ensure_index(table, index_name, cols)


def downgrade() -> None:
    bind = op.get_bind()
    dialect = bind.dialect.name.lower()

    if dialect in {"mysql", "mariadb"}:
        op.execute("ALTER TABLE scan_tests DROP CHECK chk_tests_cat")
        op.execute(f"ALTER TABLE scan_tests ADD CONSTRAINT chk_tests_cat CHECK ({_OLD_TEST_CAT_EXPR})")
    elif dialect == "sqlite":
        with op.batch_alter_table("scan_tests", recreate="always") as batch_op:
            batch_op.create_check_constraint("chk_tests_cat", _OLD_TEST_CAT_EXPR)

    for table, index_name, _cols in _INDEX_SPECS:
        _drop_index_if_exists(table, index_name)
