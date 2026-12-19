"""Automated SQLite database schema, constraint, FK integrity, and owner-isolation tests.

Translates database/schema/001_webqila_mysql_heatwave.sql to SQLite DDL so tests run
against the ACTUAL implemented 14-table schema with PRAGMA foreign_keys = ON — without
requiring SQLAlchemy or a live MySQL HeatWave server in minimal CI environments.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import sqlite3
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from scripts.generate_actual_erd import parse_orm_entities, parse_sql_ddl, verify_parity

SQL_DDL_PATH = ROOT / "database" / "schema" / "001_webqila_mysql_heatwave.sql"
SQL_SEED_PATH = ROOT / "database" / "seed" / "001_seed_data.sql"


def _mysql_ddl_to_sqlite(sql_text: str) -> str:
    """Convert MySQL 8.0 CREATE TABLE statements in 001_webqila_mysql_heatwave.sql to SQLite DDL."""
    stmts: list[str] = []
    table_re = re.compile(
        r"(CREATE\s+TABLE\s+`\w+`\s*\(.*?\))\s*ENGINE=[^;]+;",
        re.IGNORECASE | re.DOTALL,
    )
    for m in table_re.finditer(sql_text):
        block = m.group(1)
        # Drop MySQL KEY idx (...) definitions; SQLite creates indexes separately
        idx_defs: list[str] = []
        tname_m = re.match(r"CREATE\s+TABLE\s+`(\w+)`", block, re.IGNORECASE)
        tname = tname_m.group(1) if tname_m else "unknown"

        kept_lines: list[str] = []
        for raw_line in block.splitlines():
            stripped = raw_line.strip()
            if re.match(r"^KEY\s+`\w+`\s*\(", stripped, re.IGNORECASE):
                im = re.match(r"KEY\s+`(\w+)`\s*\(([^)]+)\)", stripped, re.IGNORECASE)
                if im:
                    idx_defs.append(f"CREATE INDEX `{im.group(1)}` ON `{tname}` ({im.group(2)});")
                continue
            uq_m = re.match(r"^UNIQUE\s+KEY\s+`\w+`\s*\(([^)]+)\)(,?)", stripped, re.IGNORECASE)
            if uq_m:
                kept_lines.append(f"  UNIQUE ({uq_m.group(1)}){uq_m.group(2)}")
                continue
            kept_lines.append(raw_line)

        sqlite_block = "\n".join(kept_lines)
        # Clean stray trailing comma right before closing paren
        sqlite_block = re.sub(r",(\s*\))$", r"\1", sqlite_block)
        # Replace MySQL types & clauses with SQLite equivalents preserving CHECK, UNIQUE, FK, PK
        sqlite_block = re.sub(
            r"`(\w+)`\s+BIGINT\s+UNSIGNED\s+NOT\s+NULL\s+AUTO_INCREMENT",
            r"`\1` INTEGER NOT NULL",
            sqlite_block,
            flags=re.IGNORECASE,
        )
        sqlite_block = re.sub(r"PRIMARY\s+KEY\s*\(`(\w+)`\)", r"PRIMARY KEY (`\1`)", sqlite_block, flags=re.IGNORECASE)
        # Make single BIGINT PK auto-incrementable via INTEGER PRIMARY KEY
        pk_m = re.search(r"PRIMARY\s+KEY\s*\(`(\w+)`\)", sqlite_block, re.IGNORECASE)
        if pk_m:
            pk_col = pk_m.group(1)
            if re.search(rf"`{pk_col}`\s+INTEGER\s+NOT\s+NULL", sqlite_block):
                sqlite_block = re.sub(
                    rf"`{pk_col}`\s+INTEGER\s+NOT\s+NULL",
                    f"`{pk_col}` INTEGER PRIMARY KEY AUTOINCREMENT",
                    sqlite_block,
                    count=1,
                )
                sqlite_block = re.sub(rf",\s*PRIMARY\s+KEY\s*\(`{pk_col}`\)", "", sqlite_block, flags=re.IGNORECASE)

        sqlite_block = re.sub(r"\b(BIGINT|INT|SMALLINT|TINYINT)\s+UNSIGNED\b", "INTEGER", sqlite_block, flags=re.IGNORECASE)
        sqlite_block = re.sub(r"\bTINYINT\(1\)\b", "INTEGER", sqlite_block, flags=re.IGNORECASE)
        sqlite_block = re.sub(r"\bMEDIUMTEXT\b", "TEXT", sqlite_block, flags=re.IGNORECASE)
        sqlite_block = re.sub(r"\bDATETIME\(6\)\b", "TEXT", sqlite_block, flags=re.IGNORECASE)
        sqlite_block = re.sub(r"\bON\s+UPDATE\s+CURRENT_TIMESTAMP\(6\)", "", sqlite_block, flags=re.IGNORECASE)
        sqlite_block = re.sub(r"CURRENT_TIMESTAMP\(6\)", "CURRENT_TIMESTAMP", sqlite_block, flags=re.IGNORECASE)
        sqlite_block = re.sub(r"\bJSON\b", "TEXT", sqlite_block, flags=re.IGNORECASE)

        # Normalize CHECK (col BETWEEN a AND b) works identically in SQLite
        stmts.append(sqlite_block + ";")
        stmts.extend(idx_defs)
    return "\n".join(stmts)


def _create_fresh_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    ddl = _mysql_ddl_to_sqlite(SQL_DDL_PATH.read_text(encoding="utf-8"))
    conn.executescript(ddl)
    return conn


class TestDatabaseSchemaAndConstraints(unittest.TestCase):
    def setUp(self) -> None:
        self.conn = _create_fresh_db()

    def tearDown(self) -> None:
        self.conn.close()

    def test_orm_and_mysql_ddl_have_exact_parity(self) -> None:
        orm = parse_orm_entities(ROOT / "backend" / "app" / "models" / "entities.py")
        sql, views = parse_sql_ddl(SQL_DDL_PATH)
        errors = verify_parity(orm, sql)
        self.assertEqual(errors, [], f"Schema discrepancies: {errors}")
        self.assertEqual(len(sql), 14)
        self.assertEqual(set(views), {"v_scan_summary", "v_vulnerability_summary"})

    def test_all_14_tables_created_and_no_reports_table_and_empty_by_default(self) -> None:
        rows = self.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
        names = [r["name"] for r in rows]
        expected = sorted([
            "organizations", "user_roles", "users", "organization_memberships",
            "targets", "scans", "endpoints", "scan_tests", "test_executions",
            "vulnerabilities", "evidence", "remediation_tasks", "audit_logs", "system_settings",
        ])
        self.assertEqual(names, expected)
        self.assertNotIn("reports", names)
        for tbl in names:
            count = self.conn.execute(f"SELECT COUNT(*) FROM `{tbl}`").fetchone()[0]
            self.assertEqual(count, 0, f"Fresh DB table '{tbl}' must have zero rows.")

    def test_seed_sql_contains_zero_demo_users_targets_scans_or_vulns(self) -> None:
        seed_text = SQL_SEED_PATH.read_text(encoding="utf-8").lower()
        for forbidden in ("insert into `users`", "insert into `organizations`", "insert into `targets`", "insert into `scans`", "insert into `vulnerabilities`"):
            self.assertNotIn(forbidden, seed_text)
        # Seed defines all 17 native WS-* detectors
        codes = re.findall(r"'WS-[A-Z]+-\d{3}'", SQL_SEED_PATH.read_text(encoding="utf-8"))
        self.assertEqual(len(set(codes)), 17)

    def _seed_core_entities(self) -> dict[str, int]:
        c = self.conn
        c.execute("INSERT INTO organizations (organization_name, slug, contact_email) VALUES ('Org A', 'org-a', 'a@example.com')")
        org_a = c.execute("SELECT last_insert_rowid()").fetchone()[0]
        c.execute("INSERT INTO organizations (organization_name, slug, contact_email) VALUES ('Org B', 'org-b', 'b@example.com')")
        org_b = c.execute("SELECT last_insert_rowid()").fetchone()[0]
        c.execute("INSERT INTO user_roles (role_code, role_name) VALUES ('VIEWER', 'Viewer')")
        role_id = c.execute("SELECT last_insert_rowid()").fetchone()[0]
        c.execute("INSERT INTO users (email, full_name, password_hash) VALUES ('alice@example.com', 'Alice', 'hash1')")
        alice = c.execute("SELECT last_insert_rowid()").fetchone()[0]
        c.execute("INSERT INTO users (email, full_name, password_hash) VALUES ('bob@example.com', 'Bob', 'hash2')")
        bob = c.execute("SELECT last_insert_rowid()").fetchone()[0]
        c.execute(
            "INSERT INTO organization_memberships (organization_id, user_id, role_id) VALUES (?, ?, ?)",
            (org_a, alice, role_id),
        )
        c.execute(
            "INSERT INTO organization_memberships (organization_id, user_id, role_id) VALUES (?, ?, ?)",
            (org_b, bob, role_id),
        )
        c.execute(
            "INSERT INTO targets (organization_id, owner_user_id, authorized_by_user_id, target_name, base_url, normalized_host, port, protocol, authorization_status) "
            "VALUES (?, ?, ?, 'App A', 'https://appa.example.com', 'appa.example.com', 443, 'HTTPS', 'AUTHORIZED')",
            (org_a, alice, alice),
        )
        target_a = c.execute("SELECT last_insert_rowid()").fetchone()[0]
        c.execute(
            "INSERT INTO targets (organization_id, owner_user_id, authorized_by_user_id, target_name, base_url, normalized_host, port, protocol, authorization_status) "
            "VALUES (?, ?, ?, 'App B', 'https://appb.example.com', 'appb.example.com', 443, 'HTTPS', 'AUTHORIZED')",
            (org_b, bob, bob),
        )
        target_b = c.execute("SELECT last_insert_rowid()").fetchone()[0]
        c.execute(
            "INSERT INTO scan_tests (detector_code, category, test_name, default_severity, remediation_template) "
            "VALUES ('WS-HDR-001', 'SECURITY_HEADERS_COOKIES', 'Missing Headers', 'MEDIUM', 'Add headers')"
        )
        test_id = c.execute("SELECT last_insert_rowid()").fetchone()[0]
        c.execute(
            "INSERT INTO scans (target_id, triggered_by_user_id, enabled_checks, scan_status) "
            "VALUES (?, ?, '[\"SECURITY_HEADERS_COOKIES\"]', 'COMPLETED')",
            (target_a, alice),
        )
        scan_a = c.execute("SELECT last_insert_rowid()").fetchone()[0]
        c.execute(
            "INSERT INTO endpoints (target_id, last_scan_id, http_method, normalized_path, full_url, endpoint_hash) "
            "VALUES (?, ?, 'GET', '/', 'https://appa.example.com/', ?)",
            (target_a, scan_a, "a" * 64),
        )
        ep_a = c.execute("SELECT last_insert_rowid()").fetchone()[0]
        c.execute(
            "INSERT INTO vulnerabilities (target_id, test_id, endpoint_id, last_scan_id, fingerprint, title, description, severity, confidence_score, remediation_guidance) "
            "VALUES (?, ?, ?, ?, ?, 'Missing CSP', 'CSP missing', 'MEDIUM', 0.90, 'Set CSP')",
            (target_a, test_id, ep_a, scan_a, "b" * 64),
        )
        vuln_a = c.execute("SELECT last_insert_rowid()").fetchone()[0]
        c.execute(
            "INSERT INTO evidence (vulnerability_id, evidence_type, title, content_sanitized, content_hash) "
            "VALUES (?, 'HEADER_DIFF', 'Headers', 'missing CSP', ?)",
            (vuln_a, hashlib.sha256(b"missing CSP").hexdigest()),
        )
        c.execute(
            "INSERT INTO remediation_tasks (vulnerability_id, assigned_to_user_id, created_by_user_id, title) "
            "VALUES (?, ?, ?, 'Add CSP header')",
            (vuln_a, bob, alice),
        )
        c.commit()
        return {
            "org_a": org_a, "org_b": org_b, "role_id": role_id,
            "alice": alice, "bob": bob,
            "target_a": target_a, "target_b": target_b,
            "test_id": test_id, "scan_a": scan_a, "ep_a": ep_a, "vuln_a": vuln_a,
        }

    def test_unique_constraints_enforce_integrity(self) -> None:
        ids = self._seed_core_entities()
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute("INSERT INTO users (email, full_name, password_hash) VALUES ('alice@example.com', 'Dup', 'x')")
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute(
                "INSERT INTO organization_memberships (organization_id, user_id, role_id) VALUES (?, ?, ?)",
                (ids["org_a"], ids["alice"], ids["role_id"]),
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute(
                "INSERT INTO vulnerabilities (target_id, test_id, fingerprint, title, description, severity, remediation_guidance) "
                "VALUES (?, ?, ?, 'Dup', 'Dup', 'LOW', 'Fix')",
                (ids["target_a"], ids["test_id"], "b" * 64),
            )

    def test_check_constraints_reject_invalid_enums_and_accept_new_values(self) -> None:
        ids = self._seed_core_entities()
        # External engine categories allowed
        self.conn.execute(
            "INSERT INTO scan_tests (detector_code, category, test_name, default_severity, remediation_template) "
            "VALUES ('ZAP-10038', 'EXTERNAL_ZAP', 'CSP Not Set', 'MEDIUM', 'Add CSP')"
        )
        self.conn.execute(
            "INSERT INTO scan_tests (detector_code, category, test_name, default_severity, remediation_template) "
            "VALUES ('NUCLEI-H01', 'EXTERNAL_NUCLEI', 'Missing HSTS', 'LOW', 'Add HSTS')"
        )
        # Invalid test_execution status rejected; PASSED and VULNERABLE accepted
        self.conn.execute(
            "INSERT INTO test_executions (scan_id, test_id, execution_status) VALUES (?, ?, 'PASSED')",
            (ids["scan_a"], ids["test_id"]),
        )
        self.conn.execute(
            "INSERT INTO test_executions (scan_id, test_id, execution_status) VALUES (?, ?, 'VULNERABLE')",
            (ids["scan_a"], ids["test_id"]),
        )
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute(
                "INSERT INTO test_executions (scan_id, test_id, execution_status) VALUES (?, ?, 'COMPLETED')",
                (ids["scan_a"], ids["test_id"]),
            )
        # Out-of-range confidence rejected
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute(
                "INSERT INTO vulnerabilities (target_id, test_id, fingerprint, title, description, severity, confidence_score, remediation_guidance) "
                "VALUES (?, ?, ?, 'Bad conf', 'desc', 'LOW', 1.50, 'fix')",
                (ids["target_a"], ids["test_id"], "c" * 64),
            )
        # Out-of-range target RPS rejected
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute(
                "INSERT INTO targets (organization_id, owner_user_id, authorized_by_user_id, target_name, base_url, normalized_host, max_requests_per_sec) "
                "VALUES (?, ?, ?, 'Too fast', 'https://fast.example.com', 'fast.example.com', 999)",
                (ids["org_a"], ids["alice"], ids["alice"]),
            )

    def test_fk_restrict_cascade_and_set_null_behaviors(self) -> None:
        ids = self._seed_core_entities()
        # RESTRICT: cannot delete target while scan references it
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute("DELETE FROM targets WHERE target_id = ?", (ids["target_a"],))
        # RESTRICT: cannot delete scan_test while vulnerability references it
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute("DELETE FROM scan_tests WHERE test_id = ?", (ids["test_id"],))
        # SET NULL: deleting scan clears vulnerabilities.last_scan_id & endpoints.last_scan_id without deleting rows
        self.conn.execute("DELETE FROM scans WHERE scan_id = ?", (ids["scan_a"],))
        vrow = self.conn.execute("SELECT last_scan_id FROM vulnerabilities WHERE vulnerability_id = ?", (ids["vuln_a"],)).fetchone()
        self.assertIsNone(vrow["last_scan_id"])
        erow = self.conn.execute("SELECT last_scan_id FROM endpoints WHERE endpoint_id = ?", (ids["ep_a"],)).fetchone()
        self.assertIsNone(erow["last_scan_id"])
        # CASCADE: deleting vulnerability removes evidence & remediation_tasks
        self.conn.execute("DELETE FROM vulnerabilities WHERE vulnerability_id = ?", (ids["vuln_a"],))
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0], 0)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM remediation_tasks").fetchone()[0], 0)

    def test_audit_log_survives_org_and_user_set_null_and_owner_isolation_query(self) -> None:
        ids = self._seed_core_entities()
        self.conn.execute(
            "INSERT INTO audit_logs (organization_id, actor_user_id, action_type, entity_type, outcome) "
            "VALUES (?, ?, 'TARGET_CREATED', 'targets', 'SUCCESS')",
            (ids["org_b"], ids["bob"]),
        )
        # Owner-scoped query for Alice must NOT return Bob's target
        alice_targets = self.conn.execute(
            "SELECT target_id FROM targets WHERE owner_user_id = ?", (ids["alice"],)
        ).fetchall()
        self.assertEqual([r["target_id"] for r in alice_targets], [ids["target_a"]])
        # Remove Bob's target, org membership, and Bob -> audit log remains with NULL FKs
        self.conn.execute("DELETE FROM targets WHERE target_id = ?", (ids["target_b"],))
        self.conn.execute("DELETE FROM organization_memberships WHERE organization_id = ?", (ids["org_b"],))
        self.conn.execute("DELETE FROM organizations WHERE organization_id = ?", (ids["org_b"],))
        self.conn.execute("DELETE FROM users WHERE user_id = ?", (ids["bob"],))
        log = self.conn.execute("SELECT organization_id, actor_user_id, action_type FROM audit_logs").fetchone()
        self.assertIsNone(log["organization_id"])
        self.assertIsNone(log["actor_user_id"])
        self.assertEqual(log["action_type"], "TARGET_CREATED")


if __name__ == "__main__":
    unittest.main()
