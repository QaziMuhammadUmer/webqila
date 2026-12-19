"""Unit & config regression tests for Phase 1 critical fixes and benchmark scorer."""

from __future__ import annotations

import logging.config
import os
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from benchmarks.benchmark_runner import score_engine_findings  # noqa: E402


class TestPhase1Fixes(unittest.TestCase):
    def test_alembic_ini_logging_config_loads_without_qualname_error(self):
        ini_path = ROOT / "backend" / "alembic.ini"
        self.assertTrue(ini_path.exists())
        # Directly exercises Python's fileConfig parser that previously raised KeyError: 'qualname'
        logging.config.fileConfig(str(ini_path), disable_existing_loggers=False)

    def test_routers_do_not_hardcode_api_v1_prefix(self):
        router_src = (ROOT / "backend" / "app" / "api" / "v1" / "router.py").read_text(encoding="utf-8")
        admin_src = (ROOT / "backend" / "app" / "api" / "v1" / "admin_router.py").read_text(encoding="utf-8")
        main_src = (ROOT / "backend" / "app" / "main.py").read_text(encoding="utf-8")
        self.assertNotIn('APIRouter(prefix="/api/v1"', router_src)
        self.assertNotIn('APIRouter(prefix="/api/v1/admin"', admin_src)
        self.assertIn("settings.api_prefix", main_src)

    def test_db_health_check_is_dialect_aware_and_hides_db_name(self):
        router_src = (ROOT / "backend" / "app" / "api" / "v1" / "router.py").read_text(encoding="utf-8")
        self.assertIn("sqlite_version()", router_src)
        self.assertIn("SELECT VERSION() AS version", router_src)
        self.assertNotIn("DATABASE() AS db_name", router_src)

    def test_scan_worker_uses_parse_scope_prefixes_not_removed_kwarg(self):
        worker_src = (ROOT / "backend" / "app" / "services" / "scan_worker.py").read_text(encoding="utf-8")
        self.assertIn("allowed_path_prefixes=parse_scope_prefixes(", worker_src)
        self.assertNotIn("scope_pattern=target.scope_pattern", worker_src)

    def test_create_admin_script_has_no_hardcoded_password_and_no_cli_password_flag(self):
        src = (ROOT / "backend" / "app" / "db" / "create_admin.py").read_text(encoding="utf-8")
        self.assertIn("getpass.getpass", src)
        self.assertIn("--password-stdin", src)
        self.assertIn("ADMIN_BOOTSTRAPPED", src)
        # Ensure we do not accept plaintext --password CLI arg that leaks into shell history
        self.assertIsNone(re.search(r'add_argument\(\s*["\']--password["\']', src))

    def test_benchmark_scorer_computes_precision_recall_f1(self):
        gt = [
            {"id": "GT-1", "cwe": "CWE-693", "path_contains": "/"},
            {"id": "GT-2", "cwe": "CWE-942", "path_contains": "/api"},
        ]
        findings = [
            {"cwe": "CWE-693", "affected_url": "http://127.0.0.1:3000/"},
            {"cwe": "CWE-200", "affected_url": "http://127.0.0.1:3000/info"},
        ]
        metrics = score_engine_findings("webqila", gt, findings, duration_seconds=4.2, endpoints_discovered=10)
        self.assertEqual(metrics.true_positives, 1)
        self.assertEqual(metrics.false_positives, 1)
        self.assertEqual(metrics.false_negatives, 1)
        self.assertAlmostEqual(metrics.precision, 0.5)
        self.assertAlmostEqual(metrics.recall, 0.5)
        self.assertAlmostEqual(metrics.f1, 0.5)


if __name__ == "__main__":
    unittest.main()
