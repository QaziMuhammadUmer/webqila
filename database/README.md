# WebQila Database Layer (MySQL HeatWave)

This directory contains the simplified **14-table** runtime database schema tailored specifically to **WebQila** — keeping only what the web security scanner needs while remaining compatible with **OCI MySQL HeatWave (MySQL 8.0+/8.4)**.

## Files
- `schema/001_webqila_mysql_heatwave.sql` — 14 normalized tables (`organizations`, `user_roles`, `users` with `account_status`, `organization_memberships`, `targets` with `owner_user_id`, `scans`, `endpoints`, `scan_tests`, `test_executions`, `vulnerabilities`, `evidence`, `remediation_tasks`, `audit_logs`, `system_settings`) and 2 reporting views (`v_scan_summary`, `v_vulnerability_summary`).
- `procedures/001_procedures.sql` — Atomic transaction procedure (`sp_record_retest_result`) for updating remediation verification state and audit logs.
- `seed/001_seed_data.sql` — System reference data ONLY (5 RBAC roles, 11 detector definitions across 9 categories, 7 default `system_settings`). Contains **zero** demo users, organizations, targets, scans, vulnerabilities, or audit logs. For SQLite/MySQL Python initialization, run `python -m backend.app.db.bootstrap`.
- `queries/02_reports_15.sql` — 10 focused analytical SQL reports for WebQila.

## Academic Documentation
The original 27-table academic database design, ERDs, normalization notes, and traceability matrix are preserved separately under `docs/` (`docs/ccp-mapping/`, `docs/database/`, `docs/diagrams/`, `docs/reports/`, `docs/viva/`).
