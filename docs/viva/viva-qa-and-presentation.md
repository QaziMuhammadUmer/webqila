# WebFusion Viva Q&A & Presentation Outline

## 1. CCP-A / B / C / D Deliverable Checklist
- **CCP-A (Modeling & Design):** Conceptual ERD, Logical ERD, Physical ERD + 5 sub-ERDs, editable Draw.io XML, 1NF→3NF normalization proof, 62-FK registry, full data dictionary.
- **CCP-B (Implementation):** Pure MySQL 8.0+/8.4 HeatWave DDL (27 tables, 82 CHECKs, 2 triggers, 3 views), up/down migrations, seed data, 2 transactional stored procedures, FastAPI + 27 SQLAlchemy models.
- **CCP-C (Querying & Reporting):** All 15 official CCP SQL reports (`database/queries/02_reports_15.sql`), CRUD/RIGHT JOIN/self-join/subquery/rollback/`EXPLAIN` script (`03_joins_subqueries_transactions_explain.sql`), interactive SQL Reports & DB Lab in React UI.
- **CCP-D (Engineering Integration & Defense):** WebQila + DOMTrace + Intelligence Engine with unit tests, AWS EC2 + OCI Compute + HeatWave deployment kit, final report, SDG impact, limitations, and this viva guide.

## 2. Recommended 8-Slide Presentation Outline
1. **Title & Scope:** WebFusion for CUST CY4511 — unifying server-side API + client-side JS security testing on 3NF MySQL HeatWave.
2. **Problem Statement:** Fragmented scanners produce duplicate alerts, blind cross-layer chains, and weak remediation tracking.
3. **Distributed Architecture:** AWS EC2 (Nginx/React only) → OCI Compute (FastAPI + WebQila + DOMTrace + Intelligence, 1 Playwright worker) → Private OCI MySQL HeatWave (TLS, no public 3306).
4. **Database Design & 3NF:** 27 tables = 23 core + 4 decompositions; 62 FKs, 82 CHECKs, 2 Error-3823 triggers, 3 views for derived values.
5. **Dual Scanners & Correlation:** WebQila (SSRF-guarded, 6 detectors) + DOMTrace (lexical source-to-sink + SemVer advisories) + Intelligence (SHA-256 deduplication preserving occurrence provenance).
6. **Live Demo Walkthrough:** Authorized Target gate → Scan launch → Deduplication → Cross-layer finding → Remediation & Retest → 15 SQL Reports → Database Lab.
7. **Security, Ethics & SDG Alignment:** Scope allowlisting, private IP blocking, `scrypt` + JWT, SDG 4 / 9 / 11.
8. **Verification, Limitations & Next Steps:** Unit tests & build checks verified locally; live HeatWave/Juice Shop benchmark & instructor sign-off on MySQL/PLO wording pending.

## 3. High-Yield Viva Questions & Concise Model Answers

**Q1. Why 27 tables instead of 23?**  
The 23 core CCP entities cover orgs, RBAC, apps, targets, scans, WebQila, DOMTrace, findings, and remediation. We added 4 strictly justified 3NF/M:N decompositions: `js_asset_endpoints` (links JS bundles to discovered API endpoints), `vulnerability_advisories` (removes repeated CVE/severity text), `dependency_advisories` (M:N between JS dependencies and advisories), and `finding_occurrences` (preserves every scan sighting after deduplicating into one canonical `findings` row).

**Q2. Why are `total_occurrences` and `duration_seconds` missing from base tables?**  
Storing derived values violates 3NF by creating update anomalies whenever occurrences are inserted or timestamps change. They are computed dynamically in `v_finding_summary`, `v_scan_summary`, and `v_org_security_posture`.

**Q3. What is MySQL Error 3823 and how did you handle it?**  
In MySQL 8.0+, a `CHECK` constraint cannot reference a column used in a foreign key with `ON DELETE`/`ON UPDATE` referential actions. On `finding_relationships`, both `source_finding_id` and `target_finding_id` are FKs, so self-link prevention (`source_finding_id <> target_finding_id`) is implemented via `BEFORE INSERT` and `BEFORE UPDATE` triggers raising `SIGNAL SQLSTATE '45000'`.

**Q4. Why use `CHAR(64) CHARACTER SET ascii COLLATE ascii_bin` for SHA-256 hashes?**  
Under `utf8mb4`, `CHAR(64)` reserves 256 bytes per column, risking InnoDB's 3,072-byte index prefix limit in composite unique keys. Hex SHA-256 digests are pure ASCII, so `ascii_bin` uses 64 bytes and enforces exact case-safe matching.

**Q5. How do you prevent unauthorized scanning or SSRF?**  
Every scan checks `targets.is_authorized = TRUE` before execution, and WebQila blocks loopback (`127.0.0.0/8`, `::1`), RFC1918 private ranges, link-local addresses, and cloud metadata IPs (`169.254.169.254`).

**Q6. What happens when two scans report the exact same vulnerability?**  
The Intelligence Engine computes a deterministic SHA-256 `fingerprint` and merges duplicates into one canonical `findings` row while inserting a new row in `finding_occurrences` so historical scan provenance is never lost.

**Q7. Why not run MySQL or Playwright on the AWS EC2 server?**  
The AWS EC2 node is sized at 2 GB RAM for serving static React assets via Nginx. Hosting Playwright or MySQL there would exhaust memory and violate network isolation. Putting FastAPI and bounded workers on OCI Compute (12 GB RAM) beside private OCI MySQL HeatWave keeps database traffic off the public internet.

**Q8. Why is MySQL HeatWave used if the CLO text mentions Oracle/PL-SQL?**  
OCI MySQL HeatWave is a managed MySQL 8.0+/8.4 service delivering native InnoDB ACID transactions, CHECK constraints, triggers, views, stored procedures, and free-tier/academic accessibility. We explicitly flag this substitution for instructor approval rather than mixing incompatible Oracle PL/SQL syntax into MySQL scripts.

**Q9. What is the difference between severity and confidence in risk scoring?**  
Severity measures potential impact if exploited (e.g., Critical SQLi vs. Low header warning), while confidence reflects evidence strength (e.g., verified deterministic match vs. lexical heuristic). Keeping them separate prevents weak heuristics from inflating critical triage queues.

**Q10. How honestly do you describe DOMTrace today?**  
DOMTrace is a lexical source-to-sink window analyzer paired with API extraction, `localStorage`/`postMessage` checks, and SemVer advisory matching. It explicitly documents heuristic boundaries and should be upgraded to a full JavaScript AST/CFG engine for deeper inter-procedural tracking.
