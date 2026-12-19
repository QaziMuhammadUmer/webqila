# WebFusion Final Technical Report

**Course:** CY4511 — Database Systems Lab (Complex Computing Problem)  
**Institution:** Capital University of Science and Technology (CUST)  
**Project Title:** WebFusion — An Online Unified Web Application Penetration Testing and Cross-Layer Vulnerability Intelligence Platform

---

## 1. Problem Statement & Motivation
Modern web applications split security logic across server-side HTTP APIs and rich client-side JavaScript bundles. Conventional assessments run separate server scanners and client analyzers, leaving teams with duplicate alerts, unlinked cross-layer findings, and ad-hoc spreadsheet remediation tracking. **WebFusion** unifies server-side testing (**WebQila**), client-side JavaScript analysis (**DOMTrace**), and evidence-backed correlation (**Unified Intelligence Engine**) inside one strictly normalized **27-table 3NF MySQL HeatWave** database with full RBAC, scope authorization, remediation lifecycle, and auditability.

## 2. Distributed System Architecture
- **Presentation Tier (AWS EC2, Amazon Linux 2023, 2 GB RAM):** Serves only the compiled React + TypeScript SPA via Nginx with TLS and strict CSP/security headers. Zero database or scanner components reside on AWS.
- **Application & Scanner Tier (OCI Compute, Ampere A1, 2 OCPU, 12 GB RAM):** Hosts FastAPI (`uvicorn`), SQLAlchemy 2.x ORM, WebQila, DOMTrace, and the Intelligence Engine. Browser-assisted crawling is bounded to **1 Playwright worker** to protect memory headroom.
- **Data Tier (OCI MySQL HeatWave, Private VCN):** Managed MySQL 8.0.16+/8.4 InnoDB database (`utf8mb4_0900_ai_ci`) accessible only from the private backend subnet over TLS (`VERIFY_IDENTITY`). Port `3306` is never exposed publicly.

## 3. Database Architecture & 3NF Normalization
- **27 Tables:** 23 core CCP entities plus 4 strictly justified 3NF/M:N decompositions (`js_asset_endpoints`, `vulnerability_advisories`, `dependency_advisories`, `finding_occurrences`).
- **Referential & Domain Integrity:** 62 foreign keys, 82 `CHECK` constraints, and 2 `BEFORE INSERT/UPDATE` triggers on `finding_relationships` preventing self-links (`source_finding_id <> target_finding_id`) while avoiding MySQL Error 3823 (which forbids `CHECK` constraints on columns with FK referential actions).
- **Index Efficiency:** SHA-256 hash keys (`url_hash`, `endpoint_hash`, `sha256_digest`, `fingerprint`, `content_hash`) use `CHAR(64) CHARACTER SET ascii COLLATE ascii_bin` (64 bytes vs. 256 bytes under `utf8mb4`) to stay well under InnoDB's 3,072-byte composite index ceiling.
- **Derived Attributes Excluded from Base Tables:** Counts and durations (`total_occurrences`, `duplicate_occurrences`, `duration_seconds`, `open_critical_findings`) are computed dynamically in SQL views (`v_finding_summary`, `v_scan_summary`, `v_org_security_posture`).
- **Transactions & Stored Procedures:** `sp_create_scan_job_with_modules` and `sp_record_retest_and_update_finding` enforce atomic multi-table updates with `START TRANSACTION` / `COMMIT` / `SIGNAL SQLSTATE '45000'`.

## 4. Resolving Conflicting Requirements (WP2)
Two academic ambiguities are preserved explicitly rather than silently altered:
1. **Oracle/PL-SQL vs. OCI MySQL HeatWave:** Literal CLO-2/CLO-3 wording references Oracle/MS Access/PL-SQL, whereas the platform decision selects managed **OCI MySQL HeatWave** (pure MySQL 8.0+/8.4 SQL, zero Oracle PL/SQL leaks). See `docs/database/platform-decision-mysql-heatwave.md` for instructor approval justification.
2. **PLO Mapping Discrepancy:** The summary graduate-attribute list (`PLO-1, PLO-3, PLO-5, PLO-7`) differs from the CLO table (`PLO-1, PLO-5, PLO-4, PLO-6`). Both sets are preserved verbatim in `docs/ccp-mapping/ccp-traceability-matrix.md` pending instructor confirmation.

Engineering trade-offs resolved:
- **Security Depth vs. 12 GB RAM Limit:** Single Playwright worker + lightweight HTTP/lexical passes instead of unbounded headless fan-out.
- **Data Fidelity vs. Deduplication:** SHA-256 fingerprinting merges repeat alerts into one canonical `findings` row while `finding_occurrences` retains every scan/module sighting for provenance.
- **Cost & Simplicity vs. Multi-Cloud Separation:** Strict separation keeps the AWS 2 GB node clean and low-memory while placing heavy compute close to private MySQL HeatWave.

## 5. Security, Ethics & Safeguards
- **Authorized Scope Enforcement:** Targets require explicit `is_authorized = TRUE` status plus proof/expiry metadata before scanning.
- **SSRF Protection:** WebQila blocks loopback (`127.0.0.0/8`, `::1`), RFC1918 private networks, link-local (`169.254.0.0/16`), and cloud metadata endpoints (`169.254.169.254`).
- **Least Privilege & Parameterized Queries:** FastAPI uses SQLAlchemy parameterized bindings, `scrypt` salted password hashing, constant-time HS256 JWT verification, RBAC permissions, and a least-privilege MySQL app account.
- **Evidence Hygiene:** Only bounded, sanitized snippets are stored; full raw credentials/tokens are never persisted.

## 6. UN SDG Impact Analysis
- **SDG 4 (Quality Education):** Provides a reproducible, open-design academic database & security lab demonstrating real-world 3NF modeling, RBAC, and ethical testing workflows.
- **SDG 9 (Industry, Innovation, and Infrastructure):** Strengthens resilient web infrastructure through cross-layer API + JS vulnerability correlation inside an auditable, cloud-ready architecture.
- **SDG 11 (Sustainable Cities and Communities):** Supports safer digital public and community services by reducing unpatched web vulnerabilities with structured remediation and retest verification.

## 7. Honest Limitations & Future Work
- **Sandbox Execution Boundary:** The AI Studio browser preview uses a client-side lab dataset synchronized to `database/seed/001_seed_data.sql`; live OCI MySQL HeatWave execution, Playwright browser crawling, and OWASP Juice Shop end-to-end benchmarks require deploying the repository to the target AWS/OCI environment.
- **DOMTrace Coverage:** The current Python analyzer performs lexical window-based source-to-sink taint matching rather than a full JavaScript AST/CFG engine. It documents heuristic boundaries explicitly and should be paired with AST parsing (e.g., Tree-sitter) in future work.
- **No Unmeasured Accuracy Claims:** No synthetic precision/recall percentages are reported prior to executing benchmark scans against controlled vulnerable targets.
