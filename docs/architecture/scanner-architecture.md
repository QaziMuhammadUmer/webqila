# WebQila Modular Scanner Architecture

WebQila is organized as a focused, defensive, modular scanning engine designed for authorized web application security assessments.

## High-Level Data Flow

```mermaid
flowchart LR
  UI["React Dashboard (/new-scan)"] --> API["FastAPI REST API (WEBQILA_API_PREFIX)"]
  API --> Worker["Background Scan Worker"]
  Worker --> Orch["orchestrator.py"]
  Orch --> Native["runner.py (WebQila Native)"]
  Orch --> ZAP["adapters/zap_adapter.py (Optional)"]
  Orch --> Nuclei["adapters/nuclei_adapter.py (Optional)"]
  Native --> Scope["scope.py (Allowlist & Alt-IP SSRF Guard)"]
  Native --> HTTP["http_client.py (DNS-Pinned HTTP/HTTPS)"]
  Native --> Auth["auth_session.py (Ephemeral In-Memory Session)"]
  Native --> Crawl["crawler.py (HTML, Forms, JS/API Discovery)"]
  Native --> Det["detectors.py + advanced_detectors.py"]
  Native --> Norm["normalization.py (CWE/OWASP/Dedup/Risk)"]
  ZAP --> Norm
  Nuclei --> Norm
  Norm --> DB["SQLite (dev) / OCI MySQL HeatWave (prod)"]
```

## Module Responsibilities

| Module | Purpose |
|---|---|
| `scanners/webqila/scope.py` | URL canonicalization, SHA-256 endpoint hashes, path prefix scope parsing (`parse_scope_prefixes`), and SSRF blocking across standard + alternate IPv4/IPv6 forms (decimal, hex, octal, shortened, IPv4-mapped IPv6). |
| `scanners/webqila/http_client.py` | DNS-pinned HTTP/HTTPS transport resolving DNS **once per hop**, validating every returned IP, dialing the pinned IP directly, preserving `Host` header, enforcing TLS SNI + certificate hostname verification against the original hostname, capping response size (`256 KiB`), and revalidating every redirect hop. |
| `scanners/webqila/auth_session.py` | Ephemeral in-memory session cookie jar, Bearer token, custom header, HTML CSRF token extraction, HTTP `401` / `Max-Age=0` expiry handling, memory wipe (`clear()`), and `SessionRegistry` cloning for strict `(owner_user_id, scan_id)` isolation. Never persisted to disk or database. |
| `scanners/webqila/crawler.py` | Depth- and page-bounded HTML/form/script/JS/REST/GraphQL/OpenAPI route extractor with strict scope filtering, URL/form deduplication, and `crawl_coverage` metrics. |
| `scanners/webqila/runner.py` | Orchestrates crawling and detectors with `should_cancel`, `on_progress(pct)`, `max_duration_sec` enforcement, `crawl_coverage` reporting, and DB-aligned `PASSED`/`VULNERABLE`/`SKIPPED`/`ERROR` execution records. |
| `scanners/webqila/detectors.py` | 11 core non-destructive detectors covering SQL errors (stripping `<code>`/`<pre>` docs noise, HTTP 500 severity scaling), reflected XSS canaries (metacharacter & CSP-aware confidence), auth weaknesses, access control/IDOR indicators, CSRF form checks, security headers (skips HSTS on HTTP, honors CSP `frame-ancestors`), cookies, CORS, path traversal indicators, file upload checks, and info disclosure. |
| `scanners/webqila/advanced_detectors.py` | 6 additional defensive detectors covering GraphQL introspection (HTTP 200 gate), JSON API excessive data exposure, TLS/HSTS hardening, exposed config signatures (`.env`, `.git/HEAD`, `phpinfo()`), template/NoSQL/LDAP/shell error indicators, and DOM XSS source/sink indicators (restricted to `<script>` blocks). |
| `scanners/webqila/normalization.py` | Canonical `NormalizedFinding` schema (CWE, OWASP 2021, severity, confidence, `CONFIRMED`/`SUSPECTED`/`INFO`, engine attribution, remediation, reproduction notes), cross-engine deduplication preserving `corroborating_engines`, and transparent 0–100 risk score. |
| `scanners/webqila/adapters/zap_adapter.py` | Optional OWASP ZAP REST API adapter with pre-scan `/JSON/core/view/version/` probing, strict scope filtering, normalized outputs, and honest `UNAVAILABLE` status when unconfigured. |
| `scanners/webqila/adapters/nuclei_adapter.py` | Optional ProjectDiscovery Nuclei CLI adapter with `shell=False` `-version` probing, allowlisted flags, strict scope/rate/timeout caps, JSONL normalization, and honest `UNAVAILABLE` status when missing. |
| `scanners/webqila/orchestrator.py` | Unified runner executing `webqila`, `zap`, `nuclei`, or `combined`, forwarding cancellation/timeout/progress callbacks, normalizing/deduplicating outputs, and returning accurate per-engine status summaries (`COMPLETED`/`CANCELLED`/`ERROR`/`UNAVAILABLE`). |

## Third-Party Licensing & Redistribution

- **OWASP ZAP** is licensed under **Apache-2.0**. WebQila does **not** bundle or redistribute ZAP. Operators install ZAP independently and point `WEBQILA_ZAP_API_URL` (and optional `WEBQILA_ZAP_API_KEY`) to an authorized daemon.
- **ProjectDiscovery Nuclei** is licensed under **MIT**. WebQila does **not** bundle or redistribute Nuclei. Operators install the `nuclei` binary independently and ensure all templates used are authorized for the target.

## Key Security Guarantees

1. **No DNS-rebinding TOCTOU**: socket connects strictly to the single validated IP resolved before the hop.
2. **No TLS verification bypass**: HTTPS always enforces `CERT_REQUIRED` and `check_hostname=True` with `server_hostname=original_host`.
3. **No shell injection**: Nuclei adapter uses `subprocess.run(..., shell=False)` with allowlisted flags only.
4. **No secret persistence**: Optional scan auth Bearer tokens and session cookies remain strictly in memory for the single job and are redacted from evidence and audit logs.
