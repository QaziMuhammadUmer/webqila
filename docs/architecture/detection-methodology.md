# WebQila Detection Methodology

WebQila performs **strictly safe, non-destructive, indicator-backed** checks against explicitly authorized targets. It does not generate or send weaponized exploit payloads, destructive SQL queries, command execution payloads, or credential-harvesting requests.

## Verification Status Semantics

| Status | Meaning |
|---|---|
| `CONFIRMED` | Directly observed objective configuration/header/transport condition (e.g., missing security header, weak cookie attribute, plaintext login form, exposed `.env` or GraphQL introspection signature, weak TLS version). |
| `SUSPECTED` | Strong heuristic or error indicator requiring authorized manual verification (e.g., SQL/template/NoSQL error signature, unencoded canary reflection, missing CSRF token field, DOM source/sink co-occurrence, sensitive JSON field names). |
| `INFO` | Informational observation for hardening awareness. |

## Native Detector Catalog (17 Detectors)

| Code | Category | CWE | OWASP 2021 | Default Status | Methodology |
|---|---|---|---|---|---|
| `WS-SQLI-001` | SQL Injection | CWE-89 | A03:2021 - Injection | `SUSPECTED` | Passive regex match for raw MySQL/SQLite/PostgreSQL/Oracle syntax errors. |
| `WS-INJ-002` | Injection Indicators | CWE-94 | A03:2021 - Injection | `SUSPECTED` | Passive detection of Jinja2/template, MongoDB/NoSQL, LDAP, and shell error strings. |
| `WS-XSS-001` | XSS | CWE-79 | A03:2021 - Injection | `SUSPECTED` | Checks if a benign probe canary is echoed unencoded inside an HTML content type. |
| `WS-DOM-001` | XSS | CWE-79 | A03:2021 - Injection | `SUSPECTED` | Static co-occurrence indicator of DOM sources (`location.*`) and sinks (`innerHTML`, `document.write`, `eval`). |
| `WS-AUTH-001` | Auth Weakness | CWE-287 | A07:2021 - Identification & Auth Failures | `CONFIRMED` | Detects plaintext HTTP login forms, HTTP Basic auth without TLS, and missing `Cache-Control: no-store`. |
| `WS-AC-001` | Access Control / IDOR | CWE-639 | A01:2021 - Broken Access Control | `SUSPECTED` | Flags HTTP 200 on protected endpoints without auth or identical baseline/unauthenticated payloads. |
| `WS-API-002` | API Security / Access Control | CWE-213 | A01:2021 - Broken Access Control | `SUSPECTED` | Flags non-empty sensitive JSON keys (`password_hash`, `secret_key`, `ssn`, `access_token`, etc.); values are redacted. |
| `WS-CSRF-001` | CSRF | CWE-352 | A01:2021 - Broken Access Control | `SUSPECTED` | Flags HTML `POST` forms without recognizable anti-CSRF token fields (notes SPA custom-header defense possibility). |
| `WS-HDR-001` | Security Headers & Cookies | CWE-693 | A05:2021 - Security Misconfiguration | `CONFIRMED` | Audits presence of `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`. |
| `WS-CKI-001` | Security Headers & Cookies | CWE-614 | A05:2021 - Security Misconfiguration | `CONFIRMED` | Audits `Set-Cookie` for `Secure`, `HttpOnly`, and `SameSite` flags (cookie values redacted). |
| `WS-CORS-001` | Security Headers & Cookies | CWE-942 | A05:2021 - Security Misconfiguration | `CONFIRMED` | Flags reflected `Origin` or wildcard `*` combined with `Access-Control-Allow-Credentials: true`. |
| `WS-TLS-001` | TLS & Transport | CWE-326 | A02:2021 - Cryptographic Failures | `CONFIRMED` | Flags deprecated TLS versions (`TLSv1`, `TLSv1.1`, `SSLv3`) and HSTS `max-age` below 180 days. |
| `WS-PATH-001` | Path Traversal | CWE-22 | A01:2021 - Broken Access Control | `SUSPECTED` | Detects directory listing signatures and system file markers in responses. |
| `WS-UPL-001` | File Upload | CWE-434 | A04:2021 - Insecure Design | `SUSPECTED` | Audits `<input type="file">` for missing `accept` restrictions or executable extensions. |
| `WS-INFO-001` | Info Disclosure | CWE-200 | A05:2021 - Security Misconfiguration | `CONFIRMED` | Flags version banners (`Server`, `X-Powered-By`) and stack-trace/secret disclosure patterns. |
| `WS-CFG-001` | Info Disclosure | CWE-538 | A05:2021 - Security Misconfiguration | `CONFIRMED` | Flags exposed `.env`, `.git/HEAD`, and `phpinfo()` response signatures (values redacted). |
| `WS-API-001` | API Security | CWE-200 | A05:2021 - Security Misconfiguration | `CONFIRMED` | Detects exposed GraphQL `__schema` / `types` introspection responses. |

## Deduplication & Risk Scoring

- Cross-engine deduplication fingerprints findings by `(target_id, CWE, HTTP method, canonical URL, parameter_name)`.
- When multiple independent engines report the same finding, WebQila keeps one merged finding, records all `corroborating_engines`, and applies a modest `+0.05` confidence boost (capped at `0.99`).
- Overall risk score (`0–100`) weights severity × confidence × verification factor (`CONFIRMED=1.0`, `SUSPECTED=0.75`, `INFO=0.25`).
