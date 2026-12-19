"""WebQila modular, non-destructive HTTP/web vulnerability detectors."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from scanners.webqila.scope import normalize_url

SQL_ERROR_PATTERNS = (
    re.compile(r"you have an error in your sql syntax", re.I),
    re.compile(r"warning:\s*mysql_", re.I),
    re.compile(r"sqlite3\.operationalerror|sqlite_error", re.I),
    re.compile(r"pg::syntaxerror|psycopg2\.errors", re.I),
    re.compile(r"ora-\d{5}", re.I),
)

PATH_TRAVERSAL_PATTERNS = (
    re.compile(r"root:x:0:0:", re.I),
    re.compile(r"\[extensions\]|\[fonts\]", re.I),
    re.compile(r"<title>\s*index of /", re.I),
    re.compile(r"parent directory</a>", re.I),
)

INFO_DISCLOSURE_BODY_PATTERNS = (
    re.compile(r"traceback \(most recent call last\)", re.I),
    re.compile(r"at\s+[\w.$]+\([^)]+\.(?:java|js|ts|py):\d+", re.I),
    re.compile(r"(?:DB_PASSWORD|AWS_SECRET_ACCESS_KEY|SECRET_KEY)\s*=", re.I),
    re.compile(r"fatal error:\s+uncaught", re.I),
)


@dataclass
class HttpResponseSample:
    url: str
    method: str = "GET"
    status_code: int = 200
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    probe_canary: Optional[str] = None
    request_origin: Optional[str] = None
    cookie_headers: List[str] = field(default_factory=list)
    requires_auth: bool = False
    is_authenticated_request: bool = True
    baseline_status_code: Optional[int] = None
    comparison_body: Optional[str] = None
    tls_version: Optional[str] = None


@dataclass
class RawFinding:
    detector_code: str
    vulnerability_category: str
    title: str
    description: str
    severity: str
    confidence_score: float
    endpoint_url: str
    http_method: str
    remediation: str
    parameter_name: Optional[str] = None
    evidence_type: str = "HTTP_RESPONSE"
    evidence_title: str = ""
    evidence_content: str = ""


def compute_finding_fingerprint(target_id: int, finding: RawFinding) -> str:
    """Deterministic SHA-256 fingerprint using canonical URL to deduplicate repeated detections."""
    canonical = normalize_url(finding.endpoint_url)
    material = "|".join(
        [
            str(target_id),
            finding.detector_code.upper(),
            finding.http_method.upper(),
            canonical,
            (finding.parameter_name or "").lower(),
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


class BaseDetector:
    detector_code: str = ""
    category: str = ""

    def analyze(self, sample: HttpResponseSample) -> List[RawFinding]:
        raise NotImplementedError


class SafeSqlErrorDetector(BaseDetector):
    detector_code = "WS-SQLI-001"
    category = "SQL_INJECTION"
    _DOC_NOISE_RE = re.compile(r"<(?:code|pre)\b[^>]*>.*?</(?:code|pre)>", re.I | re.S)

    def analyze(self, sample: HttpResponseSample) -> List[RawFinding]:
        # Strip documentation code blocks to avoid false positives on technical docs pages
        cleaned_body = self._DOC_NOISE_RE.sub(" ", sample.body or "")
        for pattern in SQL_ERROR_PATTERNS:
            m = pattern.search(cleaned_body)
            if m:
                confidence = 0.86 if sample.status_code >= 500 else 0.72
                return [
                    RawFinding(
                        detector_code=self.detector_code,
                        vulnerability_category=self.category,
                        title="Database syntax error indicator detected",
                        description="Response exposes a raw database error signature suggesting unsafe query handling or verbose error output. Requires manual confirmation before classifying as exploitable SQL injection.",
                        severity="CRITICAL" if sample.status_code >= 500 else "HIGH",
                        confidence_score=confidence,
                        endpoint_url=sample.url,
                        http_method=sample.method,
                        remediation="Use parameterized queries/prepared statements, validate input types, and suppress raw database error output in HTTP responses.",
                        evidence_type="HTTP_RESPONSE",
                        evidence_title=f"Matched SQL error signature (HTTP {sample.status_code})",
                        evidence_content=m.group(0)[:240],
                    )
                ]
        return []


class ReflectedXssCanaryDetector(BaseDetector):
    detector_code = "WS-XSS-001"
    category = "XSS"

    def analyze(self, sample: HttpResponseSample) -> List[RawFinding]:
        canary = sample.probe_canary
        if not canary:
            return []
        ctype = next((v.lower() for k, v in sample.headers.items() if k.lower() == "content-type"), "")
        if "html" not in ctype:
            return []
        body = sample.body or ""
        if canary in body:
            # Higher confidence only if special HTML characters in the canary were echoed unescaped
            has_unencoded_meta = any(ch in canary for ch in ("<", ">", '"', "'"))
            lower_hdrs = {k.lower(): v for k, v in sample.headers.items()}
            has_csp = "content-security-policy" in lower_hdrs
            confidence = 0.88 if (has_unencoded_meta and not has_csp) else (0.78 if has_unencoded_meta else 0.65)
            return [
                RawFinding(
                    detector_code=self.detector_code,
                    vulnerability_category=self.category,
                    title="Unencoded canary reflected in HTML response",
                    description="Safe canary token echoed unencoded into an HTML context, indicating potential reflected XSS risk. Confirm execution context manually.",
                    severity="HIGH" if has_unencoded_meta else "MEDIUM",
                    confidence_score=confidence,
                    endpoint_url=sample.url,
                    http_method=sample.method,
                    remediation="Apply context-aware HTML/attribute/JS escaping and enforce a strict Content-Security-Policy without unsafe-inline.",
                    evidence_type="HTTP_RESPONSE",
                    evidence_title="Unencoded HTML reflection",
                    evidence_content=f"Canary reflected unencoded inside {ctype} (CSP present: {has_csp})",
                )
            ]
        return []


class AuthWeaknessDetector(BaseDetector):
    detector_code = "WS-AUTH-001"
    category = "AUTH_WEAKNESS"
    LOGIN_FORM_RE = re.compile(r"<input\b[^>]*type=[\"']?password[\"']?", re.I)

    def analyze(self, sample: HttpResponseSample) -> List[RawFinding]:
        findings: List[RawFinding] = []
        lower = {k.lower(): v for k, v in sample.headers.items()}
        is_plain_http = sample.url.lower().startswith("http://")
        www_auth = lower.get("www-authenticate", "")
        cache_ctrl = lower.get("cache-control", "").lower()

        if is_plain_http and self.LOGIN_FORM_RE.search(sample.body or ""):
            findings.append(
                RawFinding(
                    detector_code=self.detector_code,
                    vulnerability_category=self.category,
                    title="Password login form served over unencrypted HTTP",
                    description="Credentials submitted on an HTTP endpoint can be intercepted in transit.",
                    severity="HIGH",
                    confidence_score=0.94,
                    endpoint_url=sample.url,
                    http_method=sample.method,
                    remediation="Serve all authentication endpoints exclusively over HTTPS with HSTS enabled.",
                    evidence_type="HTTP_RESPONSE",
                    evidence_title="Plaintext login form",
                    evidence_content=f"Password input detected on {sample.url}",
                )
            )
        if is_plain_http and "basic" in www_auth.lower():
            findings.append(
                RawFinding(
                    detector_code=self.detector_code,
                    vulnerability_category=self.category,
                    title="HTTP Basic authentication offered without TLS",
                    description="WWW-Authenticate Basic transmits base64-encoded credentials on every request over HTTP.",
                    severity="HIGH",
                    confidence_score=0.95,
                    endpoint_url=sample.url,
                    http_method=sample.method,
                    remediation="Enforce HTTPS for Basic authentication or migrate to secure session/token auth.",
                    evidence_type="HEADER_DIFF",
                    evidence_title="Insecure WWW-Authenticate header",
                    evidence_content=f"WWW-Authenticate: {www_auth}",
                )
            )
        if self.LOGIN_FORM_RE.search(sample.body or "") and "no-store" not in cache_ctrl:
            findings.append(
                RawFinding(
                    detector_code=self.detector_code,
                    vulnerability_category=self.category,
                    title="Authentication page missing Cache-Control: no-store",
                    description="Auth responses without no-store may be retained in shared browser or proxy caches.",
                    severity="LOW",
                    confidence_score=0.78,
                    endpoint_url=sample.url,
                    http_method=sample.method,
                    remediation="Set Cache-Control: no-store, private on login and session endpoints.",
                    evidence_type="HEADER_DIFF",
                    evidence_title="Missing cache hardening",
                    evidence_content=f"Cache-Control: {cache_ctrl or '<missing>'}",
                )
            )
        return findings


class AccessControlIndicatorDetector(BaseDetector):
    detector_code = "WS-AC-001"
    category = "ACCESS_CONTROL_IDOR"

    def analyze(self, sample: HttpResponseSample) -> List[RawFinding]:
        if sample.requires_auth and not sample.is_authenticated_request and sample.status_code == 200:
            return [
                RawFinding(
                    detector_code=self.detector_code,
                    vulnerability_category=self.category,
                    title="Protected endpoint returned HTTP 200 without authentication",
                    description="Endpoint marked as requiring authorization responded with success to an unauthenticated request.",
                    severity="HIGH",
                    confidence_score=0.88,
                    endpoint_url=sample.url,
                    http_method=sample.method,
                    remediation="Enforce authentication and server-side object ownership checks before returning protected data.",
                    evidence_type="HTTP_RESPONSE",
                    evidence_title="Unauthenticated 200 OK",
                    evidence_content=f"{sample.method} {sample.url} -> HTTP {sample.status_code} (unauthenticated)",
                )
            ]
        if (
            sample.baseline_status_code == 200
            and sample.status_code == 200
            and sample.comparison_body
            and sample.comparison_body == sample.body
            and not sample.is_authenticated_request
        ):
            return [
                RawFinding(
                    detector_code=self.detector_code,
                    vulnerability_category=self.category,
                    title="Potential IDOR / broken object-level authorization",
                    description="Secondary/unauthenticated request returned an identical payload to the authorized baseline response.",
                    severity="HIGH",
                    confidence_score=0.82,
                    endpoint_url=sample.url,
                    http_method=sample.method,
                    remediation="Verify object ownership against the authenticated user ID on every read and write operation.",
                    evidence_type="HTTP_PAIR",
                    evidence_title="Identical baseline vs unauthorized response",
                    evidence_content=f"Baseline 200 matched secondary response on {sample.url}",
                )
            ]
        return []


class CsrfIndicatorDetector(BaseDetector):
    detector_code = "WS-CSRF-001"
    category = "CSRF"
    FORM_RE = re.compile(r"<form\b[^>]*method=[\"']?post[\"']?[^>]*>(.*?)</form>", re.I | re.S)
    TOKEN_RE = re.compile(r"csrf|_token|xsrf|authenticity_token", re.I)

    def analyze(self, sample: HttpResponseSample) -> List[RawFinding]:
        findings: List[RawFinding] = []
        for idx, match in enumerate(self.FORM_RE.finditer(sample.body or ""), start=1):
            if not self.TOKEN_RE.search(match.group(1)):
                findings.append(
                    RawFinding(
                        detector_code=self.detector_code,
                        vulnerability_category=self.category,
                        title=f"POST form #{idx} lacks visible anti-CSRF token field",
                        description="State-changing HTML POST form has no recognizable CSRF token input (review SPA/custom-header defenses to avoid false positives).",
                        severity="MEDIUM",
                        confidence_score=0.72,
                        endpoint_url=sample.url,
                        http_method="POST",
                        remediation="Include per-session cryptographic CSRF tokens and set SameSite=Lax/Strict on session cookies.",
                        evidence_type="HTTP_RESPONSE",
                        evidence_title="Form missing CSRF token",
                        evidence_content=match.group(0)[:240],
                    )
                )
        return findings


class SecurityHeadersDetector(BaseDetector):
    detector_code = "WS-HDR-001"
    category = "SECURITY_HEADERS_COOKIES"
    REQUIRED = (
        ("content-security-policy", "Content-Security-Policy"),
        ("strict-transport-security", "Strict-Transport-Security"),
        ("x-content-type-options", "X-Content-Type-Options"),
        ("x-frame-options", "X-Frame-Options"),
    )

    def analyze(self, sample: HttpResponseSample) -> List[RawFinding]:
        lower = {k.lower(): v for k, v in sample.headers.items()}
        is_https = sample.url.lower().startswith("https://")
        csp_val = lower.get("content-security-policy", "").lower()
        has_frame_ancestors = "frame-ancestors" in csp_val
        missing = []
        for key, label in self.REQUIRED:
            if key == "strict-transport-security" and not is_https:
                continue  # HSTS is only effective over HTTPS; avoids false positives on HTTP dev endpoints
            if key == "x-frame-options" and has_frame_ancestors:
                continue  # CSP frame-ancestors supersedes X-Frame-Options
            if key not in lower:
                missing.append(label)
        if not missing:
            return []
        return [
            RawFinding(
                detector_code=self.detector_code,
                vulnerability_category=self.category,
                title=f"Missing security headers: {', '.join(missing)}",
                description="HTTP response omits one or more recommended browser defense-in-depth headers.",
                severity="MEDIUM" if len(missing) >= 2 else "LOW",
                confidence_score=0.95,
                endpoint_url=sample.url,
                http_method=sample.method,
                remediation="Configure CSP, HSTS (on HTTPS), X-Content-Type-Options: nosniff, and X-Frame-Options or CSP frame-ancestors.",
                evidence_type="HEADER_DIFF",
                evidence_title="Missing response headers",
                evidence_content=f"Missing headers on {sample.url}: {', '.join(missing)}",
            )
        ]


class CookieSecurityDetector(BaseDetector):
    detector_code = "WS-CKI-001"
    category = "SECURITY_HEADERS_COOKIES"

    def analyze(self, sample: HttpResponseSample) -> List[RawFinding]:
        findings: List[RawFinding] = []
        raw_cookies = list(sample.cookie_headers) + [
            v for k, v in sample.headers.items() if k.lower() == "set-cookie"
        ]
        for v in raw_cookies:
            vl = v.lower()
            weak = []
            if "secure" not in vl:
                weak.append("Secure")
            if "httponly" not in vl:
                weak.append("HttpOnly")
            if "samesite" not in vl:
                weak.append("SameSite")
            if weak:
                cookie_name = v.split("=", 1)[0].strip()
                findings.append(
                    RawFinding(
                        detector_code=self.detector_code,
                        vulnerability_category=self.category,
                        title=f"Cookie '{cookie_name}' missing flags: {', '.join(weak)}",
                        description="Cookie attributes permit exposure over insecure transport, scripts, or cross-site requests.",
                        severity="MEDIUM",
                        confidence_score=0.92,
                        endpoint_url=sample.url,
                        http_method=sample.method,
                        remediation="Add Secure, HttpOnly, and SameSite=Lax/Strict attributes to sensitive cookies.",
                        evidence_type="HTTP_RESPONSE",
                        evidence_title="Set-Cookie attribute audit",
                        evidence_content=f"Set-Cookie: {cookie_name}=<REDACTED>; missing {', '.join(weak)}",
                    )
                )
        return findings


class CorsMisconfigDetector(BaseDetector):
    detector_code = "WS-CORS-001"
    category = "SECURITY_HEADERS_COOKIES"

    def analyze(self, sample: HttpResponseSample) -> List[RawFinding]:
        lower = {k.lower(): v for k, v in sample.headers.items()}
        acao = lower.get("access-control-allow-origin", "").strip()
        acac = lower.get("access-control-allow-credentials", "").strip().lower() == "true"
        reflected = bool(sample.request_origin and acao == sample.request_origin and acac)
        wildcard_cred = acao == "*" and acac
        if not (reflected or wildcard_cred):
            return []
        return [
            RawFinding(
                detector_code=self.detector_code,
                vulnerability_category=self.category,
                title="Permissive CORS policy allows credentialed cross-origin reads",
                description="Endpoint reflects arbitrary Origin or uses wildcard with Access-Control-Allow-Credentials: true.",
                severity="HIGH",
                confidence_score=0.90,
                endpoint_url=sample.url,
                http_method=sample.method,
                remediation="Validate Origin strictly against an explicit trusted allowlist; never combine wildcard with credentials.",
                evidence_type="HEADER_DIFF",
                evidence_title="CORS header combination",
                evidence_content=f"Access-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: {acac}",
            )
        ]


class PathTraversalDetector(BaseDetector):
    detector_code = "WS-PATH-001"
    category = "PATH_TRAVERSAL"

    def analyze(self, sample: HttpResponseSample) -> List[RawFinding]:
        for pattern in PATH_TRAVERSAL_PATTERNS:
            m = pattern.search(sample.body or "")
            if m:
                is_listing = "index of" in m.group(0).lower() or "parent directory" in m.group(0).lower()
                return [
                    RawFinding(
                        detector_code=self.detector_code,
                        vulnerability_category=self.category,
                        title="Directory listing enabled" if is_listing else "Path traversal file signature detected",
                        description=(
                            "Web server exposes browseable directory contents."
                            if is_listing
                            else "Response contains sensitive system file contents indicative of directory traversal."
                        ),
                        severity="MEDIUM" if is_listing else "CRITICAL",
                        confidence_score=0.90 if is_listing else 0.88,
                        endpoint_url=sample.url,
                        http_method=sample.method,
                        remediation="Disable directory indexing and canonicalize file paths strictly against an allowlisted root directory.",
                        evidence_type="HTTP_RESPONSE",
                        evidence_title="Matched directory/traversal marker",
                        evidence_content=m.group(0)[:200],
                    )
                ]
        return []


class FileUploadDetector(BaseDetector):
    detector_code = "WS-UPL-001"
    category = "FILE_UPLOAD"
    FILE_INPUT_RE = re.compile(r"<input\b[^>]*type=[\"']?file[\"']?[^>]*>", re.I)
    ACCEPT_RE = re.compile(r"\baccept=[\"']?([^\"'>\s]+)", re.I)
    DANGEROUS_EXT_RE = re.compile(r"\.(?:php|jsp|asp|aspx|exe|sh|bat)\b", re.I)

    def analyze(self, sample: HttpResponseSample) -> List[RawFinding]:
        findings: List[RawFinding] = []
        for idx, match in enumerate(self.FILE_INPUT_RE.finditer(sample.body or ""), start=1):
            tag = match.group(0)
            accept = self.ACCEPT_RE.search(tag)
            if not accept or accept.group(1) in {"*/*", "*"}:
                findings.append(
                    RawFinding(
                        detector_code=self.detector_code,
                        vulnerability_category=self.category,
                        title=f"File upload input #{idx} lacks restrictive accept filter",
                        description="Client upload control permits arbitrary file types; ensure strict server-side MIME, extension, and size validation.",
                        severity="MEDIUM",
                        confidence_score=0.70,
                        endpoint_url=sample.url,
                        http_method=sample.method,
                        remediation="Enforce server-side allowlisted extensions, magic-byte MIME validation, size limits, and store uploads outside the web root.",
                        evidence_type="HTTP_RESPONSE",
                        evidence_title="Unrestricted file input",
                        evidence_content=tag[:240],
                    )
                )
            elif self.DANGEROUS_EXT_RE.search(accept.group(1)):
                findings.append(
                    RawFinding(
                        detector_code=self.detector_code,
                        vulnerability_category=self.category,
                        title=f"File upload input #{idx} allows potentially executable extension",
                        description="Upload control explicitly lists a server-side script or executable extension.",
                        severity="HIGH",
                        confidence_score=0.80,
                        endpoint_url=sample.url,
                        http_method=sample.method,
                        remediation="Remove executable extensions from allowed uploads and serve user files as attachments from a separate domain.",
                        evidence_type="HTTP_RESPONSE",
                        evidence_title="Executable extension in accept attribute",
                        evidence_content=tag[:240],
                    )
                )
        return findings


class InfoDisclosureDetector(BaseDetector):
    detector_code = "WS-INFO-001"
    category = "INFO_DISCLOSURE"
    VERSION_RE = re.compile(r"/\d+\.\d+")

    def analyze(self, sample: HttpResponseSample) -> List[RawFinding]:
        findings: List[RawFinding] = []
        lower = {k.lower(): v for k, v in sample.headers.items()}
        for hdr in ("server", "x-powered-by"):
            val = lower.get(hdr, "")
            if val and self.VERSION_RE.search(val):
                findings.append(
                    RawFinding(
                        detector_code=self.detector_code,
                        vulnerability_category=self.category,
                        title=f"Version banner disclosed in {hdr} header",
                        description="Server technology and version details help attackers target known vulnerabilities.",
                        severity="LOW",
                        confidence_score=0.92,
                        endpoint_url=sample.url,
                        http_method=sample.method,
                        remediation="Suppress or generalize Server and X-Powered-By version tokens at the web server or reverse proxy.",
                        evidence_type="HEADER_DIFF",
                        evidence_title=f"Exposed {hdr} header",
                        evidence_content=f"{hdr}: {val}",
                    )
                )
        for pattern in INFO_DISCLOSURE_BODY_PATTERNS:
            m = pattern.search(sample.body or "")
            if m:
                findings.append(
                    RawFinding(
                        detector_code=self.detector_code,
                        vulnerability_category=self.category,
                        title="Debug trace or configuration secret indicator in response",
                        description="Response body exposes stack trace or sensitive configuration patterns.",
                        severity="HIGH",
                        confidence_score=0.82,
                        endpoint_url=sample.url,
                        http_method=sample.method,
                        remediation="Disable debug error pages in production and never expose environment variables or stack traces to clients.",
                        evidence_type="HTTP_RESPONSE",
                        evidence_title="Matched information leak signature",
                        evidence_content=m.group(0)[:200],
                    )
                )
                break
        return findings


DEFAULT_DETECTORS: tuple[BaseDetector, ...] = (
    SafeSqlErrorDetector(),
    ReflectedXssCanaryDetector(),
    AuthWeaknessDetector(),
    AccessControlIndicatorDetector(),
    CsrfIndicatorDetector(),
    SecurityHeadersDetector(),
    CookieSecurityDetector(),
    CorsMisconfigDetector(),
    PathTraversalDetector(),
    FileUploadDetector(),
    InfoDisclosureDetector(),
)
