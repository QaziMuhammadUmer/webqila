"""Advanced non-destructive defensive detectors for API, TLS, config exposure, DOM, and injection indicators."""

from __future__ import annotations

import json
import re
from typing import List

from scanners.webqila.detectors import BaseDetector, HttpResponseSample, RawFinding

_TEMPLATE_NOSQL_CMD_ERRORS = (
    (re.compile(r"jinja2\.exceptions\.|templatesyntaxerror", re.I), "Server-side template error indicator"),
    (re.compile(r"mongodb.*(?:casterror|mongoerror|\$where)", re.I), "NoSQL query error indicator"),
    (re.compile(r"javax\.naming\.namingexception|invalid dn syntax", re.I), "LDAP query error indicator"),
    (re.compile(r"sh:\s+[\w.-]+:\s+(?:command )?not found", re.I), "Shell command error indicator"),
)

_SENSITIVE_JSON_KEY_RE = re.compile(
    r"^(?:password|password_hash|passwd|secret|secret_key|private_key|api_key|access_token|refresh_token|ssn|credit_card|cvv)$",
    re.I,
)

_EXPOSED_CONFIG_SIGNATURES = (
    (re.compile(r"(?m)^(?:APP_KEY|DB_PASSWORD|AWS_ACCESS_KEY_ID|DATABASE_URL)\s*=", re.I), "Exposed environment configuration (.env)"),
    (re.compile(r"(?m)^ref:\s+refs/heads/", re.I), "Exposed Git repository metadata (.git/HEAD)"),
    (re.compile(r"<title>\s*phpinfo\(\)\s*</title>", re.I), "Exposed phpinfo() diagnostic page"),
)

_DOM_SOURCE_RE = re.compile(r"\b(?:location\.(?:search|hash|href|pathname)|document\.(?:URL|referrer)|window\.name)\b")
_DOM_SINK_RE = re.compile(r"\b(?:innerHTML\s*=|outerHTML\s*=|document\.write\s*\(|eval\s*\()")
_HSTS_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.I)


class GraphQLSecurityDetector(BaseDetector):
    detector_code = "WS-API-001"
    category = "INFO_DISCLOSURE"

    def analyze(self, sample: HttpResponseSample) -> List[RawFinding]:
        ctype = next((v.lower() for k, v in sample.headers.items() if k.lower() == "content-type"), "")
        if sample.status_code != 200:
            return []
        if "json" not in ctype and "/graphql" not in sample.url.lower():
            return []
        body = sample.body or ""
        if '"__schema"' in body and '"types"' in body:
            return [
                RawFinding(
                    detector_code=self.detector_code,
                    vulnerability_category=self.category,
                    title="GraphQL schema introspection appears enabled",
                    description="Response exposes GraphQL __schema metadata, which reveals API types, fields, and mutations.",
                    severity="MEDIUM",
                    confidence_score=0.92,
                    endpoint_url=sample.url,
                    http_method=sample.method,
                    remediation="Disable GraphQL introspection in production environments and enforce field-level authorization.",
                    evidence_type="HTTP_RESPONSE",
                    evidence_title="GraphQL __schema signature",
                    evidence_content="Response JSON contains '__schema' and 'types' introspection structure.",
                )
            ]
        return []


class ApiExcessiveExposureDetector(BaseDetector):
    detector_code = "WS-API-002"
    category = "ACCESS_CONTROL_IDOR"

    def _find_sensitive_keys(self, obj: object, found: List[str], depth: int = 0) -> None:
        if depth > 5 or len(found) >= 8:
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                if _SENSITIVE_JSON_KEY_RE.match(str(k)) and v not in (None, "", []):
                    key_l = str(k).lower()
                    if key_l not in found:
                        found.append(key_l)
                self._find_sensitive_keys(v, found, depth + 1)
        elif isinstance(obj, list):
            for item in obj[:10]:
                self._find_sensitive_keys(item, found, depth + 1)

    def analyze(self, sample: HttpResponseSample) -> List[RawFinding]:
        ctype = next((v.lower() for k, v in sample.headers.items() if k.lower() == "content-type"), "")
        if "json" not in ctype:
            return []
        body = (sample.body or "").strip()
        if not body or body[0] not in "{[":
            return []
        try:
            parsed = json.loads(body)
        except ValueError:
            return []
        sensitive_keys: List[str] = []
        self._find_sensitive_keys(parsed, sensitive_keys)
        if not sensitive_keys:
            return []
        return [
            RawFinding(
                detector_code=self.detector_code,
                vulnerability_category=self.category,
                title="JSON API response includes sensitive field names",
                description="API payload exposes fields typically associated with secrets, credentials, or regulated personal data.",
                severity="HIGH",
                confidence_score=0.76,
                endpoint_url=sample.url,
                http_method=sample.method,
                remediation="Use explicit response DTO allowlists to strip internal, credential, and unnecessary PII fields before serialization.",
                evidence_type="HTTP_RESPONSE",
                evidence_title="Sensitive JSON key names (values redacted)",
                evidence_content=f"Detected keys: {', '.join(sensitive_keys)}",
            )
        ]


class TlsAndHstsHardeningDetector(BaseDetector):
    detector_code = "WS-TLS-001"
    category = "SECURITY_HEADERS_COOKIES"

    def analyze(self, sample: HttpResponseSample) -> List[RawFinding]:
        findings: List[RawFinding] = []
        tls_ver = getattr(sample, "tls_version", None)
        if tls_ver in {"TLSv1", "TLSv1.1", "SSLv3"}:
            findings.append(
                RawFinding(
                    detector_code=self.detector_code,
                    vulnerability_category=self.category,
                    title=f"Deprecated TLS protocol negotiated ({tls_ver})",
                    description="Endpoint negotiated a legacy TLS/SSL protocol version deprecated due to cryptographic weaknesses.",
                    severity="HIGH",
                    confidence_score=0.96,
                    endpoint_url=sample.url,
                    http_method=sample.method,
                    remediation="Disable SSLv3, TLS 1.0, and TLS 1.1; enforce TLS 1.2 and TLS 1.3 with strong cipher suites.",
                    evidence_type="HEADER_DIFF",
                    evidence_title="Negotiated TLS version",
                    evidence_content=f"tls_version={tls_ver}",
                )
            )
        if sample.url.lower().startswith("https://"):
            lower = {k.lower(): v for k, v in sample.headers.items()}
            hsts = lower.get("strict-transport-security", "")
            if hsts:
                m = _HSTS_MAX_AGE_RE.search(hsts)
                if m and int(m.group(1)) < 15_552_000:  # < 180 days
                    findings.append(
                        RawFinding(
                            detector_code=self.detector_code,
                            vulnerability_category=self.category,
                            title="HSTS max-age is shorter than recommended 180 days",
                            description="A short Strict-Transport-Security max-age weakens protection against SSL-stripping attacks.",
                            severity="LOW",
                            confidence_score=0.90,
                            endpoint_url=sample.url,
                            http_method=sample.method,
                            remediation="Increase Strict-Transport-Security max-age to at least 15552000 (180 days) or 31536000 (1 year).",
                            evidence_type="HEADER_DIFF",
                            evidence_title="Short HSTS policy",
                            evidence_content=f"Strict-Transport-Security: {hsts[:160]}",
                        )
                    )
        return findings


class ExposedConfigDetector(BaseDetector):
    detector_code = "WS-CFG-001"
    category = "INFO_DISCLOSURE"

    def analyze(self, sample: HttpResponseSample) -> List[RawFinding]:
        if sample.status_code != 200:
            return []
        body = sample.body or ""
        for pat, label in _EXPOSED_CONFIG_SIGNATURES:
            m = pat.search(body)
            if m:
                return [
                    RawFinding(
                        detector_code=self.detector_code,
                        vulnerability_category=self.category,
                        title=label,
                        description="Publicly reachable endpoint exposes internal environment, source-control, or diagnostic configuration.",
                        severity="CRITICAL",
                        confidence_score=0.93,
                        endpoint_url=sample.url,
                        http_method=sample.method,
                        remediation="Block public access to dotfiles, backups, and diagnostic pages at the web server and rotate any exposed secrets.",
                        evidence_type="HTTP_RESPONSE",
                        evidence_title="Configuration signature (value redacted)",
                        evidence_content=f"Matched signature: {label}",
                    )
                ]
        return []


class MultiEngineInjectionErrorDetector(BaseDetector):
    detector_code = "WS-INJ-002"
    category = "SQL_INJECTION"

    def analyze(self, sample: HttpResponseSample) -> List[RawFinding]:
        body = sample.body or ""
        for pat, title in _TEMPLATE_NOSQL_CMD_ERRORS:
            m = pat.search(body)
            if m:
                return [
                    RawFinding(
                        detector_code=self.detector_code,
                        vulnerability_category=self.category,
                        title=title,
                        description="Response contains a parser or runtime error signature associated with template, NoSQL, LDAP, or shell handling.",
                        severity="HIGH",
                        confidence_score=0.78,
                        endpoint_url=sample.url,
                        http_method=sample.method,
                        remediation="Validate/sanitize untrusted inputs using strict allowlists, safe APIs, and suppress raw backend error output.",
                        evidence_type="HTTP_RESPONSE",
                        evidence_title="Matched error signature",
                        evidence_content=m.group(0)[:200],
                    )
                ]
        return []


class DomXssSinkIndicatorDetector(BaseDetector):
    detector_code = "WS-DOM-001"
    category = "XSS"

    def analyze(self, sample: HttpResponseSample) -> List[RawFinding]:
        ctype = next((v.lower() for k, v in sample.headers.items() if k.lower() == "content-type"), "")
        if "html" not in ctype and "javascript" not in ctype:
            return []
        # Restrict HTML inspection to <script> blocks so prose/documentation doesn't trigger false positives
        body = sample.body or ""
        if "html" in ctype:
            scripts = re.findall(r"<script\b[^>]*>(.*?)</script>", body, re.I | re.S)
            inspect_text = "\n".join(scripts)
        else:
            inspect_text = body
        src_m = _DOM_SOURCE_RE.search(inspect_text)
        sink_m = _DOM_SINK_RE.search(inspect_text)
        if src_m and sink_m:
            return [
                RawFinding(
                    detector_code=self.detector_code,
                    vulnerability_category=self.category,
                    title="Potential DOM XSS source and sink co-occur in script",
                    description="Static indicator found both a client-controlled DOM source and an HTML/script execution sink on the same page. Manual review recommended.",
                    severity="MEDIUM",
                    confidence_score=0.62,
                    endpoint_url=sample.url,
                    http_method=sample.method,
                    remediation="Replace unsafe DOM sinks (innerHTML, document.write, eval) with textContent or strict DOM sanitization.",
                    evidence_type="HTTP_RESPONSE",
                    evidence_title="DOM source/sink static indicator",
                    evidence_content=f"Source '{src_m.group(0)}' and sink '{sink_m.group(0).strip()}' present in response.",
                )
            ]
        return []


ADVANCED_DETECTORS: tuple[BaseDetector, ...] = (
    GraphQLSecurityDetector(),
    ApiExcessiveExposureDetector(),
    TlsAndHstsHardeningDetector(),
    ExposedConfigDetector(),
    MultiEngineInjectionErrorDetector(),
    DomXssSinkIndicatorDetector(),
)
