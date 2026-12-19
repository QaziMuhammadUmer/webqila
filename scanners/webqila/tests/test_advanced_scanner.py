"""Regression unit tests for WebQila DNS pinning, advanced crawling, detectors, adapters, and normalization."""

from __future__ import annotations

import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..")))

from scanners.webqila.adapters.nuclei_adapter import normalize_nuclei_jsonl, run_nuclei_scan
from scanners.webqila.adapters.zap_adapter import normalize_zap_alerts, run_zap_scan
from scanners.webqila.advanced_detectors import (
    ApiExcessiveExposureDetector,
    DomXssSinkIndicatorDetector,
    ExposedConfigDetector,
    GraphQLSecurityDetector,
    MultiEngineInjectionErrorDetector,
    TlsAndHstsHardeningDetector,
)
from scanners.webqila.auth_session import AuthSession
from scanners.webqila.crawler import extract_js_endpoints, extract_links_and_forms
from scanners.webqila.detectors import HttpResponseSample, RawFinding
from scanners.webqila.http_client import FetchedHttpResponse, resolve_and_validate_host
from scanners.webqila.normalization import (
    compute_risk_score,
    deduplicate_findings,
    normalize_raw_finding,
)
from scanners.webqila.orchestrator import get_engine_statuses, run_orchestrated_scan
from scanners.webqila.runner import run_scan
from scanners.webqila.scope import ScopePolicy, is_ip_blocked, parse_ip_literal, parse_scope_prefixes


class TestDnsPinningAndAlternateIpBlocking(unittest.TestCase):
    def test_alternate_ipv4_encodings_blocked(self):
        for candidate in ("127.0.0.1", "2130706433", "0x7f000001", "127.1", "::ffff:127.0.0.1", "169.254.169.254"):
            self.assertTrue(is_ip_blocked(candidate, allow_private=False), f"Expected blocked: {candidate}")

    def test_parse_scope_prefixes(self):
        self.assertEqual(parse_scope_prefixes("/*"), ("/",))
        self.assertEqual(parse_scope_prefixes("/api/*"), ("/api/",))
        self.assertEqual(parse_scope_prefixes("app/*"), ("/app/",))

    def test_resolve_and_validate_host_pins_public_ip(self):
        policy = ScopePolicy(allowed_hosts=("example.com",), allow_private_ip=False, production_mode=True)
        fake_infos = [(2, 1, 6, "", ("93.184.216.34", 443))]
        with patch("socket.getaddrinfo", return_value=fake_infos):
            self.assertEqual(resolve_and_validate_host("example.com", 443, policy), "93.184.216.34")

    def test_resolve_and_validate_host_blocks_mixed_private_dns_response(self):
        policy = ScopePolicy(allowed_hosts=("rebind.example.com",), allow_private_ip=False, production_mode=True)
        fake_infos = [
            (2, 1, 6, "", ("93.184.216.34", 443)),
            (2, 1, 6, "", ("127.0.0.1", 443)),
        ]
        with patch("socket.getaddrinfo", return_value=fake_infos):
            with self.assertRaises(ValueError):
                resolve_and_validate_host("rebind.example.com", 443, policy)

    def test_parse_ip_literal_handles_ip_and_hostname(self):
        self.assertIsNotNone(parse_ip_literal("0x7f000001"))
        self.assertIsNone(parse_ip_literal("example.com"))


class TestCrawlerAndAuthSession(unittest.TestCase):
    def test_extracts_links_forms_scripts_and_js_api_routes(self):
        policy = ScopePolicy(allowed_hosts=("app.example.com",))
        html = """
        <html>
          <head><script src="/static/app.js"></script></head>
          <body>
            <a href="/search?q=test&page=1">Search</a>
            <a href="https://evil.example.org/out">OutOfScope</a>
            <form action="/profile/update" method="post">
              <input name="email" type="text" />
              <input name="csrf_token" type="hidden" value="abc123" />
            </form>
            <script>
              fetch('/api/v1/items?limit=10');
              axios.get('/api/v1/users');
              fetch('https://other.example.com/leak');
            </script>
          </body>
        </html>
        """
        ex = extract_links_and_forms("https://app.example.com/", html, policy)
        self.assertIn("https://app.example.com/search?page=1&q=test", ex.links)
        self.assertEqual(len(ex.links), 1)
        self.assertEqual(ex.script_urls, ["https://app.example.com/static/app.js"])
        self.assertIn("https://app.example.com/api/v1/items?limit=10", ex.api_endpoints)
        self.assertIn("https://app.example.com/api/v1/users", ex.api_endpoints)
        self.assertEqual(len(ex.forms), 1)
        self.assertTrue(ex.forms[0].has_csrf_token)
        self.assertIn("q", ex.query_params)
        self.assertIn("email", ex.query_params)

    def test_extract_js_endpoints_ignores_template_literals(self):
        policy = ScopePolicy(allowed_hosts=("app.example.com",))
        js = "fetch('/api/v1/orders'); fetch(`/api/v1/${dynamic}`);"
        eps = extract_js_endpoints("https://app.example.com/", js, policy)
        self.assertEqual(eps, ["https://app.example.com/api/v1/orders"])

    def test_auth_session_manages_cookies_csrf_and_redacts_summary(self):
        sess = AuthSession(bearer_token="topsecret-token")
        sess.ingest_set_cookies(["sid=xyz123; HttpOnly; Secure", "old=1; Max-Age=0"])
        csrf = sess.extract_csrf_from_html('<meta name="csrf-token" content="csrf-val-9">')
        self.assertEqual(csrf, "csrf-val-9")
        headers = sess.apply_headers({"Host": "app.example.com"})
        self.assertEqual(headers["Authorization"], "Bearer topsecret-token")
        self.assertEqual(headers["Cookie"], "sid=xyz123")
        self.assertEqual(headers["X-CSRF-Token"], "csrf-val-9")
        summary = json.dumps(sess.redacted_summary())
        self.assertNotIn("topsecret-token", summary)
        self.assertNotIn("xyz123", summary)


class TestAdvancedDetectors(unittest.TestCase):
    def test_graphql_introspection_detected(self):
        sample = HttpResponseSample(
            url="https://app.example.com/graphql",
            headers={"Content-Type": "application/json"},
            body='{"data":{"__schema":{"types":[{"name":"User"}]}}}',
        )
        self.assertEqual(len(GraphQLSecurityDetector().analyze(sample)), 1)

    def test_api_excessive_exposure_flags_and_redacts(self):
        sample = HttpResponseSample(
            url="https://app.example.com/api/users",
            headers={"Content-Type": "application/json"},
            body='{"email":"a@b.com","password_hash":"$2b$12$secretvalue"}',
        )
        findings = ApiExcessiveExposureDetector().analyze(sample)
        self.assertEqual(len(findings), 1)
        self.assertNotIn("$2b$12$secretvalue", findings[0].evidence_content)

    def test_tls_and_hsts_hardening(self):
        sample = HttpResponseSample(
            url="https://app.example.com/",
            headers={"Strict-Transport-Security": "max-age=3600"},
            tls_version="TLSv1.1",
        )
        self.assertEqual(len(TlsAndHstsHardeningDetector().analyze(sample)), 2)

    def test_exposed_config_detected_and_redacted(self):
        sample = HttpResponseSample(
            url="https://app.example.com/.env",
            status_code=200,
            body="DB_PASSWORD=supersecretpassword\n",
        )
        findings = ExposedConfigDetector().analyze(sample)
        self.assertEqual(len(findings), 1)
        self.assertNotIn("supersecretpassword", findings[0].evidence_content)

    def test_multi_engine_injection_error_indicator(self):
        sample = HttpResponseSample(
            url="https://app.example.com/render",
            body="jinja2.exceptions.TemplateSyntaxError: unexpected '}'",
        )
        self.assertEqual(len(MultiEngineInjectionErrorDetector().analyze(sample)), 1)

    def test_dom_xss_sink_requires_both_source_and_sink(self):
        safe = HttpResponseSample(
            url="https://app.example.com/",
            headers={"Content-Type": "text/html"},
            body="<script>el.textContent = location.search;</script>",
        )
        risky = HttpResponseSample(
            url="https://app.example.com/",
            headers={"Content-Type": "text/html"},
            body="<script>el.innerHTML = location.search;</script>",
        )
        self.assertEqual(len(DomXssSinkIndicatorDetector().analyze(safe)), 0)
        self.assertEqual(len(DomXssSinkIndicatorDetector().analyze(risky)), 1)


class TestNormalizationAdaptersAndOrchestrator(unittest.TestCase):
    def test_cross_engine_deduplication_and_risk_score(self):
        policy = ScopePolicy(allowed_hosts=("app.example.com",))
        raw = RawFinding(
            detector_code="WS-HDR-001",
            vulnerability_category="SECURITY_HEADERS_COOKIES",
            title="Missing security headers",
            description="Headers missing",
            severity="MEDIUM",
            confidence_score=0.90,
            endpoint_url="https://app.example.com/",
            http_method="GET",
            remediation="Add headers",
        )
        native_f = normalize_raw_finding(1, raw, detection_engine="webqila")
        zap_f = normalize_zap_alerts(
            1,
            [
                {
                    "url": "https://app.example.com/",
                    "cweid": "693",
                    "riskcode": "2",
                    "confidence": "3",
                    "method": "GET",
                    "pluginId": "10038",
                    "alert": "Content Security Policy (CSP) Header Not Set",
                },
                {
                    "url": "https://out-of-scope.example.net/",
                    "cweid": "693",
                    "riskcode": "2",
                    "pluginId": "10038",
                    "alert": "Should be filtered",
                },
            ],
            policy,
        )
        self.assertEqual(len(zap_f), 1)
        merged = deduplicate_findings([native_f] + zap_f)
        self.assertEqual(len(merged), 1)
        self.assertEqual(set(merged[0].corroborating_engines), {"webqila", "zap"})
        risk = compute_risk_score(merged)
        self.assertGreater(int(risk["score"]), 0)

    def test_nuclei_jsonl_normalization_filters_scope(self):
        policy = ScopePolicy(allowed_hosts=("app.example.com",))
        lines = [
            json.dumps({
                "template-id": "http-missing-security-headers",
                "matched-at": "https://app.example.com/",
                "info": {"name": "Missing Headers", "severity": "info", "classification": {"cwe-id": ["CWE-693"]}},
            }),
            json.dumps({
                "template-id": "out-of-scope",
                "matched-at": "https://other.example.com/",
                "info": {"name": "Ignore", "severity": "high"},
            }),
        ]
        found = normalize_nuclei_jsonl(1, lines, policy)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].detection_engine, "nuclei")
        self.assertEqual(found[0].cwe, "CWE-693")

    def test_unavailable_external_adapters_fail_honestly(self):
        policy = ScopePolicy(allowed_hosts=("app.example.com",))
        with patch.dict(os.environ, {"WEBQILA_ZAP_API_URL": ""}, clear=False):
            zap_res = run_zap_scan(target_id=1, base_url="https://app.example.com/", policy=policy)
            self.assertEqual(zap_res.status, "UNAVAILABLE")
            self.assertFalse(zap_res.available)
            self.assertEqual(zap_res.findings, [])
        with patch("shutil.which", return_value=None):
            nuc_res = run_nuclei_scan(target_id=1, base_url="https://app.example.com/", policy=policy)
            self.assertEqual(nuc_res.status, "UNAVAILABLE")
            self.assertFalse(nuc_res.available)
            self.assertEqual(nuc_res.findings, [])

    def test_orchestrator_combined_mode_with_mocked_fetcher(self):
        policy = ScopePolicy(allowed_hosts=("app.example.com",))

        def fake_fetch(url: str, timeout: float, pol: ScopePolicy) -> FetchedHttpResponse:
            return FetchedHttpResponse(
                url=url,
                status_code=200,
                headers={"Content-Type": "text/html"},
                cookie_headers=["sid=abc"],
                body="<html><body><a href='/about'>About</a></body></html>",
                latency_ms=10,
            )

        res = run_orchestrated_scan(
            target_id=1,
            base_url="https://app.example.com/",
            policy=policy,
            engine_mode="combined",
            enabled_categories=["SECURITY_HEADERS_COOKIES"],
            max_pages=2,
            max_depth=1,
            fetcher=fake_fetch,
        )
        self.assertEqual(res.native_report.pages_visited, 2)
        self.assertGreaterEqual(len(res.findings), 1)
        engines = {s.engine: s.status for s in res.engine_summaries}
        self.assertEqual(engines["webqila"], "COMPLETED")
        self.assertIn("zap", engines)
        self.assertIn("nuclei", engines)

    def test_engine_statuses_reports_native_available(self):
        statuses = {e["engine"]: e for e in get_engine_statuses()}
        self.assertTrue(statuses["webqila"]["available"])
        self.assertIn("zap", statuses)
        self.assertIn("nuclei", statuses)

    def test_run_scan_respects_max_depth_zero(self):
        policy = ScopePolicy(allowed_hosts=("app.example.com",))

        def fake_fetch(url: str, timeout: float, pol: ScopePolicy) -> FetchedHttpResponse:
            return FetchedHttpResponse(
                url=url,
                status_code=200,
                headers={"Content-Type": "text/html"},
                cookie_headers=[],
                body="<html><body><a href='/deep'>Deep</a></body></html>",
                latency_ms=5,
            )

        report = run_scan(
            target_id=1,
            base_url="https://app.example.com/",
            policy=policy,
            enabled_categories=["SECURITY_HEADERS_COOKIES"],
            max_pages=10,
            max_depth=0,
            fetcher=fake_fetch,
        )
        self.assertEqual(report.pages_visited, 1)


class TestFalsePositiveControlsAndSessionIsolation(unittest.TestCase):
    def test_sql_error_detector_ignores_code_and_pre_docs(self):
        from scanners.webqila.detectors import SafeSqlErrorDetector

        doc_sample = HttpResponseSample(
            url="https://app.example.com/docs",
            status_code=200,
            headers={"Content-Type": "text/html"},
            body="<html><body><pre><code>SQLSyntaxErrorException example in docs</code></pre></body></html>",
        )
        real_err = HttpResponseSample(
            url="https://app.example.com/items?id=1",
            status_code=500,
            headers={"Content-Type": "text/html"},
            body="<html><body>You have an error in your SQL syntax near ''</body></html>",
        )
        self.assertEqual(len(SafeSqlErrorDetector().analyze(doc_sample)), 0)
        found = SafeSqlErrorDetector().analyze(real_err)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].severity, "CRITICAL")

    def test_security_headers_skips_hsts_on_http_and_honors_csp_frame_ancestors(self):
        from scanners.webqila.detectors import SecurityHeadersDetector

        http_sample = HttpResponseSample(
            url="http://app.example.com/",
            status_code=200,
            headers={
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
            },
        )
        findings = SecurityHeadersDetector().analyze(http_sample)
        # No HSTS finding on plain HTTP, no X-Frame-Options missing when CSP frame-ancestors present
        for f in findings:
            self.assertNotIn("Strict-Transport-Security", f.title)
            self.assertNotIn("X-Frame-Options", f.title)

    def test_dom_xss_ignores_prose_outside_script_tags(self):
        prose = HttpResponseSample(
            url="https://app.example.com/blog",
            headers={"Content-Type": "text/html"},
            body="<html><body><p>Never assign location.search to element.innerHTML directly.</p></body></html>",
        )
        self.assertEqual(len(DomXssSinkIndicatorDetector().analyze(prose)), 0)

    def test_graphql_detector_requires_http_200(self):
        not_found = HttpResponseSample(
            url="https://app.example.com/graphql",
            status_code=403,
            headers={"Content-Type": "application/json"},
            body='{"data":{"__schema":{"types":[]}}}',
        )
        self.assertEqual(len(GraphQLSecurityDetector().analyze(not_found)), 0)

    def test_auth_session_expiry_wipe_and_registry_isolation(self):
        from scanners.webqila.auth_session import SessionRegistry

        reg = SessionRegistry()
        sess_a = AuthSession(bearer_token="tok-alice", cookies={"sid": "a1"})
        reg.register(1, 100, sess_a)
        stored = reg.get(1, 100)
        self.assertIsNotNone(stored)
        self.assertEqual(stored.owner_user_id, 1)
        self.assertEqual(stored.bearer_token, "tok-alice")
        self.assertIsNot(stored, sess_a)  # isolated clone, not shared caller reference
        self.assertIsNone(reg.get(2, 100))  # cross-user isolation
        self.assertIsNone(reg.get(1, 101))  # cross-scan isolation

        stored.mark_response_status(401)
        self.assertTrue(stored.is_expired())
        self.assertEqual(stored.apply_headers({"Host": "example.com"}), {"Host": "example.com"})

        reg.revoke(1, 100)
        self.assertIsNone(reg.get(1, 100))
        self.assertIsNone(stored.bearer_token)
        self.assertEqual(stored.cookies, {})

    def test_runner_cancellation_progress_coverage_and_valid_exec_statuses(self):
        policy = ScopePolicy(allowed_hosts=("app.example.com",))
        progress_seen: list[int] = []

        def fake_fetch(url: str, timeout: float, pol: ScopePolicy) -> FetchedHttpResponse:
            return FetchedHttpResponse(
                url=url,
                status_code=200,
                headers={"Content-Type": "text/html"},
                cookie_headers=["sid=abc"],
                body="<html><body><a href='/p1'>P1</a><a href='/p2'>P2</a></body></html>",
                latency_ms=5,
            )

        # Normal run verifies PASSED/VULNERABLE statuses + coverage dict + progress callback
        report = run_scan(
            target_id=1,
            base_url="https://app.example.com/",
            policy=policy,
            enabled_categories=["SECURITY_HEADERS_COOKIES"],
            max_pages=2,
            max_depth=1,
            on_progress=lambda pct: progress_seen.append(pct),
            fetcher=fake_fetch,
        )
        self.assertFalse(report.cancelled)
        self.assertTrue(progress_seen)
        self.assertIn("pages_visited", report.crawl_coverage)
        for ex in report.executions:
            self.assertIn(ex.status, {"PASSED", "VULNERABLE", "SKIPPED", "ERROR"})

        # Immediate cancel halts scan cleanly
        cancelled = run_scan(
            target_id=1,
            base_url="https://app.example.com/",
            policy=policy,
            enabled_categories=["SECURITY_HEADERS_COOKIES"],
            max_pages=5,
            should_cancel=lambda: True,
            fetcher=fake_fetch,
        )
        self.assertTrue(cancelled.cancelled)
        self.assertEqual(cancelled.pages_visited, 0)

    def test_nuclei_and_zap_version_probes_mocked(self):
        from scanners.webqila.adapters.nuclei_adapter import get_nuclei_version
        from scanners.webqila.adapters.zap_adapter import get_zap_version

        with patch("shutil.which", return_value="/usr/local/bin/nuclei"), patch("subprocess.run") as mock_run:
            mock_run.return_value.returncode = 0
            mock_run.return_value.stdout = "Nuclei Engine Version: v3.3.0\n"
            mock_run.return_value.stderr = ""
            self.assertIn("v3.3.0", get_nuclei_version("/usr/local/bin/nuclei") or "")

        with patch("scanners.webqila.adapters.zap_adapter.build_opener") as mock_opener:
            mock_resp = mock_opener.return_value.open.return_value.__enter__.return_value
            mock_resp.read.return_value = b'{"version": "2.15.0"}'
            self.assertEqual(get_zap_version("http://127.0.0.1:8080", ""), "2.15.0")


if __name__ == "__main__":
    unittest.main()

