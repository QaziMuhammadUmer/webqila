"""Unit tests for WebQila URL normalization, SSRF scope policy, and all 9 detector categories."""

import unittest

from scanners.webqila.detectors import (
    AccessControlIndicatorDetector,
    AuthWeaknessDetector,
    CookieSecurityDetector,
    DEFAULT_DETECTORS,
    FileUploadDetector,
    HttpResponseSample,
    InfoDisclosureDetector,
    PathTraversalDetector,
    compute_finding_fingerprint,
)
from scanners.webqila.scope import ScopePolicy, endpoint_hash, normalize_url


class TestWebQila(unittest.TestCase):
    def test_url_normalization_sorts_query_and_strips_fragment(self):
        norm = normalize_url("HTTPS://Example.COM:443/api//items?z=2&a=1#frag")
        self.assertEqual(norm, "https://example.com/api/items?a=1&z=2")

    def test_scope_blocks_cloud_metadata_and_private_ips(self):
        policy = ScopePolicy(allowed_hosts=("app.example.com", "169.254.169.254", "10.0.0.5"), allow_private_ip=False)
        self.assertFalse(policy.is_in_scope("http://169.254.169.254/latest/meta-data/")[0])
        self.assertFalse(policy.is_in_scope("http://10.0.0.5/admin")[0])
        self.assertFalse(policy.is_in_scope("https://evil.example.net/")[0])
        self.assertTrue(policy.is_in_scope("https://app.example.com/api/v1/users")[0])

    def test_endpoint_hash_is_deterministic_64_hex(self):
        h1 = endpoint_hash("get", "https://app.example.com/api")
        h2 = endpoint_hash("GET", "https://app.example.com/api")
        self.assertEqual(h1, h2)
        self.assertEqual(len(h1), 64)

    def test_core_detectors_flag_sqli_xss_csrf_headers_cookies_cors(self):
        sample = HttpResponseSample(
            url="https://app.example.com/search",
            method="GET",
            headers={
                "Content-Type": "text/html; charset=utf-8",
                "Set-Cookie": "sid=demo123",
                "Access-Control-Allow-Origin": "https://attacker.example",
                "Access-Control-Allow-Credentials": "true",
            },
            request_origin="https://attacker.example",
            probe_canary="ws_canary_991",
            body=(
                "<div>ws_canary_991</div>"
                "<p>You have an error in your SQL syntax near ''</p>"
                '<form method="POST" action="/profile"><input name="bio"></form>'
            ),
        )
        codes = {f.detector_code for d in DEFAULT_DETECTORS for f in d.analyze(sample)}
        self.assertTrue(
            {"WS-HDR-001", "WS-CKI-001", "WS-CORS-001", "WS-SQLI-001", "WS-XSS-001", "WS-CSRF-001"}.issubset(codes)
        )

    def test_auth_access_control_path_upload_and_info_detectors(self):
        auth_sample = HttpResponseSample(
            url="http://app.example.com/login",
            headers={"WWW-Authenticate": "Basic realm=admin"},
            body='<form><input type="password" name="pw"></form>',
        )
        self.assertEqual(len(AuthWeaknessDetector().analyze(auth_sample)), 3)

        ac_sample = HttpResponseSample(
            url="https://app.example.com/api/admin/users",
            status_code=200,
            requires_auth=True,
            is_authenticated_request=False,
        )
        self.assertEqual(AccessControlIndicatorDetector().analyze(ac_sample)[0].detector_code, "WS-AC-001")

        path_sample = HttpResponseSample(
            url="https://app.example.com/uploads/",
            body="<html><title>Index of /uploads/</title><a href='../'>Parent Directory</a></html>",
        )
        self.assertEqual(PathTraversalDetector().analyze(path_sample)[0].detector_code, "WS-PATH-001")

        upload_sample = HttpResponseSample(
            url="https://app.example.com/profile/avatar",
            body='<form enctype="multipart/form-data"><input type="file" name="avatar"></form>',
        )
        self.assertEqual(FileUploadDetector().analyze(upload_sample)[0].detector_code, "WS-UPL-001")

        info_sample = HttpResponseSample(
            url="https://app.example.com/debug",
            headers={"Server": "nginx/1.24.0", "X-Powered-By": "Express/4.18"},
            body="Traceback (most recent call last): File 'app.py'",
        )
        self.assertEqual(len(InfoDisclosureDetector().analyze(info_sample)), 3)

    def test_fingerprint_canonicalizes_query_order(self):
        f1 = CookieSecurityDetector().analyze(
            HttpResponseSample(url="https://app.example.com/a?z=2&a=1", cookie_headers=["sid=1"])
        )[0]
        f2 = CookieSecurityDetector().analyze(
            HttpResponseSample(url="https://app.example.com/a?a=1&z=2#top", cookie_headers=["sid=2"])
        )[0]
        self.assertEqual(compute_finding_fingerprint(1, f1), compute_finding_fingerprint(1, f2))

    def test_crawler_filters_out_of_scope_links_and_extracts_forms(self):
        from scanners.webqila.crawler import extract_links_and_forms

        policy = ScopePolicy(allowed_hosts=("app.example.com",))
        html = (
            '<html><body>'
            '<a href="/about#top">About</a>'
            '<a href="https://evil.example.org/phish">External</a>'
            '<a href="mailto:test@example.com">Mail</a>'
            '<form method="POST" action="/upload">'
            '<input type="file" name="doc">'
            '<input type="password" name="pw">'
            '</form>'
            '</body></html>'
        )
        res = extract_links_and_forms("https://app.example.com/", html, policy)
        self.assertEqual(res.links, ["https://app.example.com/about"])
        self.assertEqual(len(res.forms), 1)
        self.assertEqual(res.forms[0].method, "POST")
        self.assertTrue(res.forms[0].has_file_input)
        self.assertTrue(res.forms[0].has_password_input)
        self.assertFalse(res.forms[0].has_csrf_token)

    def test_runner_crawls_redacts_evidence_and_respects_disabled_detectors(self):
        from scanners.webqila.runner import (
            FetchedHttpResponse,
            run_scan,
            sanitize_body_snippet,
            sanitize_headers_for_evidence,
        )

        safe_hdrs = sanitize_headers_for_evidence({"Authorization": "Bearer secret123", "Server": "nginx/1.24"})
        self.assertEqual(safe_hdrs["Authorization"], "[REDACTED]")
        self.assertEqual(safe_hdrs["Server"], "nginx/1.24")
        self.assertIn("[REDACTED]", sanitize_body_snippet("api_key=supersecretvalue123"))

        pages = {
            "https://app.example.com/": FetchedHttpResponse(
                url="https://app.example.com/",
                status_code=200,
                headers={"Content-Type": "text/html", "Server": "nginx/1.24"},
                cookie_headers=["sid=abc"],
                body='<html><a href="/login">Login</a><a href="https://external.invalid/">Ext</a></html>',
                latency_ms=12,
            ),
            "https://app.example.com/login": FetchedHttpResponse(
                url="https://app.example.com/login",
                status_code=200,
                headers={"Content-Type": "text/html"},
                cookie_headers=[],
                body='<html><form method="POST" action="/login"><input type="password" name="pw"></form></html>',
                latency_ms=8,
            ),
        }

        def fake_fetcher(url: str, _timeout: float, _policy: ScopePolicy) -> FetchedHttpResponse:
            return pages[url]

        policy = ScopePolicy(allowed_hosts=("app.example.com",))
        report = run_scan(
            target_id=7,
            base_url="https://app.example.com/",
            policy=policy,
            enabled_categories=["SECURITY_HEADERS_COOKIES", "CSRF", "INFO_DISCLOSURE"],
            disabled_detector_codes={"WS-HDR-001"},
            max_pages=10,
            fetcher=fake_fetcher,
        )
        self.assertEqual(report.pages_visited, 2)
        self.assertEqual(len(report.errors), 0)
        found_codes = {r.finding.detector_code for r in report.findings}
        self.assertNotIn("WS-HDR-001", found_codes)
        self.assertIn("WS-CKI-001", found_codes)
        self.assertIn("WS-CSRF-001", found_codes)
        self.assertIn("WS-INFO-001", found_codes)

    def test_runner_blocks_ssrf_metadata_start_url(self):
        from scanners.webqila.runner import run_scan

        policy = ScopePolicy(allowed_hosts=("169.254.169.254",), allow_private_ip=True)
        report = run_scan(
            target_id=9,
            base_url="http://169.254.169.254/latest/meta-data/",
            policy=policy,
            enabled_categories=["INFO_DISCLOSURE"],
        )
        self.assertEqual(report.pages_visited, 0)
        self.assertTrue(len(report.errors) >= 1)


if __name__ == "__main__":
    unittest.main()

