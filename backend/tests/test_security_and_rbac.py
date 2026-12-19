"""Unit tests for WebQila backend security primitives, rate limiting, and SSRF/redirect guards."""

import base64
import json
import unittest

from backend.app.core.rate_limit import SlidingWindowRateLimiter
from backend.app.core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    validate_jwt_secret_for_env,
    verify_password,
)
from scanners.webqila.detectors import CookieSecurityDetector, HttpResponseSample
from scanners.webqila.scope import ScopePolicy, is_ip_blocked


class TestBackendSecurityAndGuards(unittest.TestCase):
    def test_scrypt_hash_and_constant_time_verify(self) -> None:
        h = hash_password("StrongTestPass!2026")
        self.assertTrue(h.startswith("scrypt$"))
        self.assertTrue(verify_password("StrongTestPass!2026", h))
        self.assertFalse(verify_password("WrongPassword!2026", h))
        self.assertFalse(verify_password("StrongTestPass!2026", "scrypt$bad$hash"))
        self.assertFalse(verify_password("StrongTestPass!2026", "$argon2id$placeholder"))

    def test_jwt_rejects_alg_none_and_malformed_tokens(self) -> None:
        secret = "x" * 40
        tok = create_access_token("42", {"email": "user@example.com"}, secret, expire_minutes=15)
        payload = decode_access_token(tok, secret)
        self.assertIsNotNone(payload)
        self.assertEqual(payload["sub"], "42")

        _, p_b64, s_b64 = tok.split(".")
        none_hdr = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
        self.assertIsNone(decode_access_token(f"{none_hdr}.{p_b64}.{s_b64}", secret))
        self.assertIsNone(decode_access_token("not.a.jwt", secret))
        self.assertIsNone(decode_access_token(tok, "different-secret-" + "y" * 32))

    def test_production_jwt_secret_validation(self) -> None:
        with self.assertRaises(RuntimeError):
            validate_jwt_secret_for_env("", is_production=True)
        with self.assertRaises(RuntimeError):
            validate_jwt_secret_for_env("CHANGE_ME_GENERATE_WITH_OPENSSL_RAND_HEX_32", is_production=True)
        with self.assertRaises(RuntimeError):
            validate_jwt_secret_for_env("short", is_production=True)
        self.assertEqual(len(validate_jwt_secret_for_env("a" * 32, is_production=True)), 32)

    def test_sliding_window_rate_limiter(self) -> None:
        rl = SlidingWindowRateLimiter()
        self.assertTrue(rl.allow("login:1.2.3.4", limit=2, window_seconds=60))
        self.assertTrue(rl.allow("login:1.2.3.4", limit=2, window_seconds=60))
        self.assertFalse(rl.allow("login:1.2.3.4", limit=2, window_seconds=60))
        self.assertTrue(rl.allow("login:5.6.7.8", limit=2, window_seconds=60))

    def test_ssrf_ipv4_mapped_userinfo_and_redirect_validation(self) -> None:
        self.assertTrue(is_ip_blocked("::ffff:127.0.0.1", allow_private=False))
        self.assertTrue(is_ip_blocked("::ffff:169.254.169.254", allow_private=True))
        policy = ScopePolicy(allowed_hosts=("app.example.com",), production_mode=True, allow_private_ip=True)
        ok, _ = policy.is_in_scope("https://user:pass@app.example.com/")
        self.assertFalse(ok)
        ok_redir, _ = policy.is_redirect_allowed("http://169.254.169.254/latest/meta-data/", "https://app.example.com/")
        self.assertFalse(ok_redir)
        ok_ext, _ = policy.is_redirect_allowed("https://evil.example.org/steal", "https://app.example.com/")
        self.assertFalse(ok_ext)
        ok_same, _ = policy.is_redirect_allowed("/dashboard", "https://app.example.com/login")
        self.assertTrue(ok_same)

    def test_multi_cookie_headers_flagged_independently(self) -> None:
        det = CookieSecurityDetector()
        sample = HttpResponseSample(
            url="https://app.example.com",
            cookie_headers=["a=1; Path=/", "b=2; Secure; HttpOnly; SameSite=Lax"],
        )
        findings = det.analyze(sample)
        self.assertEqual(len(findings), 1)
        self.assertIn("a", findings[0].title)


if __name__ == "__main__":
    unittest.main()
