"""In-memory authentication & session manager for authorized WebQila scans.

Tokens, cookies, passwords, and custom headers remain strictly in memory for the
duration of the scan job and are never written to logs, reports, evidence records,
database columns, or browser persistent storage.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.cookies import SimpleCookie
import re
import threading
import time
from typing import Dict, Iterable, Optional

_META_CSRF_RE = re.compile(
    r'<meta\b[^>]*name=["\'](?:csrf-token|xsrf-token|_csrf)["\'][^>]*content=["\']([^"\']+)["\']',
    re.I,
)
_INPUT_CSRF_RE = re.compile(
    r'<input\b[^>]*name=["\'](?:csrf|_token|xsrf|authenticity_token|csrf_token|csrfmiddlewaretoken)["\'][^>]*value=["\']([^"\']+)["\']',
    re.I,
)


@dataclass
class AuthSession:
    """Ephemeral, isolated per-scan session holder supporting cookies, Bearer tokens, custom headers, and expiry."""

    bearer_token: Optional[str] = None
    custom_headers: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)
    csrf_header_name: str = "X-CSRF-Token"
    csrf_token: Optional[str] = None
    session_id: Optional[str] = None
    owner_user_id: Optional[int] = None
    expires_at_epoch: Optional[float] = None
    last_auth_status_code: Optional[int] = None
    expired: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    def is_expired(self) -> bool:
        """Return True if an expiration timestamp elapsed or an upstream 401 invalidated the session."""
        if self.expired:
            return True
        if self.expires_at_epoch is not None and time.time() >= self.expires_at_epoch:
            self.expired = True
            return True
        return False

    def mark_response_status(self, status_code: int) -> None:
        """Track auth expiry signals from server responses (401 on an authenticated session)."""
        with self._lock:
            self.last_auth_status_code = status_code
            if status_code == 401 and self.is_configured():
                self.expired = True

    def clear(self) -> None:
        """Wipe all sensitive credentials from memory once a scan finishes or is cancelled."""
        with self._lock:
            self.bearer_token = None
            self.custom_headers.clear()
            self.cookies.clear()
            self.csrf_token = None
            self.expired = True

    def clone_isolated(self, new_session_id: Optional[str] = None) -> "AuthSession":
        """Create an isolated copy so concurrent scans never mutate each other's cookies or tokens."""
        with self._lock:
            return AuthSession(
                bearer_token=self.bearer_token,
                custom_headers=dict(self.custom_headers),
                cookies=dict(self.cookies),
                csrf_header_name=self.csrf_header_name,
                csrf_token=self.csrf_token,
                session_id=new_session_id,
                owner_user_id=self.owner_user_id,
                expires_at_epoch=self.expires_at_epoch,
                expired=self.expired,
            )

    def ingest_set_cookies(self, set_cookie_headers: Iterable[str]) -> None:
        """Update in-memory cookie jar from Set-Cookie response headers, respecting Max-Age/Expires deletion."""
        now_utc = datetime.now(timezone.utc)
        with self._lock:
            for raw in set_cookie_headers:
                if not raw or "=" not in raw:
                    continue
                lower = raw.lower()
                pair = raw.split(";", 1)[0].strip()
                if "=" not in pair:
                    continue
                name, value = pair.split("=", 1)
                name = name.strip()
                if not name:
                    continue
                if "max-age=0" in lower or "max-age=-" in lower:
                    self.cookies.pop(name, None)
                    continue
                # Attempt standard expiration parsing via SimpleCookie
                try:
                    sc = SimpleCookie()
                    sc.load(raw)
                    morsel = sc.get(name)
                    if morsel and morsel.get("max-age"):
                        max_age = int(morsel["max-age"])
                        if max_age <= 0:
                            self.cookies.pop(name, None)
                            continue
                        exp = time.time() + max_age
                        if self.expires_at_epoch is None or exp < self.expires_at_epoch:
                            self.expires_at_epoch = exp
                    if morsel and morsel.get("expires"):
                        from email.utils import parsedate_to_datetime

                        exp_dt = parsedate_to_datetime(morsel["expires"])
                        if exp_dt.tzinfo is None:
                            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                        if exp_dt <= now_utc:
                            self.cookies.pop(name, None)
                            continue
                except (ValueError, TypeError):
                    pass
                self.cookies[name] = value.strip()

    def extract_csrf_from_html(self, html_body: str) -> Optional[str]:
        """Extract a CSRF token from meta or hidden input fields if present."""
        body = html_body or ""
        with self._lock:
            for pat in (_META_CSRF_RE, _INPUT_CSRF_RE):
                m = pat.search(body)
                if m and m.group(1):
                    self.csrf_token = m.group(1).strip()
                    return self.csrf_token
        return None

    def apply_headers(self, headers: Dict[str, str]) -> Dict[str, str]:
        """Apply configured auth credentials and session cookies if the session is still valid."""
        if self.is_expired():
            return headers
        with self._lock:
            if self.bearer_token:
                headers["Authorization"] = f"Bearer {self.bearer_token}"
            for k, v in self.custom_headers.items():
                if k.lower() not in {"host", "content-length"}:
                    headers[k] = v
            if self.cookies:
                headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in sorted(self.cookies.items()))
            if self.csrf_token and self.csrf_header_name:
                headers.setdefault(self.csrf_header_name, self.csrf_token)
        return headers

    def is_configured(self) -> bool:
        return bool(self.bearer_token or self.custom_headers or self.cookies)

    def redacted_summary(self) -> Dict[str, object]:
        """Safe diagnostic summary containing zero secret values."""
        return {
            "session_id": self.session_id,
            "has_bearer_token": bool(self.bearer_token),
            "cookie_count": len(self.cookies),
            "custom_header_names": sorted(self.custom_headers.keys()),
            "has_csrf_token": bool(self.csrf_token),
            "expired": self.is_expired(),
        }


class SessionRegistry:
    """Thread-safe in-memory registry enforcing strict (owner_user_id, scan_id) session isolation."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sessions: Dict[tuple[int, int], AuthSession] = {}

    def register(self, owner_user_id: int, scan_id: int, session: AuthSession) -> AuthSession:
        isolated = session.clone_isolated(new_session_id=f"u{owner_user_id}-s{scan_id}")
        isolated.owner_user_id = owner_user_id
        with self._lock:
            self._sessions[(owner_user_id, scan_id)] = isolated
        return isolated

    def get(self, owner_user_id: int, scan_id: int) -> Optional[AuthSession]:
        with self._lock:
            return self._sessions.get((owner_user_id, scan_id))

    def revoke(self, owner_user_id: int, scan_id: int) -> None:
        with self._lock:
            sess = self._sessions.pop((owner_user_id, scan_id), None)
        if sess:
            sess.clear()


session_registry = SessionRegistry()
