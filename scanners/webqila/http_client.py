"""DNS-pinned HTTP/HTTPS transport engine for WebQila with strict SSRF and redirect controls.

Eliminates the DNS-rebinding TOCTOU window by resolving DNS once per request hop,
validating every returned IP address against ScopePolicy, connecting the TCP socket
directly to the validated IP, preserving the original Host header, and performing
TLS SNI + certificate hostname verification against the original hostname.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import http.client
import re
import socket
import ssl
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from scanners.webqila.auth_session import AuthSession
from scanners.webqila.scope import ScopePolicy, is_ip_blocked, normalize_url, parse_ip_literal

MAX_BODY_BYTES = 262_144  # 256 KiB cap prevents memory exhaustion
MAX_REDIRECT_HOPS = 5
_SENSITIVE_HEADER_KEYS = {
    "authorization",
    "cookie",
    "set-cookie",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
}
_SECRET_BODY_PATTERN = re.compile(
    r"(?i)(password|secret|api[_-]?key|access[_-]?token|private[_-]?key)\s*[:=]\s*['\"]?[^\s'\",&;]{6,}"
)


@dataclass
class FetchedHttpResponse:
    url: str
    status_code: int
    headers: Dict[str, str]
    cookie_headers: List[str]
    body: str
    latency_ms: int
    redirect_location: Optional[str] = None
    method: str = "GET"
    tls_version: Optional[str] = None
    resolved_ip: Optional[str] = None
    redirect_chain: List[str] = field(default_factory=list)


def sanitize_headers_for_evidence(headers: Dict[str, str]) -> Dict[str, str]:
    """Redact credentials, cookies, and API keys before persisting evidence."""
    cleaned: Dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in _SENSITIVE_HEADER_KEYS:
            cleaned[k] = "[REDACTED]"
        else:
            cleaned[k] = v[:200]
    return cleaned


def sanitize_body_snippet(body: str, limit: int = 400) -> str:
    """Truncate and mask potential credential/token values in response snippets."""
    snippet = (body or "")[:limit]
    return _SECRET_BODY_PATTERN.sub(r"\1=[REDACTED]", snippet)


def resolve_and_validate_host(host: str, port: int, policy: ScopePolicy) -> str:
    """Resolve hostname ONCE, validate EVERY returned IP against policy, and return pinned IP."""
    host_l = host.strip().lower()
    if host_l == "localhost" and not policy._effective_allow_private:
        raise ValueError("Hostname 'localhost' blocked by SSRF policy.")

    literal = parse_ip_literal(host_l)
    if literal is not None:
        if is_ip_blocked(str(literal), policy._effective_allow_private):
            raise ValueError(f"IP address '{host_l}' blocked by SSRF policy.")
        return str(literal)

    try:
        infos = socket.getaddrinfo(host_l, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Unable to resolve hostname '{host_l}': {exc}") from exc

    if not infos:
        raise ValueError(f"No IP addresses resolved for hostname '{host_l}'.")

    validated_ips: List[str] = []
    for info in infos:
        resolved_ip = info[4][0]
        if is_ip_blocked(resolved_ip, policy._effective_allow_private):
            raise ValueError(f"Resolved IP '{resolved_ip}' for '{host_l}' blocked by SSRF policy.")
        if resolved_ip not in validated_ips:
            validated_ips.append(resolved_ip)

    return validated_ips[0]


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that dials a pre-validated IP directly without re-resolving DNS."""

    def __init__(self, pinned_ip: str, port: int, timeout: float = 10.0) -> None:
        super().__init__(host=pinned_ip, port=port, timeout=timeout)
        self.pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self.pinned_ip, self.port), self.timeout, self.source_address)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials a pre-validated IP while verifying TLS SNI + cert against original host."""

    def __init__(
        self,
        original_host: str,
        pinned_ip: str,
        port: int,
        timeout: float = 10.0,
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> None:
        ctx = ssl_context or ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        super().__init__(host=original_host, port=port, timeout=timeout, context=ctx)
        self.original_host = original_host
        self.pinned_ip = pinned_ip
        self.negotiated_tls_version: Optional[str] = None

    def connect(self) -> None:
        raw_sock = socket.create_connection((self.pinned_ip, self.port), self.timeout, self.source_address)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.original_host)
            self.negotiated_tls_version = self.sock.version()
        except Exception:
            raw_sock.close()
            raise


def _host_header_value(scheme: str, host: str, port: int) -> str:
    formatted_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    default_port = 443 if scheme == "https" else 80
    return f"{formatted_host}:{port}" if port != default_port else formatted_host


def _single_pinned_hop(
    url: str,
    *,
    method: str,
    headers: Dict[str, str],
    body: Optional[bytes],
    timeout_sec: float,
    policy: ScopePolicy,
) -> Tuple[int, List[Tuple[str, str]], bytes, Optional[str], str]:
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"Unsupported or invalid URL: {url}")
    host = parsed.hostname.lower()
    port = parsed.port or (443 if scheme == "https" else 80)

    pinned_ip = resolve_and_validate_host(host, port, policy)
    target_path = parsed.path or "/"
    if parsed.query:
        target_path = f"{target_path}?{parsed.query}"

    req_headers = dict(headers)
    req_headers["Host"] = _host_header_value(scheme, host, port)

    conn: http.client.HTTPConnection
    if scheme == "https":
        conn = _PinnedHTTPSConnection(original_host=host, pinned_ip=pinned_ip, port=port, timeout=timeout_sec)
    else:
        conn = _PinnedHTTPConnection(pinned_ip=pinned_ip, port=port, timeout=timeout_sec)

    try:
        conn.request(method.upper(), target_path, body=body, headers=req_headers, encode_chunked=False)
        resp = conn.getresponse()
        status_code = int(resp.status)
        header_items = list(resp.getheaders())
        raw_bytes = resp.read(MAX_BODY_BYTES)
        tls_ver = getattr(conn, "negotiated_tls_version", None)
    finally:
        conn.close()

    return status_code, header_items, raw_bytes, tls_ver, pinned_ip


def pinned_http_request(
    url: str,
    *,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    body: Optional[bytes] = None,
    session: Optional[AuthSession] = None,
    timeout_sec: float = 10.0,
    policy: ScopePolicy,
    max_redirects: int = MAX_REDIRECT_HOPS,
    max_retries: int = 1,
) -> FetchedHttpResponse:
    """Execute a DNS-pinned, scope-enforced HTTP/HTTPS request with redirect revalidation."""
    current_url = url
    current_method = method.upper()
    current_body = body
    redirect_chain: List[str] = []
    t0 = time.monotonic()

    base_headers: Dict[str, str] = {
        "User-Agent": "WebQila-Authorized-Scanner/1.1",
        "Accept": "text/html,application/json;q=0.9,*/*;q=0.5",
        "Connection": "close",
    }
    if headers:
        base_headers.update(headers)
    if session:
        session.apply_headers(base_headers)

    for _ in range(max_redirects + 1):
        allowed, reason = policy.is_in_scope(current_url, resolve_dns=False)
        if not allowed:
            raise ValueError(f"Blocked out-of-scope or unsafe target URL: {reason}")

        last_err: Optional[Exception] = None
        hop_result: Optional[Tuple[int, List[Tuple[str, str]], bytes, Optional[str], str]] = None
        attempts = 1 + max(0, max_retries)
        for attempt in range(attempts):
            try:
                hop_result = _single_pinned_hop(
                    current_url,
                    method=current_method,
                    headers=base_headers,
                    body=current_body,
                    timeout_sec=timeout_sec,
                    policy=policy,
                )
                break
            except ValueError:
                raise
            except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
                last_err = exc
                if attempt + 1 < attempts:
                    time.sleep(0.15)
        if hop_result is None:
            raise RuntimeError(f"HTTP request failed for {current_url}: {last_err}") from last_err

        status_code, header_items, raw_bytes, tls_ver, pinned_ip = hop_result
        headers_dict: Dict[str, str] = {}
        cookie_headers: List[str] = []
        redirect_loc: Optional[str] = None
        for hk, hv in header_items:
            if hk.lower() == "set-cookie":
                cookie_headers.append(hv)
            else:
                headers_dict[hk] = hv
            if hk.lower() == "location":
                redirect_loc = hv

        if session:
            if cookie_headers:
                session.ingest_set_cookies(cookie_headers)
            session.mark_response_status(status_code)

        if status_code in {301, 302, 303, 307, 308} and redirect_loc:
            ok_redir, redir_reason = policy.is_redirect_allowed(redirect_loc, current_url, resolve_dns=False)
            if not ok_redir:
                raise ValueError(f"Blocked unsafe redirect: {redir_reason}")
            redirect_chain.append(current_url)
            current_url = normalize_url(redirect_loc, base_url=current_url)
            # Re-apply updated session cookies on next hop
            if session:
                session.apply_headers(base_headers)
            if status_code == 303 or (status_code in {301, 302} and current_method == "POST"):
                current_method = "GET"
                current_body = None
            continue

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return FetchedHttpResponse(
            url=current_url,
            status_code=status_code,
            headers=headers_dict,
            cookie_headers=cookie_headers,
            body=raw_bytes.decode("utf-8", errors="replace"),
            latency_ms=elapsed_ms,
            redirect_location=redirect_loc,
            method=current_method,
            tls_version=tls_ver,
            resolved_ip=pinned_ip,
            redirect_chain=redirect_chain,
        )

    raise ValueError("Exceeded maximum allowed redirect hops.")
