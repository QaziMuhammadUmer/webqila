"""WebQila URL normalization and scope/SSRF/redirect validation safeguards."""

from __future__ import annotations

import hashlib
import ipaddress
import socket
from dataclasses import dataclass
from typing import Iterable, Optional
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

CLOUD_METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "169.254.170.2"}


def normalize_url(raw_url: str, base_url: Optional[str] = None) -> str:
    """Canonicalize scheme, host, default ports, path, sorted query params, and strip fragments."""
    target = urljoin(base_url, raw_url.strip()) if base_url else raw_url.strip()
    parsed = urlparse(target)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme!r}")
    if parsed.username or parsed.password:
        raise ValueError("URL credentials (userinfo) are not allowed.")
    if not parsed.hostname:
        raise ValueError(f"Missing hostname in URL: {raw_url!r}")
    scheme = parsed.scheme.lower()
    host = parsed.hostname.lower()
    port = parsed.port
    default_port = 443 if scheme == "https" else 80
    netloc = f"{host}:{port}" if (port and port != default_port) else host
    path = parsed.path or "/"
    while "//" in path:
        path = path.replace("//", "/")
    sorted_query = urlencode(sorted(parse_qsl(parsed.query, keep_blank_values=True)))
    return urlunparse((scheme, netloc, path, "", sorted_query, ""))


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def endpoint_hash(method: str, canonical_url: str) -> str:
    return sha256_hex(f"{method.upper()}:{canonical_url}")


def parse_ip_literal(host_str: str) -> Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Parse standard and alternate IP representations (decimal, hex, octal, shortened IPv4, IPv4-mapped IPv6)."""
    cleaned = host_str.strip().strip("[]")
    if not cleaned:
        return None
    # Standard IPv4 / IPv6
    try:
        ip = ipaddress.ip_address(cleaned)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        return ip
    except ValueError:
        pass
    # Alternate IPv4 forms (e.g., 2130706433, 0x7f000001, 0177.0.0.1, 127.1)
    try:
        packed = socket.inet_aton(cleaned)
        return ipaddress.IPv4Address(packed)
    except OSError:
        return None


def parse_scope_prefixes(scope_pattern: Optional[str]) -> tuple[str, ...]:
    """Convert a simple target scope pattern like '/*' or '/api/*' into normalized path prefixes."""
    raw = (scope_pattern or "/*").strip()
    if not raw or raw in {"*", "/*"}:
        return ("/",)
    prefix = raw.split("*", 1)[0].strip()
    if not prefix.startswith("/"):
        prefix = "/" + prefix
    return (prefix or "/",)


def is_ip_blocked(ip_str: str, allow_private: bool = False) -> bool:
    """Block loopback, link-local, multicast, metadata, IPv4-mapped/alternate bypasses, and RFC1918 addresses."""
    if ip_str.strip().lower() in CLOUD_METADATA_HOSTS:
        return True
    ip = parse_ip_literal(ip_str)
    if ip is None:
        return True
    if str(ip) in CLOUD_METADATA_HOSTS:
        return True
    if ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return True
    if ip.is_loopback and not allow_private:
        return True
    if ip.is_private and not allow_private:
        return True
    return False


@dataclass(frozen=True)
class ScopePolicy:
    allowed_hosts: tuple[str, ...]
    allowed_path_prefixes: tuple[str, ...] = ("/",)
    allow_private_ip: bool = False
    production_mode: bool = False

    @property
    def _effective_allow_private(self) -> bool:
        return bool(self.allow_private_ip and not self.production_mode)

    def is_in_scope(self, candidate_url: str, resolve_dns: bool = False) -> tuple[bool, str]:
        try:
            canonical = normalize_url(candidate_url)
        except ValueError as exc:
            return False, str(exc)

        parsed = urlparse(canonical)
        host = (parsed.hostname or "").lower()
        if host in CLOUD_METADATA_HOSTS:
            return False, "Blocked cloud metadata endpoint."

        allowed_lower = {h.lower() for h in self.allowed_hosts}
        if host not in allowed_lower:
            return False, f"Host '{host}' is outside authorized allowlist."

        if not any(parsed.path.startswith(prefix) for prefix in self.allowed_path_prefixes):
            return False, f"Path '{parsed.path}' is outside authorized scope prefixes."

        if host == "localhost" and not self._effective_allow_private:
            return False, "Hostname 'localhost' blocked by SSRF policy."

        # Check standard and alternate IP literals (hex, octal, decimal, shortened IPv4, IPv6)
        parsed_ip = parse_ip_literal(host)
        if parsed_ip is not None:
            if is_ip_blocked(str(parsed_ip), self._effective_allow_private):
                return False, f"IP address '{host}' blocked by SSRF policy."
        elif resolve_dns:
            try:
                infos: Iterable = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
                for info in infos:
                    resolved_ip = info[4][0]
                    if is_ip_blocked(resolved_ip, self._effective_allow_private):
                        return False, f"Resolved IP '{resolved_ip}' blocked by SSRF policy."
            except socket.gaierror:
                return False, f"Unable to resolve hostname '{host}'."

        return True, canonical

    def is_redirect_allowed(
        self,
        redirect_location: str,
        current_url: str,
        resolve_dns: bool = False,
    ) -> tuple[bool, str]:
        """Re-validate every HTTP redirect target against the exact same allowlist and SSRF policy."""
        try:
            resolved = normalize_url(redirect_location, base_url=current_url)
        except ValueError as exc:
            return False, str(exc)
        return self.is_in_scope(resolved, resolve_dns=resolve_dns)
