"""Safe HTML, form, JavaScript route, and API discovery crawler for WebQila (stdlib only)."""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
import re
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qsl, urljoin, urlparse

from scanners.webqila.scope import ScopePolicy, normalize_url


@dataclass(frozen=True)
class DiscoveredForm:
    action_url: str
    method: str
    has_file_input: bool
    has_password_input: bool
    has_csrf_token: bool
    input_names: Tuple[str, ...] = ()


@dataclass
class CrawlExtraction:
    links: List[str] = field(default_factory=list)
    forms: List[DiscoveredForm] = field(default_factory=list)
    api_endpoints: List[str] = field(default_factory=list)
    script_urls: List[str] = field(default_factory=list)
    query_params: List[str] = field(default_factory=list)


_CSRF_NAME_HINTS = (
    "csrf",
    "xsrf",
    "authenticity_token",
    "_token",
    "__requestverificationtoken",
)

# Conservative patterns to extract candidate API/route paths from JS bundles or inline scripts
_JS_ROUTE_PATTERNS = (
    re.compile(r"""(?:fetch|axios(?:\.(?:get|post|put|patch|delete))?)\s*\(\s*["'`]([^"'`\s?#]+(?:\?[^"'`\s#]*)?)["'`]""", re.I),
    re.compile(r"""["'`](/(?:api|v\d+|graphql|gql|rest|auth|admin|users|account|openapi\.json|swagger\.json)[/A-Za-z0-9._~:%-]*?(?:\?[^"'`\s#]*)?)["'`]"""),
)


class _SafeHtmlExtractor(HTMLParser):
    def __init__(self, page_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.page_url = page_url
        self.links: List[str] = []
        self.script_urls: List[str] = []
        self.inline_scripts: List[str] = []
        self.forms: List[DiscoveredForm] = []
        self._current_form: Optional[Dict[str, object]] = None
        self._in_script = False

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if tag_l == "a" and attr_map.get("href"):
            href = attr_map["href"].strip()
            if href and not href.startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
                self.links.append(urljoin(self.page_url, href))
        elif tag_l == "script":
            src = attr_map.get("src", "").strip()
            if src and not src.startswith(("javascript:", "data:")):
                self.script_urls.append(urljoin(self.page_url, src))
            else:
                self._in_script = True
        elif tag_l == "form":
            action = attr_map.get("action", "").strip()
            method = (attr_map.get("method") or "GET").upper().strip()
            if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
                method = "GET"
            self._current_form = {
                "action_url": urljoin(self.page_url, action) if action else self.page_url,
                "method": method,
                "has_file": False,
                "has_password": False,
                "has_csrf": False,
                "inputs": [],
            }
        elif tag_l in {"input", "textarea", "select"} and self._current_form is not None:
            itype = attr_map.get("type", "text").lower()
            iname = attr_map.get("name", "").strip()
            if tag_l == "input" and itype == "file":
                self._current_form["has_file"] = True
            if tag_l == "input" and itype == "password":
                self._current_form["has_password"] = True
            if iname:
                inputs = self._current_form["inputs"]
                if isinstance(inputs, list) and iname not in inputs:
                    inputs.append(iname)
                if any(hint in iname.lower() for hint in _CSRF_NAME_HINTS):
                    self._current_form["has_csrf"] = True

    def handle_data(self, data: str) -> None:
        if self._in_script and data:
            self.inline_scripts.append(data)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l == "script":
            self._in_script = False
        elif tag_l == "form" and self._current_form is not None:
            inputs = self._current_form["inputs"]
            self.forms.append(
                DiscoveredForm(
                    action_url=str(self._current_form["action_url"]),
                    method=str(self._current_form["method"]),
                    has_file_input=bool(self._current_form["has_file"]),
                    has_password_input=bool(self._current_form["has_password"]),
                    has_csrf_token=bool(self._current_form["has_csrf"]),
                    input_names=tuple(inputs) if isinstance(inputs, list) else (),
                )
            )
            self._current_form = None


def extract_query_param_names(url: str) -> List[str]:
    """Return sorted unique query parameter names for a URL."""
    parsed = urlparse(url)
    return sorted({k for k, _ in parse_qsl(parsed.query, keep_blank_values=True) if k})


def extract_js_endpoints(base_url: str, js_text: str, policy: ScopePolicy) -> List[str]:
    """Extract in-scope API and application route strings from JavaScript code."""
    found: Set[str] = set()
    ordered: List[str] = []
    text = js_text or ""
    for pat in _JS_ROUTE_PATTERNS:
        for match in pat.finditer(text):
            raw = match.group(1).strip()
            if not raw or raw.startswith(("data:", "javascript:", "mailto:", "tel:")):
                continue
            if any(ch in raw for ch in ("${", "{", "}", "<", ">", " ")):
                continue
            candidate = urljoin(base_url, raw)
            try:
                canon = normalize_url(candidate)
            except ValueError:
                continue
            if canon in found:
                continue
            ok, _ = policy.is_in_scope(canon, resolve_dns=False)
            if ok:
                found.add(canon)
                ordered.append(canon)
    return ordered


def extract_links_and_forms(page_url: str, html_body: str, policy: ScopePolicy) -> CrawlExtraction:
    """Parse HTML safely and return in-scope links, forms, script URLs, API hints, and query params."""
    parser = _SafeHtmlExtractor(page_url)
    parser.feed(html_body or "")
    parser.close()

    seen_links: Set[str] = set()
    scoped_links: List[str] = []
    param_names: Set[str] = set(extract_query_param_names(page_url))

    for raw_link in parser.links:
        try:
            canon = normalize_url(raw_link)
        except ValueError:
            continue
        if canon in seen_links:
            continue
        ok, _ = policy.is_in_scope(canon, resolve_dns=False)
        if ok:
            seen_links.add(canon)
            scoped_links.append(canon)
            param_names.update(extract_query_param_names(canon))

    scoped_scripts: List[str] = []
    seen_scripts: Set[str] = set()
    for raw_src in parser.script_urls:
        try:
            canon = normalize_url(raw_src)
        except ValueError:
            continue
        if canon in seen_scripts:
            continue
        ok, _ = policy.is_in_scope(canon, resolve_dns=False)
        if ok:
            seen_scripts.add(canon)
            scoped_scripts.append(canon)

    api_endpoints: List[str] = []
    seen_apis: Set[str] = set()
    for block in parser.inline_scripts:
        for ep in extract_js_endpoints(page_url, block, policy):
            if ep not in seen_apis:
                seen_apis.add(ep)
                api_endpoints.append(ep)
                param_names.update(extract_query_param_names(ep))

    scoped_forms: List[DiscoveredForm] = []
    seen_form_sigs: Set[Tuple[str, str, Tuple[str, ...]]] = set()
    for form in parser.forms:
        try:
            canon_action = normalize_url(form.action_url)
        except ValueError:
            continue
        sig = (form.method, canon_action, tuple(sorted(form.input_names)))
        if sig in seen_form_sigs:
            continue
        ok, _ = policy.is_in_scope(canon_action, resolve_dns=False)
        if ok:
            seen_form_sigs.add(sig)
            scoped_forms.append(
                DiscoveredForm(
                    action_url=canon_action,
                    method=form.method,
                    has_file_input=form.has_file_input,
                    has_password_input=form.has_password_input,
                    has_csrf_token=form.has_csrf_token,
                    input_names=form.input_names,
                )
            )
            param_names.update(form.input_names)

    return CrawlExtraction(
        links=scoped_links,
        forms=scoped_forms,
        api_endpoints=api_endpoints,
        script_urls=scoped_scripts,
        query_params=sorted(param_names),
    )
