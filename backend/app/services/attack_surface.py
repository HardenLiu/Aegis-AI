"""Attack surface exploration & Endpoint Inventory (V1.2)."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import parse_qsl, urljoin, urlparse, urlunparse

import httpx
from bs4 import BeautifulSoup
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.attack_surface import Endpoint
from app.models.enums import EndpointStatus

_URL_PATH_RE = re.compile(r'["\'](/\S*?)["\']')
_JS_API_RE = re.compile(r'["\'](/(?:api|graphql|internal|v\d+)[/\w\-.]*)["\']', re.IGNORECASE)
_SENSITIVE_RE = re.compile(
    r'(password|passwd|secret|token|api[_-]?key|auth|authorization|cookie|session|jwt|credential)',
    re.IGNORECASE,
)

DEFAULT_WORDLIST = [
    "admin", "login", "api", "robots.txt", ".git/config", ".env", "config.php",
    "backup.zip", "server-status", "crossdomain.xml", "sitemap.xml", "graphql",
    "swagger.json", "openapi.json", "actuator", "metrics", "health",
]
API_PATHS = [
    "/api", "/api/v1", "/api/v2", "/graphql", "/swagger.json", "/openapi.json",
    "/actuator", "/metrics", "/health", "/status", "/.well-known/security.txt",
]


def normalize_url(url: str) -> str:
    u = urlparse(url)
    host = (u.hostname or "").lower()
    port = u.port
    scheme = (u.scheme or "http").lower()
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    netloc = host if not port else f"{host}:{port}"
    path = u.path or "/"
    if path != "/":
        path = path.rstrip("/")
    qs = sorted(parse_qsl(u.query, keep_blank_values=True))
    query = "&".join(f"{k}={v}" for k, v in qs)
    return urlunparse((scheme, netloc, path, "", query, ""))


def origin(url: str) -> str:
    u = urlparse(url)
    port = u.port
    scheme = (u.scheme or "http").lower()
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    netloc = (u.hostname or "").lower()
    if port:
        netloc = f"{netloc}:{port}"
    return urlunparse((scheme, netloc, "", "", "", ""))


def same_origin(a: str, b: str) -> bool:
    return origin(a) == origin(b)


def endpoint_dedup_key(method: str, url: str) -> str:
    # Dedup by method + scheme + host + path, ignoring query string (query params
    # are captured separately in Endpoint.params). `/api?id=1` and `/api?id=2`
    # are the same endpoint.
    u = urlparse(url)
    scheme = (u.scheme or "http").lower()
    host = (u.hostname or "").lower()
    port = u.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None
    netloc = host if not port else f"{host}:{port}"
    path = (u.path or "/").rstrip("/") or "/"
    return hashlib.sha1(f"{method.upper()} {scheme}://{netloc}{path}".encode("utf-8")).hexdigest()


@dataclass
class ExploreOptions:
    max_pages: int = 10
    max_depth: int = 1
    probe_directories: bool = False
    probe_api: bool = False
    parse_robots: bool = False
    parse_sitemap: bool = False
    timeout: float = 6.0


@dataclass
class DiscoveredEndpoint:
    url: str
    method: str = "GET"
    source: str = "crawl"
    params: list[dict[str, Any]] = field(default_factory=list)
    asset_id: int | None = None
    in_scope: bool = True
    auth_context: str = "anonymous"
    evidence: list[dict[str, Any]] = field(default_factory=list)


class AttackSurfaceExplorer:
    """Crawls pages, extracts links/forms/scripts and probes directories/API paths."""

    def __init__(self, options: ExploreOptions | None = None):
        self.options = options or ExploreOptions()
        self._client = httpx.Client(follow_redirects=False, timeout=self.options.timeout, verify=False,
                                    headers={"User-Agent": "Aegis-AI/1.2 AttackSurfaceExplorer"})
        self._seen_urls: set[str] = set()

    def close(self) -> None:
        self._client.close()

    # -- public --------------------------------------------------------------
    def explore(self, base_url: str) -> list[DiscoveredEndpoint]:
        base = normalize_url(base_url)
        out: list[DiscoveredEndpoint] = []
        self._crawl(base, base, depth=0, out=out)

        if self.options.parse_robots:
            out.extend(self._parse_robots(base))
        if self.options.parse_sitemap:
            out.extend(self._parse_sitemap(base))
        if self.options.probe_directories:
            out.extend(self._probe_paths(base, DEFAULT_WORDLIST, "directory-brute"))
        if self.options.probe_api:
            out.extend(self._probe_paths(base, API_PATHS, "api-probe"))
        return out

    # -- helpers -------------------------------------------------------------
    def _crawl(self, base: str, url: str, depth: int, out: list[DiscoveredEndpoint]) -> None:
        norm = normalize_url(url)
        if norm in self._seen_urls:
            return
        self._seen_urls.add(norm)
        if depth > self.options.max_depth or len(out) >= self.options.max_pages:
            return
        if not same_origin(norm, base):
            return

        resp = self._get(norm)
        if resp is None:
            return
        ctype = resp.headers.get("content-type", "")
        if "text/html" not in ctype and "application/xhtml" not in ctype:
            # record the endpoint itself, but don't try to parse non-HTML
            out.append(self._endpoint_from(resp, "http-service"))
            return

        out.append(self._endpoint_from(resp, "crawl"))
        soup = BeautifulSoup(resp.text, "html.parser")

        # links
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            if not href or href.startswith(("javascript:", "mailto:", "tel:", "#")):
                continue
            target = urljoin(norm, href)
            if same_origin(target, base):
                self._crawl(base, target, depth + 1, out)

        # forms -> endpoints with params + submits_to edges handled at graph layer
        for form in soup.find_all("form"):
            action = form.get("action") or ""
            method = (form.get("method") or "GET").upper()
            inputs = self._form_inputs(form)
            target = urljoin(norm, action) if action else norm
            if same_origin(target, base) and inputs:
                out.append(DiscoveredEndpoint(url=target, method=method, source="form",
                                              params=inputs, auth_context="anonymous"))

        # scripts -> inline JS API paths
        for script in soup.find_all("script"):
            src = script.get("src")
            if src:
                js_url = urljoin(norm, src)
                if same_origin(js_url, base):
                    out.append(DiscoveredEndpoint(url=js_url, method="GET", source="script"))
            if script.string:
                for path in self._js_api_paths(script.string):
                    out.append(DiscoveredEndpoint(url=urljoin(norm, path), method="GET", source="js-parse"))

    def _get(self, url: str) -> httpx.Response | None:
        try:
            return self._client.get(url)
        except Exception:
            return None

    def _endpoint_from(self, resp: httpx.Response, source: str) -> DiscoveredEndpoint:
        parsed = urlparse(str(resp.url))
        return DiscoveredEndpoint(
            url=str(resp.url),
            method="GET",
            source=source,
            params=[{"name": k, "location": "query", "example_value": v}
                    for k, v in parse_qsl(parsed.query, keep_blank_values=True)],
        )

    @staticmethod
    def _form_inputs(form: Any) -> list[dict[str, Any]]:
        out = []
        for inp in form.find_all(["input", "textarea", "select"]):
            name = inp.get("name")
            if not name:
                continue
            out.append({"name": name, "location": "form", "type": inp.get("type") or inp.name})
        return out

    @staticmethod
    def _js_api_paths(js: str) -> list[str]:
        paths: list[str] = []
        for m in _JS_API_RE.findall(js):
            p = m.split("?")[0]
            if p and p not in paths:
                paths.append(p)
        for m in _URL_PATH_RE.findall(js):
            p = m.split("?")[0]
            if p.startswith("/") and len(p) > 1 and not p.startswith(("//", "/*", "/**")) and p not in paths:
                if "/" in p[1:]:
                    paths.append(p)
        return paths

    def _parse_robots(self, base: str) -> list[DiscoveredEndpoint]:
        resp = self._get(base.rstrip("/") + "/robots.txt")
        if resp is None or resp.status_code != 200:
            return []
        out: list[DiscoveredEndpoint] = []
        for line in resp.text.splitlines():
            line = line.strip()
            if line.lower().startswith(("allow:", "disallow:")):
                path = line.split(":", 1)[1].strip()
                if path and not path.startswith("*"):
                    out.append(DiscoveredEndpoint(url=urljoin(base, path), method="GET", source="robots"))
        return out

    def _parse_sitemap(self, base: str) -> list[DiscoveredEndpoint]:
        resp = self._get(base.rstrip("/") + "/sitemap.xml")
        if resp is None or resp.status_code != 200:
            return []
        out: list[DiscoveredEndpoint] = []
        soup = BeautifulSoup(resp.text, "xml")
        for loc in soup.find_all("loc"):
            url = loc.get_text(strip=True)
            if url and same_origin(url, base):
                out.append(DiscoveredEndpoint(url=url, method="GET", source="sitemap"))
        return out

    def _probe_paths(self, base: str, paths: Iterable[str], source: str) -> list[DiscoveredEndpoint]:
        base_r = base.rstrip("/")
        out: list[DiscoveredEndpoint] = []
        for p in paths:
            url = base_r + (p if p.startswith("/") else "/" + p)
            resp = self._get(url)
            if resp is None:
                continue
            if resp.status_code in (200, 301, 302, 401, 403, 405, 500):
                out.append(DiscoveredEndpoint(
                    url=str(resp.url), method="GET", source=source,
                    evidence=[{"status_code": resp.status_code, "length": len(resp.content)}],
                ))
        return out


def persist_endpoints(
    db: Session,
    project_id: int,
    scan_task_id: int | None,
    asset_id: int | None,
    endpoints: list[DiscoveredEndpoint],
) -> list[Endpoint]:
    """Insert or update endpoints (dedup by project_id + dedup_key, keep history)."""
    rows: list[Endpoint] = []
    seen: set[int] = set()
    for ep in endpoints:
        dk = endpoint_dedup_key(ep.method, ep.url)
        existing = db.scalar(select(Endpoint).where(Endpoint.project_id == project_id, Endpoint.dedup_key == dk))
        if existing:
            # Preserve first_seen (created_at); updated_at auto-updates via onupdate.
            if ep.params:
                existing.params = ep.params
            if ep.asset_id is not None:
                existing.asset_id = ep.asset_id
            if existing.id not in seen:
                rows.append(existing)
                seen.add(existing.id)
            continue
        parsed = urlparse(ep.url)
        row = Endpoint(
            project_id=project_id, scan_task_id=scan_task_id, asset_id=ep.asset_id,
            method=ep.method.upper(), url=ep.url, path=parsed.path or "/", query=parsed.query,
            params=ep.params, source=ep.source, auth_context=ep.auth_context,
            in_scope=ep.in_scope, exploration_status=EndpointStatus.DISCOVERED,
            dedup_key=dk, evidence_ids=[],
        )
        db.add(row)
        db.flush()
        rows.append(row)
        seen.add(row.id)
    db.commit()
    return rows


def attack_surface_metrics(db: Session, project_id: int) -> dict[str, Any]:
    total = db.scalar(select(func.count()).select_from(Endpoint).where(Endpoint.project_id == project_id)) or 0
    # PostgreSQL's `json` type has no `<>` operator, so `params != []` would
    # raise "operator does not exist: json <> json". Use json_array_length,
    # which is portable across PostgreSQL and SQLite.
    has_params = func.json_array_length(Endpoint.params) > 0
    parameterized = db.scalar(select(func.count()).select_from(Endpoint).where(
        Endpoint.project_id == project_id, has_params)) or 0
    detected = db.scalar(select(func.count()).select_from(Endpoint).where(
        Endpoint.project_id == project_id, Endpoint.exploration_status == EndpointStatus.DETECTED)) or 0
    total_params = 0
    for row in db.scalars(select(Endpoint.params).where(Endpoint.project_id == project_id, has_params)).all():
        total_params += len(row or [])
    coverage = (parameterized / total) if total else 0.0
    return {
        "total_endpoints": total,
        "parameterized_endpoints": parameterized,
        "detected_endpoints": detected,
        "total_parameters": total_params,
        "coverage_ratio": round(coverage, 4),
        "unexplored_endpoints": max(0, total - detected),
    }
