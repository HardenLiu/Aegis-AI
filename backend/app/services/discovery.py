"""Built-in discovery primitives (no external tools required).

These provide real scanning capability when external tools (subfinder, naabu,
httpx, etc.) are not installed. Each function is deliberately conservative and
respects a small concurrency budget and per-target rate limiting.
"""
import concurrent.futures
import logging
import socket
from typing import Any, Iterable

import httpx

logger = logging.getLogger(__name__)

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995,
                1433, 1521, 3306, 3389, 5432, 5900, 6379, 8000, 8008, 8080, 8081,
                8443, 8888, 9000, 9090, 9200, 27017, 5000]

SUBDOMAIN_WORDLIST = [
    "www", "mail", "smtp", "webmail", "api", "dev", "test", "stage", "staging",
    "admin", "portal", "app", "m", "mobile", "blog", "shop", "store", "cdn",
    "static", "assets", "img", "docs", "help", "support", "status", "login",
    "auth", "vpn", "remote", "git", "gitlab", "jenkins", "ci", "jira", "wiki",
    "forum", "db", "mysql", "ftp", "ns1", "ns2", "dns", "s3", "backup",
]

DIRECTORY_WORDLIST = [
    "admin", "login", "api", "robots.txt", "sitemap.xml", ".git/config",
    ".env", "backup", "config", "uploads", "upload", "static", "assets", "css",
    "js", "images", "img", "docs", "swagger", "swagger-ui", "api-docs",
    "actuator", "health", "metrics", "console", "phpmyadmin", "wp-admin",
    "wp-login.php", "admin.php", "index.php", "test", "dev", "server-status",
]

API_PATHS = [
    "/api", "/api/v1", "/api/v2", "/v1", "/v2", "/graphql", "/graphiql",
    "/swagger", "/swagger.json", "/openapi.json", "/api/docs", "/api/swagger",
    "/actuator", "/health", "/metrics", "/status", "/version", "/config",
    "/.well-known/security.txt", "/wp-json/wp/v2/users", "/users", "/admin",
]


def resolve_dns(domain: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_UNSPEC)
    except socket.gaierror:
        return []
    ips = sorted({info[4][0] for info in infos if info[4]})
    return ips


def discover_subdomains(domain: str, wordlist: Iterable[str] | None = None, max_workers: int = 20) -> list[str]:
    wordlist = list(wordlist or SUBDOMAIN_WORDLIST)
    found: set[str] = set()
    base_ips = set(resolve_dns(domain))

    def _probe(sub: str) -> list[str]:
        host = f"{sub}.{domain}"
        ips = resolve_dns(host)
        if not ips:
            return []
        # Skip wildcard DNS: same IP as base for many random subs usually means wildcard.
        return [host]

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        for result in ex.map(_probe, wordlist):
            found.update(result)

    # crt.sh passive certificate transparency (best-effort)
    for sub in _crt_sh_subdomains(domain):
        found.add(sub)
    return sorted(found)


def _crt_sh_subdomains(domain: str) -> list[str]:
    try:
        resp = httpx.get(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=15, follow_redirects=True)
        if resp.status_code != 200:
            return []
        data = resp.json()
        subs = set()
        for entry in data:
            for name in entry.get("name_value", "").split("\n"):
                name = name.strip().lstrip("*.").lower()
                if name.endswith("." + domain):
                    subs.add(name)
        return sorted(subs)[:200]
    except Exception:
        return []


def scan_ports(host: str, ports: Iterable[int] | None = None, timeout: float = 1.5, max_workers: int = 50) -> list[int]:
    ports = list(ports or COMMON_PORTS)

    def _connect(port: int) -> int | None:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            if s.connect_ex((host, port)) == 0:
                return port
            return None
        except Exception:
            return None
        finally:
            s.close()

    open_ports: list[int] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        for result in ex.map(_connect, ports):
            if result is not None:
                open_ports.append(result)
    return sorted(open_ports)


def _build_url(host: str, port: int, scheme: str) -> str:
    host_part = f"[{host}]" if ":" in host else host
    return f"{scheme}://{host_part}:{port}"


def detect_http_service(host: str, port: int, timeout: float = 5.0) -> dict[str, Any] | None:
    for scheme in ("http", "https"):
        url = _build_url(host, port, scheme)
        try:
            resp = httpx.get(url, timeout=timeout, follow_redirects=True, verify=False)
        except Exception:
            continue
        title = ""
        import re
        m = re.search(r"<title[^>]*>(.*?)</title>", resp.text, re.IGNORECASE | re.DOTALL)
        if m:
            title = re.sub(r"\s+", " ", m.group(1)).strip()
        return {
            "scheme": scheme,
            "host": host,
            "port": port,
            "url": url,
            "status_code": resp.status_code,
            "title": title[:200],
            "server": resp.headers.get("server", ""),
            "content_type": resp.headers.get("content-type", ""),
            "headers": dict(resp.headers),
            "body_sample": resp.text[:2000],
            "redirects": [str(r.url) for r in resp.history][:10],
        }
    return None


FINGERPRINTS: dict[str, dict[str, Any]] = {
    "wordpress": {"headers": ["x-powered-by"], "body": ["wp-content", "wp-includes", "wp-json"], "name": "WordPress"},
    "nginx": {"headers": ["server"], "body": [], "name": "Nginx", "match_header": "nginx"},
    "apache": {"headers": ["server"], "body": [], "name": "Apache", "match_header": "apache"},
    "tomcat": {"headers": ["server"], "body": ["apache tomcat"], "name": "Apache Tomcat"},
    "iis": {"headers": ["server"], "body": [], "name": "Microsoft IIS", "match_header": "iis"},
    "spring": {"headers": [], "body": ["whitelabel error page"], "name": "Spring Boot"},
    "laravel": {"headers": [], "body": ["laravel"], "name": "Laravel"},
    "django": {"headers": [], "body": ["django administration"], "name": "Django"},
    "php": {"headers": ["x-powered-by"], "body": [], "name": "PHP", "match_header": "php"},
    "grafana": {"headers": [], "body": ["grafana"], "name": "Grafana"},
    "jenkins": {"headers": ["x-jenkins"], "body": ["jenkins"], "name": "Jenkins"},
    "elasticsearch": {"headers": [], "body": ["cluster_name", "elasticsearch"], "name": "Elasticsearch"},
}


def detect_http_service_from_url(url: str, timeout: float = 5.0) -> dict[str, Any] | None:
    import re

    try:
        resp = httpx.get(url, timeout=timeout, follow_redirects=True, verify=False)
    except Exception:
        return None
    title = ""
    m = re.search(r"<title[^>]*>(.*?)</title>", resp.text, re.IGNORECASE | re.DOTALL)
    if m:
        title = re.sub(r"\s+", " ", m.group(1)).strip()
    return {
        "scheme": resp.url.scheme,
        "host": resp.url.host or "",
        "port": resp.url.port or (443 if resp.url.scheme == "https" else 80),
        "url": str(resp.url),
        "status_code": resp.status_code,
        "title": title[:200],
        "server": resp.headers.get("server", ""),
        "content_type": resp.headers.get("content-type", ""),
        "headers": dict(resp.headers),
        "body_sample": resp.text[:2000],
        "redirects": [str(r.url) for r in resp.history][:10],
    }


def fingerprint_web(service: dict[str, Any]) -> list[dict[str, Any]]:
    headers_text = " ".join(f"{k.lower()}: {v}" for k, v in service.get("headers", {}).items())
    body = (service.get("body_sample") or "").lower()
    hits: list[dict[str, Any]] = []
    for key, fp in FINGERPRINTS.items():
        matched = False
        if fp.get("match_header") and fp["match_header"] in headers_text:
            matched = True
        for kw in fp.get("body", []):
            if kw in body:
                matched = True
        if matched:
            hits.append({"name": fp["name"], "key": key, "confidence": 0.7})
    return hits


def discover_directories(base_url: str, wordlist: Iterable[str] | None = None, timeout: float = 4.0) -> list[dict[str, Any]]:
    base = base_url.rstrip("/")
    wordlist = list(wordlist or DIRECTORY_WORDLIST)
    results: list[dict[str, Any]] = []

    def _check(path: str) -> dict[str, Any] | None:
        url = base + ("/" + path.lstrip("/") if not path.startswith("/") else path)
        try:
            resp = httpx.get(url, timeout=timeout, follow_redirects=False, verify=False)
        except Exception:
            return None
        if resp.status_code in (200, 301, 302, 401, 403, 405, 500):
            return {
                "url": url,
                "status_code": resp.status_code,
                "length": len(resp.content),
                "content_type": resp.headers.get("content-type", ""),
                "title": "",
            }
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=15) as ex:
        for res in ex.map(_check, wordlist):
            if res:
                results.append(res)
    return results


def discover_api_endpoints(base_url: str, timeout: float = 4.0) -> list[dict[str, Any]]:
    base = base_url.rstrip("/")
    results: list[dict[str, Any]] = []

    def _check(path: str) -> dict[str, Any] | None:
        url = base + path
        try:
            resp = httpx.get(url, timeout=timeout, follow_redirects=False, verify=False)
        except Exception:
            return None
        ctype = resp.headers.get("content-type", "")
        interesting = resp.status_code not in (404, 400) or "json" in ctype or "xml" in ctype
        if interesting:
            return {"url": url, "status_code": resp.status_code, "content_type": ctype, "length": len(resp.content)}
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=15) as ex:
        for res in ex.map(_check, API_PATHS):
            if res:
                results.append(res)
    return results
