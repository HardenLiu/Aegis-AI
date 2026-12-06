"""Shared helpers for vulnerability detection plugins."""
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from app.scanners.http_client import HttpTransaction, ScanHttpClient

COMMON_PARAM_NAMES = ["id", "page", "q", "query", "search", "name", "user", "username", "email", "file", "path", "url", "redirect", "next", "id_number"]

_REDIRECT_CODES = {301, 302, 303, 307, 308}


def is_redirect(tx: HttpTransaction) -> bool:
    return tx.outcome == "redirect" or tx.status_code in _REDIRECT_CODES


def is_catch_all(tx: HttpTransaction, base_tx: HttpTransaction | None = None) -> bool:
    """True when a response must not be treated as a positive finding: it is a
    redirect, or its body is byte-identical to the baseline (a catch-all page
    served for every mutated/probed URL)."""
    if is_redirect(tx):
        return True
    if base_tx is not None and tx.response_body and tx.response_body == base_tx.response_body:
        return True
    return False


def extract_params(url: str) -> list[tuple[str, str]]:
    return parse_qsl(urlsplit(url).query, keep_blank_values=True)


def replace_param(url: str, param: str, value: str) -> str:
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    found = False
    new_pairs = []
    for k, v in pairs:
        if k == param:
            new_pairs.append((k, value))
            found = True
        else:
            new_pairs.append((k, v))
    if not found:
        new_pairs.append((param, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(new_pairs), parts.fragment))


def baseline_params(target_url: str) -> list[tuple[str, str]]:
    params = extract_params(target_url)
    if not params:
        # No query string: probe a conservative set of common parameter names.
        base = target_url.split("?")[0]
        return [(name, "1") for name in COMMON_PARAM_NAMES[:6]]
    return params


def _lower_body(tx: HttpTransaction) -> str:
    return (tx.response_body or "").lower()


SQL_ERROR_SIGNATURES = [
    "sql syntax", "mysql", "mysqli", "ora-", "oracle", "postgresql", "psycopg",
    "sqlite", "unclosed quotation mark", "microsoft ole db", "odbc", "syntax error",
    "sqlstate", "invalid query", "database error", "query failed", "warning: mysql",
    "you have an error in your sql",
]


def has_sql_error(body: str) -> bool:
    b = body.lower()
    return any(sig in b for sig in SQL_ERROR_SIGNATURES)


COMMAND_ERROR_SIGNATURES = [
    "command not found", "sh: ", "bash: ", "not recognized as an internal or external",
    "syntax error near unexpected token", "unknown command",
]


def has_command_error(body: str) -> bool:
    b = body.lower()
    return any(sig in b for sig in COMMAND_ERROR_SIGNATURES)
