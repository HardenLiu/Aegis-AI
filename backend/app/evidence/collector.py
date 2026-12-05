"""Evidence collectors for non-HTTP facts: DNS, TLS, and tool executions.

These are low-level primitives. Authorization and scope enforcement is the
responsibility of the caller (the scan engine checks ``asset_authorizations``
before dispatching probes) — collectors only record what they are asked to
probe, and record *absence* of a result as explicitly as a result.
"""
import logging
import socket
import ssl
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.core.config import settings
from app.evidence.engine import record_evidence
from app.models.enums import EvidenceClass, EvidenceKind

logger = logging.getLogger(__name__)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def collect_dns_evidence(
    db: Session,
    host: str,
    *,
    scan_task_id: int | None = None,
    asset_id: int | None = None,
    vulnerability_id: int | None = None,
) -> Any:
    """Resolve a host and record the resulting A/AAAA records as DNS evidence."""
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC)
    except socket.gaierror as exc:
        infos = []
        error = str(exc)
    else:
        error = ""
    records = sorted({info[4][0] for info in infos if info[4]})
    facts = [f"{host} 解析到 {len(records)} 个地址"] if records else [f"{host} 解析失败"]
    limitations = [] if not error else [f"DNS 解析错误: {error}"]
    return record_evidence(
        db,
        vulnerability_id=vulnerability_id,
        scan_task_id=scan_task_id,
        asset_id=asset_id,
        kind=EvidenceKind.DNS_EVIDENCE,
        source="collector",
        url="",
        parameter="",
        request_data={"host": host},
        response_data={"records": records, "error": error},
        raw_data={"host": host, "records": records},
        observation={"facts": facts, "limitations": limitations, "outcome": "resolved" if records else "resolution_failed"},
        evidence_level="E1",
        evidence_class=EvidenceClass.RAW,
    )


def collect_tls_evidence(
    db: Session,
    host: str,
    port: int = 443,
    *,
    timeout: float = 5.0,
    scan_task_id: int | None = None,
    asset_id: int | None = None,
    vulnerability_id: int | None = None,
) -> Any:
    """Fetch the TLS server certificate (best-effort, non-verifying) as evidence.

    Returns an Evidence row even on failure — an *absence* of TLS is itself a
    fact worth recording, and must not be conflated with a successful handshake.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    result: dict[str, Any] = {"available": False}
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                result = {
                    "available": True,
                    "subject": cert.get("subject"),
                    "issuer": cert.get("issuer"),
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                    "subject_alt_name": cert.get("subjectAltName"),
                    "serial_number": cert.get("serialNumber"),
                    "version": cert.get("version"),
                    "protocol": ssock.version(),
                    "cipher": ssock.cipher(),
                }
    except Exception as exc:  # noqa: BLE001
        result = {"available": False, "error": str(exc)}

    facts = [f"TLS 握手成功 protocol={result.get('protocol')}"] if result.get("available") else ["TLS 握手失败"]
    limitations = [] if result.get("available") else [f"TLS 采集失败: {result.get('error')}"]
    return record_evidence(
        db,
        vulnerability_id=vulnerability_id,
        scan_task_id=scan_task_id,
        asset_id=asset_id,
        kind=EvidenceKind.TLS_EVIDENCE,
        source="collector",
        url="",
        parameter="",
        request_data={"host": host, "port": port},
        response_data=result,
        raw_data={"host": host, "port": port, **result},
        observation={"facts": facts, "limitations": limitations, "outcome": "handshake_ok" if result.get("available") else "handshake_failed"},
        evidence_level="E1",
        evidence_class=EvidenceClass.RAW,
    )


def run_tool_with_evidence(
    db: Session,
    adapter: Any,
    args: dict[str, Any],
    *,
    config: dict[str, Any] | None = None,
    timeout: int = 300,
    scan_task_id: int | None = None,
    asset_id: int | None = None,
    vulnerability_id: int | None = None,
) -> tuple[Any, Any]:
    """Run a tool adapter and persist both a ToolExecution row and its evidence.

    The tool output is kept in ``ToolExecution.stdout/stderr`` (full) and in the
    evidence ``raw_data`` (capped, with an explicit truncation flag). The tool is
    only run through its adapter — if the binary is missing the adapter reports
    that failure instead of fabricating output.
    """
    from app.models.scan import ToolExecution

    result = adapter.run(args, config=config, timeout=timeout)

    cap = settings.EVIDENCE_MAX_BODY_CHARS
    stdout = result.stdout or ""
    stderr = result.stderr or ""
    texec = ToolExecution(
        scan_task_id=scan_task_id,
        tool_name=adapter.name,
        command=result.command,
        args=list(args.items()),
        status="completed" if result.success else "failed",
        exit_code=result.exit_code,
        stdout=stdout,
        stderr=stderr,
        started_at=utcnow(),
        finished_at=utcnow(),
        duration_ms=result.duration_ms,
    )
    db.add(texec)
    db.commit()
    db.refresh(texec)

    ev = record_evidence(
        db,
        vulnerability_id=vulnerability_id,
        scan_task_id=scan_task_id,
        asset_id=asset_id,
        kind=EvidenceKind.TOOL_OUTPUT,
        source=adapter.name,
        url="",
        parameter="",
        request_data={"args": dict(args), "command": result.command},
        response_data={"success": result.success, "exit_code": result.exit_code},
        raw_data={
            "stdout": stdout[:cap],
            "stdout_truncated": len(stdout) > cap,
            "stdout_length": len(stdout),
            "stderr": stderr[:cap],
            "stderr_truncated": len(stderr) > cap,
            "parsed": result.parsed,
            "error": result.error,
        },
        observation={
            "facts": [f"工具 {adapter.name} 执行 {'成功' if result.success else '失败'}（exit={result.exit_code}）"],
            "limitations": [] if result.success else [result.error],
            "outcome": "success" if result.success else "failed",
        },
        evidence_level="E1",
        evidence_class=EvidenceClass.RAW,
    )
    return texec, ev
