"""PHASE 2 验证：真实外部工具（httpx/nuclei/subfinder）经适配器→证据落库全链路。

前置：
- 真实工具已下载到 /opt/aegis/tools/{httpx,nuclei,subfinder}（本脚本会检测）。
- DATABASE_URL 指向 PostgreSQL 17 测试库（已 upgrade head）。

用法：
    cd backend && DATABASE_URL="postgresql+psycopg2://aegis:aegis@127.0.0.1:5432/aegis" \
        PYTHONPATH=. python ../scripts/validate_tools.py
"""
import http.server
import os
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from sqlalchemy import text

from app.core.database import SessionLocal
from app.evidence.collector import run_tool_with_evidence
from app.models.scan import ToolExecution
from app.scanners.tools.httpx_tool import HttpxToolAdapter
from app.scanners.tools.nuclei import NucleiAdapter
from app.scanners.tools.subfinder import SubfinderAdapter

TOOLS_DIR = "/opt/aegis/tools"
NUCLEI_TEMPLATE = "/tmp/nuclei-test-template.yaml"

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    RESULTS.append((name, ok, detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = b"<!DOCTYPE html><html><head><title>Aegis Test Target</title></head><body><h1>Authorized Test Asset</h1><p>id=1</p></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _start_server() -> str:
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{srv.server_address[1]}/"


def _cleanup(db):
    db.execute(text("DELETE FROM evidence WHERE source IN ('httpx','nuclei','subfinder')"))
    db.execute(text("DELETE FROM tool_executions WHERE tool_name IN ('httpx','nuclei','subfinder')"))
    db.commit()


def main() -> int:
    db = SessionLocal()
    _cleanup(db)

    target = _start_server()
    tools = {
        "httpx": HttpxToolAdapter(),
        "nuclei": NucleiAdapter(),
        "subfinder": SubfinderAdapter(),
    }

    # 0. tools must exist on disk
    for name in tools:
        check(f"工具二进制存在 {name}", os.path.isfile(f"{TOOLS_DIR}/{name}"), f"{TOOLS_DIR}/{name}")

    # 1. version detection (real, must not be shadowed by Python httpx CLI)
    for name, adapter in tools.items():
        ok, ver = adapter.detect_version({"binary_path": f"{TOOLS_DIR}/{name}"})
        check(f"版本检测 {name}", ok and ver, ver)

    # 2. httpx full chain (success)
    texec, ev = run_tool_with_evidence(
        db, tools["httpx"], {"target": target}, config={"binary_path": f"{TOOLS_DIR}/httpx"},
        timeout=60, scan_task_id=None,
    )
    check("httpx ToolExecution 状态", texec.status == "completed", f"exit={texec.exit_code}")
    check("httpx stdout 真实输出", bool(texec.stdout) and "Aegis Test Target" in texec.stdout)
    check("httpx command 记录", "httpx" in texec.command and target in texec.command, texec.command)
    check("httpx exit_code 记录", texec.exit_code == 0)
    check("httpx duration 记录", texec.duration_ms is not None and texec.duration_ms >= 0)
    check("httpx evidence 落库", ev.id is not None and ev.kind == "tool_output")
    check("httpx evidence parsed 解析", any("Aegis Test Target" == str(p.get("title")) for p in ev.raw_data.get("parsed", [])) if isinstance(ev.raw_data, dict) else False)
    check("httpx evidence 完整性哈希", bool(ev.request_hash) and bool(ev.content_hash))

    # 3. nuclei full chain (success, local template)
    texec, ev = run_tool_with_evidence(
        db, tools["nuclei"], {"target": target},
        config={"binary_path": f"{TOOLS_DIR}/nuclei", "default_args": ["-t", NUCLEI_TEMPLATE]},
        timeout=120, scan_task_id=None,
    )
    check("nuclei ToolExecution 状态", texec.status == "completed", f"exit={texec.exit_code} stderr={texec.stderr[:120]}")
    check("nuclei stdout 真实命中", "aegis-test-header-detect" in texec.stdout)
    check("nuclei evidence parsed 含 template_id", any(str(p.get("template_id")) == "aegis-test-header-detect" for p in (ev.raw_data or {}).get("parsed", [])) if isinstance(ev.raw_data, dict) else False)

    # 4. subfinder full chain (real, passive — may return 0 results without API keys)
    texec, ev = run_tool_with_evidence(
        db, tools["subfinder"], {"domain": "example.com"},
        config={"binary_path": f"{TOOLS_DIR}/subfinder"}, timeout=120, scan_task_id=None,
    )
    check("subfinder ToolExecution 状态", texec.status == "completed", f"exit={texec.exit_code} stderr={texec.stderr[:120]}")
    check("subfinder 产生真实输出", bool(texec.stdout.strip()), f"结果 {len(texec.stdout.splitlines())} 行")

    # 5. failure must still leave a real record (nuclei with bad template path)
    texec, ev = run_tool_with_evidence(
        db, tools["nuclei"], {"target": target},
        config={"binary_path": f"{TOOLS_DIR}/nuclei", "default_args": ["-t", "/tmp/does-not-exist.yaml"]},
        timeout=120, scan_task_id=None,
    )
    check("失败执行留下记录", texec.status == "failed", f"exit={texec.exit_code}")
    check("失败 evidence outcome=failed", ev.observation.get("outcome") == "failed")
    check("失败 evidence 记录 error", bool((ev.raw_data or {}).get("error")) or bool(texec.stderr))

    # 6. DB row counts
    n_exec = db.scalar(text("SELECT count(*) FROM tool_executions WHERE tool_name IN ('httpx','nuclei','subfinder')"))
    n_ev = db.scalar(text("SELECT count(*) FROM evidence WHERE source IN ('httpx','nuclei','subfinder')"))
    check("ToolExecution 行数", n_exec == 4, f"{n_exec}（期望 4）")
    check("Evidence 行数", n_ev == 4, f"{n_ev}（期望 4）")

    _cleanup(db)
    db.close()

    failed = [r for r in RESULTS if not r[1]]
    print(f"\n=== 汇总: {len(RESULTS) - len(failed)}/{len(RESULTS)} PASS ===")
    for name, _, detail in failed:
        print(f"  FAIL: {name} {detail}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
