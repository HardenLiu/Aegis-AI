# Aegis AI V1.1 — PHASE 2 Evidence Collector

> 基线：`dc466ec`（PHASE 1）
> 目标：HTTP 请求/响应全量采集、工具执行记录、DNS/TLS 证据、超时/异常记录、关联机制。

---

## 1. 实际修改 / 新增的文件

| 文件 | 变更 |
|---|---|
| `backend/app/core/config.py` | 新增 `EVIDENCE_MAX_BODY_CHARS=1_000_000`（正文采集上限，超出显式标记截断） |
| `backend/app/scanners/http_client.py` | `HttpTransaction` 新增 `response_url/redirect_chain/outcome/content_type/encoding/content_length`；`to_evidence()` 全量采集（不再固定截断 10000），带 `body_truncated/body_length` 标记；`request()` 按结果分类 `outcome` |
| `backend/app/evidence/engine.py` | `record_from_transaction` 现在记录 `observation`（facts/limitations/outcome）并依据 outcome 赋 `evidence_level`（E1/E2） |
| `backend/app/evidence/collector.py` | **新增** `collect_dns_evidence` / `collect_tls_evidence` / `run_tool_with_evidence` |
| `backend/tests/test_evidence_collector.py` | **新增** 9 项单测 |

---

## 2. 采集能力

### 2.1 HTTP 全量采集
- 请求：method / url / headers / body（body 超限时 `body_truncated=true`）。
- 响应：status_code / headers / body（全量，超限显式截断并记录 `body_length`）/ content_type / encoding / content_length / 实际响应 URL。
- **outcome 分类**（任务书要求区分失败原因）：`response_received` / `redirect` / `parse_error` / `timeout` / `connection_error` / `request_error`。
- **重定向**：3xx 时记录 `redirect_chain`（status/url/location/followed）。当前扫描客户端 `follow_redirects=False`，因此记录的是“收到重定向、未跟随”这一事实，不伪造跟随后的响应。
- **响应解码失败**与传输失败分离（`parse_error` 保留已接收字节，`error` 记录原因）。

### 2.2 DNS 证据
`collect_dns_evidence(host)`：记录解析得到的 A/AAAA 记录，解析失败也落一条 `resolution_failed` 证据（“无结果”同样可审计）。

### 2.3 TLS 证据
`collect_tls_evidence(host, port)`：best-effort、不校验证书地抓取服务器证书（subject/issuer/notBefore/notAfter/SAN/serial/version/protocol/cipher），握手失败也落证据。

### 2.4 工具执行证据
`run_tool_with_evidence(adapter, args, ...)`：通过工具适配器真实执行，同时写入 `ToolExecution`（command/status/exit_code/stdout/stderr/duration）与 `evidence`（tool_output，stdout/stderr 超限显式标记 `stdout_truncated`）。工具缺失由适配器如实上报 `success=False`，不伪造输出。

> 说明：V1 现状中外部工具仅用于版本检测，未接入扫描流水线（扫描走内置 `discovery.py` + 14 插件）。本阶段提供的是**工具执行→证据落库的通用能力**，供后续接入外部工具扫描时直接复用；未声称工具已在扫描中实际运行。

---

## 3. 关联机制

- 每条证据仍关联 `vulnerability_id` / `scan_task_id` / `asset_id`（既有字段）。
- 证据→结论的 supporting/contradicting 关联由 PHASE 1 的 `evidence_relations` 表承载，将在 PHASE 3 Analyzer 填充。

---

## 4. 测试结果

- 新增 `test_evidence_collector.py`：9 项（全量采集、截断标记、重定向、连接失败分类、observation/level、DNS、TLS 失败、工具执行落库）。
- 后端全量回归：**85 passed**（原 76 + 新 9），无破坏。

---

## 5. 已知限制 / NOT VERIFIED

- TLS 证书采集为“不校验、best-effort”，不用于判定漏洞，仅作事实证据。
- `EVIDENCE_MAX_BODY_CHARS` 上限为安全阀；超过时截断并显式标记，不静默丢弃。
- 工具执行证据路径在沙箱未对接真实外部二进制（subfinder/nuclei 等），`run_tool_with_evidence` 以 stub 适配器单测验证。
