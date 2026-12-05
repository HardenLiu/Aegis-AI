# Aegis AI V1.1.1 — PHASE 5 插件证据能力验证

> 结论：14 插件证据能力全部核查；发现并修复 1 个 XXE 误报缺陷。全量测试 135 → 147 passed。

## 1. 验证矩阵（14 插件）

| 插件 | 类型 | provides_indicator | 证据形态 | 结论 |
|---|---|---|---|---|
| sql-injection | active/balanced | 否 | `evidence=[tx.to_evidence()]` | VERIFIED（错误型 SQLi 触发） |
| command-injection | active/balanced | 否 | 同上 | VERIFIED（时间型命令注入触发） |
| xss | active/balanced | **是**（payload） | 同上 + indicator | VERIFIED |
| ssti | active/balanced | **是**（"49"） | 同上 + indicator | VERIFIED |
| path-traversal | active/balanced | **是**（root:x:0:0） | 同上 + indicator | VERIFIED |
| xxe | active/balanced | **是**（文件内容） | 同上 + indicator | VERIFIED（修复后仅解析真实文件内容才报告） |
| ssrf | active/deep | 否 | 同上 + oob_token | 代码核查（需带外回调，未实测） |
| idor | active/deep | 否 | 双请求 evidence | 代码核查 |
| file-upload | active/deep | 否 | evidence | 代码核查 |
| authentication | active/balanced | 否 | evidence | 代码核查 |
| misconfiguration | passive | 否 | evidence | VERIFIED（缺安全头触发） |
| api-security | passive | 否 | evidence | VERIFIED（无伪造） |
| exposed-services | passive | 否 | raw_data（端口分类，无 HTTP 证据） | VERIFIED（不伪造 HTTP 证据） |
| known-cve | passive | 否 | evidence | VERIFIED（无伪造） |

## 2. 新增测试（tests/test_plugin_evidence_quality.py，12 项）

- indicator 契约快照（14 插件 provides_indicator 精确断言）。
- xss/ssti/path-traversal finding 实际写入 `raw_data["indicator"]`。
- active 插件 finding 携带结构化 request/response（method/url/status_code/body_length）。
- `record_from_finding` 将 finding.evidence 落库并产生完整性哈希（E2 级）。
- 被动插件结构化证据 + 对不匹配目标不伪造 finding。
- exposed-services 仅用 target.port 元数据，不伪造 HTTP 证据。

## 3. 发现并修复的缺陷（XXE 误报）

**位置**：`app/scanners/plugins/xxe.py`

**问题**：XXE 判定存在一条极宽松的兜底分支：
```python
if "xxe" in tx.response_body.lower() or "DOCTYPE" in tx.response_body:
    findings.append(self._make(tx, payload, "xxe"))
```
任何标准 HTML 错误页（含 `<!DOCTYPE HTML>`）都会命中 `"DOCTYPE"`，导致对仅支持 GET 的端点也误报 XXE（POST 返回 501 错误页即触发）。这属于「证据不充分却报告漏洞」的证据质量问题。

**修复**：删除该反射型兜底，仅保留「响应中出现真实解析出的文件内容」（`root:x:0:0` / `daemon:x:` / `bin:x:`）才报告 XXE。

## 4. 测试结果

- 新增 12 项插件证据测试：全通过。
- 全量后端：**147 passed**（原 135 + 新增 12）。
