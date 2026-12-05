# Aegis AI V1.1 — PHASE 0 架构审查报告

> 版本：V1.1 · 代号 Evidence Intelligence
> 基线 Commit：`05d4b00`（main）
> 审查方式：逐文件阅读源代码、数据模型、迁移脚本、测试与部署配置，未依赖 README/设计文档。
> 结论：证据采集、关联、验证、复核、门控五个环节均存在明显缺口，需在 V1 之上增量增强，不推倒重建。

---

## 1. 审查范围与结论摘要

| 项 | 结论 |
|---|---|
| 技术栈 | FastAPI + SQLAlchemy 2（Mapped/mapped_column）+ Alembic + Pydantic v2，前端 Vue3/TS/Vite/Element Plus/Pinia/Vue Router，部署 Docker Compose（Postgres 17 + pgvector / Redis / Celery / ZAP sidecar） |
| 证据存储 | 已有 `evidence` 表 + `evidence/engine.py`，但**无完整性哈希、无不可变版本、无证据等级、无关联表** |
| 漏洞验证 | 已有 `verification/engine.py`，但状态只有 confirmed/false_positive/unverified，**无 LIKELY/INCONCLUSIVE/BLOCKED**，复核重放只会 GET |
| 独立复核 | **不存在** Reviewer/Supervisor，6 个 Agent 中没有 reviewer |
| Evidence Gate | **不存在**，没有任何模块阻止“弱证据→CONFIRMED” |
| Confidence Engine | **不存在**，confidence 是插件单值浮点，无多维评估 |
| 报告 | 仅 HTML/Markdown，**不含请求/响应、证据 ID、反证、验证历史、完整性摘要**，无 JSON/PDF 导出 |
| 检测插件 | 14 个已注册，主动插件均采集 `tx.to_evidence()`（但正文被截断至 10000 字符），被动插件多数无证据 |
| 测试基线 | 后端 `67 passed`（当前），前端构建通过 |

---

## 2. 当前架构图（文本）

```text
┌─────────────── 前端 Vue3 (frontend/src/views/*) ───────────────┐
│  Login / Dashboard / Projects / Assets / NewScanTask /          │
│  ScanCenter / Vulnerabilities(+Detail) / Evidence / Agents /    │
│  Analysis / Reports / Tools / Models / Settings                 │
└───────────────────────────┬─────────────────────────────────────┘
                            │ REST /api/v1 + WebSocket (ws.py)
┌───────────────────────────▼─────────────────────────────────────┐
│ FastAPI 后端 (backend/app)                                       │
│  api/v1/endpoints/*  → services/* → models/*                     │
│  run_scan (services/scan_engine.py) 编排：                        │
│    discovery → detect(plugins) → agents → verification → report  │
└──────┬──────────────────────┬───────────────────────┬───────────┘
       │ in-process thread    │ Celery (worker)        │
       │ (task_manager)       │ scanner-worker         │
       ▼                      ▼                        ▼
  Postgres17/pgvector      Redis                    ZAP sidecar
```

关键结论：`run_scan` 是唯一的检测编排入口，四种模式（PASSIVE/BALANCED/DEEP/RESEARCH）都走同一条流水线（`MODULE_LEVEL` 只决定哪些插件被启用），因此**统一证据协议可在此单点落地**，无需为每种模式单独改造。

---

## 3. Agent 协作流程（现状）

`backend/app/agents/` 下 6 个 Agent，均由 `BaseAgent` 驱动（结构化消息 + 运行记录 + 重试）：

| Agent | 文件 | 职责 | 是否落地 |
|---|---|---|---|
| orchestrator | orchestrator.py | 按 `ctx["steps"]` 顺序分发 | 是 |
| asset-agent | asset_agent.py | 资产分类/攻击面 | 是 |
| strategy-agent | strategy_agent.py | 选插件 | 是 |
| analysis-agent | analysis_agent.py | 误报/风险分析 | 是 |
| verification-agent | verification_agent.py | 调 `verify_vulnerability` | 是 |
| report-agent | report_agent.py | 生成摘要 | 是 |

`run_scan._run_agents` 实际只派发 **analysis → verification → report** 三步（asset/strategy 未在扫描流水线中调用）。

**与证据闭环相关的缺陷：**
- Agent 输出是内存 dict，`analysis-agent` 的结论**没有写回 `ai_analyses` 表**（该表与 `AIAnalysis` 模型已存在但未被 Agent 使用）。
- Agent 之间传的是 `findings`（自然语言+置信度），**不传 Evidence ID**，下游无法引用原始证据。
- `verification-agent` 调 `verify_vulnerability(recheck=ctx["recheck"])`，但 `run_scan` 传入 `recheck=False`，即“仅依据已有证据复核，未重新发送请求”。
- 无 Reviewer Agent，发现者与分析者同一数据链，无独立复核输出。

---

## 4. 漏洞检测流程（现状）

`run_scan`（`services/scan_engine.py:65`）五阶段：

```
discovery(5%) → detection(40%) → ai-analysis(75%) → verification(92%) → report(96%)
```

- **detection**（`_detect`，line 207）：对每个 HTTP 目标，`available_plugins_for_mode(mode, authorized)` 选出插件，逐个 `plugin.run(target, ctx, http)`，`Finding` 直接 `Vulnerability(...)` 入库，再 `record_from_finding(...)` 写 evidence。
- **授权**：`auth_map[asset_id] == "authorized"` 才启用 `active=True` 的插件（`plugin_base.available_plugins_for_mode`），被动插件（`active=False`）总是启用。授权状态来自 `asset_authorizations` 表。
- **confidence**：由插件硬编码（如 SQLi 0.9、XXE 0.8、IDOR 0.55、SSRF OOB 0.3），无统一计算。

---

## 5. 证据采集流程（现状）

`HttpTransaction.to_evidence()`（`scanners/http_client.py:21`）产出：

```json
{"request": {"method","url","headers","body"}, "response": {"status_code","headers","body"}, "elapsed_ms", "error"}
```

`evidence/engine.py` 三入口：`record_evidence` / `record_from_transaction` / `record_from_finding`，写 `evidence` 表。

**关键缺口（对应任务书问题）**：

| 任务书要求 | 现状 |
|---|---|
| 保存实际请求（非计划请求） | ✅ `HttpTransaction` 记录实际发送；但 `request_body` 仅在 data/json 时设置，GET 查询参数不进入 request body（可接受） |
| 保存原始响应 | ⚠️ `response_body` 被 `[:10000]` 截断 |
| 区分“请求未发送/连接失败/404/重定向/解析失败” | ❌ 只有 `error` 字符串；`status_code is None` 与 404 无结构化区分；`follow_redirects=False` 且不记录重定向链 |
| 请求 URL/实际响应 URL/重定向链 | ❌ 未记录 `resp.url`、`resp.history`、最终落地 URL |
| 响应编码/Content-Type/长度 | ⚠️ Content-Type 在 response_headers 里但无独立字段；无编码、无长度 |
| TLS/DNS 环境证据 | ❌ 无采集 |
| 工具执行证据 | ⚠️ `ToolExecution` 表存在（`scan.py:56`），但 `_detect` 流程中外部工具适配器（subfinder/naabu 等）的产出只走 `ScanResult`，未统一写 `ToolExecution` 与 evidence |
| 完整性哈希 | ❌ 无 SHA-256 |
| 不可变/版本 | ❌ `record_evidence` 直接新增，无覆盖保护、无版本关联 |
| 事实/推测分离 | ❌ `description` 是自然语言，无结构化 facts/limitations |
| 证据等级 E0-E4 | ❌ 无 |

---

## 6. 数据库结构（现状）

Alembic 单一初始迁移 `d9e34e83f8cb`，共 23 张表：

`users, projects, project_members, assets, asset_authorizations, scan_policies, execution_plans, scan_tasks, tool_executions, scan_results, vulnerabilities, evidence, verification_records, ai_analyses, agent_runs, agent_messages, oob_events, reports, model_configs, tool_configs, knowledge_items, audit_logs, system_settings`

与证据闭环直接相关的三张表：

- **evidence**（`models/vulnerability.py:36`）：`vulnerability_id, scan_task_id, asset_id, kind, source, url, parameter, request_data(JSON), response_data(JSON), raw_data(JSON), captured_at(String)`。**无 hash / level / version / schema_version**。
- **verification_records**（`models/vulnerability.py:55`）：`vulnerability_id, verifier, verdict, confidence, method, notes, raw_data(JSON)`。**无 attempt_id / 请求证据关联 / 授权检查结果**。
- **vulnerabilities**（`models/vulnerability.py:9`）：`confidence(Float), status, is_verified, raw_data(JSON)` 等。**无 evidence_level / final_status / contradiction 字段**。

缺失逻辑实体（任务书候选）：`detection_attempts`、`evidence_relations`、`validation_runs`、`evidence_reviews`、`evidence_integrity_records` 均不存在。

> 注意：`evidence.captured_at` 是 `String(64)`，与 `TimestampMixin` 的 `created_at`（timezone DateTime）并存，属冗余字段，改造时保持向后兼容。

---

## 7. 报告生成流程（现状）

`report_service.generate_report`（`services/report_service.py:98`）→ `build_report_summary` 聚合 severity，`_render_html` / `_render_markdown` 输出。

**缺口**：无请求/响应、无证据 ID、无支持/反证、无验证历史、无完整性摘要；`format` 仅 html/markdown，无 JSON/PDF 导出（`ReportCreate.format` 也仅默认 html）。

---

## 8. 已有能力盘点表

| 功能 | 当前是否存在 | 实现完整度 | 是否需升级 | 处理方式 |
|---|---|---|---|---|
| 原始请求存储 | ✅ `HttpTransaction` + `evidence.request_data` | 部分（正文截断） | 是 | 增强 |
| 原始响应存储 | ✅ `evidence.response_data` | 部分（截断） | 是 | 增强 |
| 证据数据模型 | ✅ `evidence` 表 | 基础 | 是 | 扩展 |
| 证据关联 | ⚠️ 仅 `vulnerability_id/scan_task_id/asset_id` | 弱 | 是 | 增强 |
| 证据完整性校验 | ❌ 无 | 无 | 是 | 新增 |
| 漏洞验证机制 | ✅ `verification/engine.py` | 弱（仅 3 态） | 是 | 增强 |
| 独立复核 | ❌ 无 | 无 | 是 | 新增 |
| 可信度评估 | ❌ 无（单值） | 无 | 是 | 新增 |
| 漏洞报告 | ✅ HTML/Markdown | 弱 | 是 | 增强 |
| 证据展示页面 | ✅ `VulnerabilityDetailView`/`EvidenceView` | 基础（JSON dump） | 是 | 增强 |
| 审计记录 | ✅ `audit.py` | 可用 | 部分 | 复用 |

---

## 9. 存在的问题（按模块定位）

1. **evidence/engine.py**：无哈希、无版本、无等级；`captured_at` 手工 ISO 字符串与 ORM 时间戳割裂。
2. **scanners/http_client.py**：`to_evidence()` 截断正文；不记录重定向链、最终 URL、编码、TLS、DNS；错误未结构化分类。
3. **verification/engine.py**：状态集不完整；`recheck` 只 GET 不重放原方法/头/体；confidence 只增不减；无授权二次检查；无多轮 attempt 建模。
4. **services/scan_engine.py**：`_detect` 中 `Finding→Vulnerability` 直接入库，无 Detection Attempt 概念；`_run_agents` 不传 evidence id；`analysis-agent` 结论不落 `ai_analyses`。
5. **agents/**：无 reviewer；Agent 不引用证据；`analysis_agent`/`report_agent` 是纯内存结论。
6. **services/report_service.py**：报告缺证据正文、ID、反证、验证历史、完整性摘要。
7. **前端**：证据展示为 `JSON.stringify`，无高亮/搜索/格式化/时间线/脱敏/完整性/关联视图。

---

## 10. 重复实现风险

- `EvidenceKind`（`models/enums.py`）已有 `http_request/http_response/tool_output/oob/note`，与任务书证据类型（HTTP_EXCHANGE/DNS/TLS/…）概念重叠 → **统一到 `EvidenceKind` 扩展**，不新建第二套枚举。
- `AIAnalysis` / `AgentRun` / `AgentMessage` 已存在，但 analysis-agent 未写 `AIAnalysis` → **复用该表**，不新增“AI 分析证据”表。
- `ToolExecution` 已存在 → 工具执行证据统一落此表，不另建表。
- 不要让 `Finding`（dataclass）与 `Vulnerability`（ORM）再演化出第三套“finding”实体，保持 finding=一次检测结果、vulnerability=归档漏洞，二者在入库点合一。

---

## 11. 需要修改的文件（PHASE 1-8 映射）

| 阶段 | 文件 |
|---|---|
| P1 数据模型 | `models/vulnerability.py`（Evidence/VerificationRecord 扩展）、`models/enums.py`（新增状态/等级枚举）、新增 `models/evidence.py`（relations/integrity/review）、`alembic/versions/*` 新迁移 |
| P2 采集 | `scanners/http_client.py`、`evidence/engine.py`（哈希/版本/分类）、`services/scan_engine.py`（接入 Collector） |
| P3 分析/门控 | 新增 `evidence/analyzer.py`、`evidence/gate.py`，改 `services/scan_engine.py` |
| P4 验证/复核 | `verification/engine.py`、新增 `agents/reviewer_agent.py`、`agents/orchestrator.py` |
| P5 Agent/插件 | `agents/base.py`、`agents/analysis_agent.py`、14 个插件（分批）、`plugin_base.py` |
| P6 前端 | `views/VulnerabilityDetailView.vue`、`views/EvidenceView.vue`、`api/index.ts`、`router` |
| P7 报告 | `services/report_service.py`、`schemas/report.py`、`api/v1/endpoints/reports.py` |
| P8 回归/部署 | 全量测试、`docker-compose.yml`（如需）、文档 |

---

## 12. 需要新增的模块

- `backend/app/evidence/integrity.py` — SHA-256 计算与校验（稳定字节序列）。
- `backend/app/evidence/analyzer.py` — 事实/推测分离、支持/反证/缺失证据。
- `backend/app/evidence/gate.py` — 证据门控与状态机（CONFIRMED/LIKELY/INCONCLUSIVE/NOT_VULNERABLE/BLOCKED/NOT_APPLICABLE）。
- `backend/app/evidence/relations.py` — 证据关联（supporting/contradicting）。
- `backend/app/agents/reviewer_agent.py` — 独立复核 Agent。
- `backend/app/models/evidence.py` — `EvidenceRelation`、`EvidenceIntegrityRecord`、`EvidenceReview`（或复用现有表结构扩展）。
- 前端证据中心组件：请求/响应查看器、时间线、关联图、完整性展示。

---

## 13. 数据迁移风险

- `evidence` 表新增列需用**可空/默认值**以保证既有行兼容（`ALTER TABLE ... ADD COLUMN ... DEFAULT`）。
- `vulnerabilities` 新增 `evidence_level/final_status` 等字段需默认值，避免旧漏洞行破坏 `VulnerabilityOut`。
- 新增表（relations/integrity/review）通过 Alembic 增量迁移，不 `create_all` 覆盖。
- 现有测试用 SQLite 内存库 + `Base.metadata.create_all`（`conftest.py`），新增模型后 create_all 会自动建新表，测试无需 Postgres。
- 迁移脚本须同时提供 `downgrade()`，保证可回滚。

---

## 14. 兼容性风险

- **不破坏 V1**：现有 `ScanTaskCreate`、`VulnerabilityOut`、`/vulnerabilities/{id}/evidence`、`/verify` 等接口签名保持不变，仅新增字段/端点。
- `confidence`（float）保留，新增多维 `confidence_profile`（JSON）并列，避免前端/报告对旧字段的依赖断裂。
- `EvidenceKind` 旧值保留，新增值追加，不删除。
- 状态机：`Vulnerability.status` 现有 `open/confirmed/false_positive/fixed/accepted` 保留；新门控状态放独立字段 `final_status`，避免与业务状态冲突。
- 授权体系（`available_plugins_for_mode` + `authorization_status`）完全沿用，验证与门控都作为其下游，不绕过。

---

## 15. V1.1 实施路线

| 阶段 | 目标 | 关键交付 |
|---|---|---|
| PHASE 0（本阶段） | 架构审查 | 本报告 |
| PHASE 1 | 证据数据模型与存储 | Evidence 扩展 + 迁移 + Repository + SHA-256 + 单测 |
| PHASE 2 | Evidence Collector | HTTP 全量采集（重定向/编码/错误分类）+ 工具执行 + 关联 |
| PHASE 3 | Evidence Analyzer + Gate | 事实/推测分离 + 反证 + 漏洞类型规则 + 状态机 |
| PHASE 4 | Validation + Reviewer | 多轮验证 + 独立复核 + 授权检查 + 门控集成 |
| PHASE 5 | Agent + 14 插件升级 | 结构化证据传递 + 插件证据矩阵 + 四模式统一 |
| PHASE 6 | 前端 Evidence Center | 详情页 + 查看器 + 时间线 + 完整性 |
| PHASE 7 | 报告升级 | 证据引用 + 支持/反证 + 导出 |
| PHASE 8 | 回归与部署 | 全量测试 + 迁移 + Docker + E2E |

**每个阶段独立 Commit，先跑测试再提交，不虚报通过。**
