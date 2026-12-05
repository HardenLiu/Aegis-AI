# Aegis AI V1.1 — PHASE 3 Evidence Analyzer 与 Evidence Gate

> 基线：`4975a9d`（PHASE 2）
> 目标：事实/推测分离、支持/反证/缺失证据、漏洞类型判定规则、状态机。

---

## 1. 实际修改 / 新增的文件

| 文件 | 变更 |
|---|---|
| `backend/app/models/vulnerability.py` | `Vulnerability` 新增 `evidence_status`（门控最终状态，默认 `unassessed`） |
| `backend/alembic/versions/c1d2e3f4a5b6_v11_evidence_status.py` | **新增** 增量迁移 |
| `backend/app/evidence/analyzer.py` | **新增** `classify_evidence`（supports/contradicts/neutral）+ `analyze_vulnerability`（facts/inferences/missing/all_probes_failed） |
| `backend/app/evidence/gate.py` | **新增** `compute_gate_status`（状态机）+ `gate_vulnerability`（落 `EvidenceReview`/`EvidenceRelation` + 更新 `evidence_status`） |
| `backend/app/services/scan_engine.py` | 扫描流水线在验证后新增 **Stage 4b evidence-gate**，对每个漏洞执行门控 |
| `backend/tests/test_evidence_gate.py` | **新增** 11 项单测 |

---

## 2. 事实 / 推测分离

- **事实（facts）**：来自每条证据 `observation.facts`（采集器记录）以及客观响应事实（`HTTP {status} @ url`）。
- **推测（inferences）**：漏洞的 `description`/`impact`（插件/AI 文本）与 `evidence_class=analysis` 的证据。
- 分析性证据**永远不能作为“支持”证据**（它只是推断），只有“判定为误报”的分析证据可作为反证。

## 3. 支持 / 反证 / 缺失

`classify_evidence` 规则（确定性、可审计）：

| 证据类型 | 判定 |
|---|---|
| raw 且 `outcome ∈ {response_received, redirect}` 且响应正文非空 | **supports** |
| raw 且 `outcome ∈ {timeout, connection_error, request_error, parse_error}` | neutral（探测失败，不能支撑） |
| analysis 且含误报标记（误报/false positive/not vulnerable/已修复） | **contradicts** |
| 其余 | neutral |

缺失证据按漏洞类别映射到所需证据种类（`REQUIRED_KINDS_BY_CATEGORY`），例如 injection 需 HTTP 交换、exposed-services 需 DNS/TLS。

## 4. 状态机

`compute_gate_status` 判定优先级：

```
无证据 → NOT_APPLICABLE
全部探测失败 → BLOCKED
有反证且无支持 → NOT_VULNERABLE
无支持 → INCONCLUSIVE
有支持且有反证 → INCONCLUSIVE
有支持无反证 + (已验证 or 置信度≥0.8) → CONFIRMED
有支持无反证 + 缺失证据 → LIKELY
有支持无反证 + 置信度≥0.5 → LIKELY
其余 → INCONCLUSIVE
```

门控结果写 `evidence_reviews`（决策/推理/支持/反证/缺失/建议），并把 `evidence_relations` 填充 supporting/contradicting，最后同步 `vulnerability.evidence_status`。

## 5. 流水线接入

`run_scan` 顺序：discovery → detection → ai-analysis → verification → **evidence-gate** → report。

## 6. 测试结果

- 新增 `test_evidence_gate.py`：11 项（状态机各分支、证据分类、分析提取、门控落库与关系写入、BLOCKED）。
- 后端全量回归：**96 passed**（原 85 + 新 11）。
- Alembic 三迁移链在 SQLite 上 `upgrade head` 通过（含 `evidence_status` 列）。

## 7. 已知限制 / NOT VERIFIED

- “支持/反证”为规则化分类，不做从原始字节重新推导漏洞（那是插件与 AI 的职责）；门控不会凭空“确认”漏洞。
- 门控决策依赖插件置信度与 `is_verified`；当验证为 `recheck=False`（默认流水线）时，多数结果落在 LIKELY/INCONCLUSIVE，属诚实反映证据强度。
- Postgres 迁移仍需生产环境 `alembic upgrade head` 复核。
