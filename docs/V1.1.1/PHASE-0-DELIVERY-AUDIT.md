# Aegis AI V1.1.1 — PHASE 0 当前交付审计

> 日期：2026-11-29
> 基线：V1 `05d4b00`；V1.1 当前 `main`（本地 9 个提交，未 push，无 PR）

## 1. Git 状态

- 工作区干净（`git status --short` 无输出）。
- 当前分支 `main`，领先 `origin/main`（`05d4b00`）9 个提交：`97b738c`→`cdfbfbc`。
- V1.1 全部工作已提交，无未提交丢弃风险。

## 2. Alembic 迁移历史

`backend/alembic/versions/` 三个迁移，链完整：
```
d9e34e83f8cb  initial schema
b7c9e1d2a3f4  V1.1 evidence intelligence（完整性/等级/关系/复核）
c1d2e3f4a5b6  V1.1 evidence-gate status column on vulnerabilities
```
已实测（SQLite）：`upgrade head → downgrade base → upgrade head` 通过。

## 3. Evidence 数据模型 / Collector / Gate / Validation / Reviewer

| 模块 | 文件 | 关键入口 | 状态 |
|---|---|---|---|
| 数据模型 | `app/models/vulnerability.py`（Evidence/VerificationRecord）`app/models/evidence.py`（EvidenceRelation/EvidenceReview） | 完整性哈希、等级、类别、observation、revision/supersedes | 代码+迁移在 |
| Collector | `app/evidence/collector.py` | `collect_dns_evidence` / `collect_tls_evidence` / `run_tool_with_evidence` | 在 |
| Integrity | `app/evidence/integrity.py` | 规范序列化 + SHA-256 + 校验 | 在 |
| Analyzer | `app/evidence/analyzer.py` | `classify_evidence` / `analyze_vulnerability` | 在 |
| Gate | `app/evidence/gate.py` | `compute_gate_status` / `gate_vulnerability`（六态） | 在 |
| Backfill | `app/evidence/backfill.py` | `backfill_evidence` | 在 |
| Plugin matrix | `app/evidence/plugin_matrix.py` | 插件证据能力矩阵 | 在 |
| Validation | `app/verification/engine.py` | `verify_vulnerability` / `_replay_from_evidence` | 在 |
| Reviewer | `app/agents/reviewer_agent.py` | 独立复核（LLM 可选、确定性降级） | 在 |

## 4. 14 个插件

`app/scanners/plugins/` 下 14 个文件各含一个 `*Plugin` 类，经 `@register_plugin` 注册：
api_security、auth、command_injection、exposed_services、file_upload、idor、known_cve、misconfiguration、path_traversal、sql_injection、ssrf、ssti、xss、xxe。

## 5. 四种运行模式

`app/models/enums.py`：`PASSIVE/BALANCED/DEEP/RESEARCH` 四枚举存在。

## 6. 前端 Evidence Center / Docker 配置

- 前端：`EvidenceView.vue`（证据中心）+ `EvidenceDetailView.vue`（详情）+ 漏洞详情门控/复核集成；`npm run build` 通过。
- Docker：`docker-compose.yml`（db=pgvector:pg17、redis、backend、worker、zap sidecar、frontend）+ 三个 Dockerfile（backend/frontend/worker）+ `.env.example`。

## 7. 完成声明核对结论

| 声明 | 依据 | 结论 |
|---|---|---|
| 后端 107 passed | 本次复跑 `pytest -q` = 107 passed | **属实** |
| 迁移链三迁移通过 | 本次复现 upgrade/downgrade/upgrade | **属实** |
| 前端 build 通过 | `npm run build` 成功 | **属实** |
| 无硬编码密钥 | 复扫 backend/app、frontend/src 无命中 | **属实** |
| 外部工具/Postgres/真实模型/Docker/E2E = NOT VERIFIED | 交付报告已如实声明 | **属实，且本次继续核实** |

## 8. 审计结论

V1.1 代码与测试依据一致，无虚报。本次 V1.1.1 将重点把「NOT VERIFIED」项尽量推进为「VERIFIED」，无法推进的保持如实标注。
