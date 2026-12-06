# V1.3 PHASE 0 — 代码审计与基线确认

> 日期：2026-12-06

## 1. 关键阻塞发现（必须记录）

**V1.2 代码已丢失，远程仓库只有 V1.1.1。**

- 沙箱在任务之间重置，本地工作区（含 V1.2 的 7 个提交、31 个文件、+3173/−213 行）被清空。
- V1.2 按上一版指令「不 push、不创建 PR」，因此从未推送到 GitHub 远程。
- GitHub `HardenLiu/Aegis-AI` 远程 `main` 仍停留在 `ab430e9`（V1.1.1），不含任何 V1.2 提交。
- 已核实：V1.2 的核心模块在克隆出的基线中全部缺失（见第 3 节）。

**结论**：V1.3 要求的「保留 V1.1、V1.2 所有已实现业务能力」无法在现有远程上满足。V1.3 的 P0（Attack Surface Graph、Research Timeline）强依赖 V1.2 的 `endpoints`、`research_plans` 模型与 `attack_surface`、`research_planner`、`strategy_catalog` 服务，因此必须**先重建 V1.2 核心能力，再在其上实现 V1.3**。

**处置方式**：按 PHASE 0 要求「记录并修复阻塞问题」。本报告记录后，将先重建 V1.2（忠实还原已交付功能），再按 V1.3 的 8 个批次增量开发。所有重建内容与 V1.3 新功能同样经过真实测试，不虚报。

## 2. Git 状态

| 项 | 值 |
|---|---|
| 本地分支 | `main`（clone 自远程） |
| HEAD | `ab430e9` docs(v1.1.1): PHASE 9 final regression + delivery summary |
| 远程 | `origin/main` = `ab430e9`（V1.1.1，无 V1.2 提交） |
| 工作区 | 干净（clone 后未改动） |
| 分支状态 | `main...origin/main`（一致） |

## 3. V1.2 模块缺失清单（均已核实 MISSING）

- `backend/app/services/attack_surface.py`
- `backend/app/services/research_planner.py`
- `backend/app/services/finding_status.py`
- `backend/app/scanners/strategy_catalog.py`
- `backend/app/models/attack_surface.py`（Endpoint）
- `backend/app/models/research.py`（ResearchPlan）
- `backend/app/models/reproduction.py`（ReproductionPackage）
- `backend/app/reproduction/`（builder/sanitize/export）
- `backend/alembic/versions/f1a2b3c4d5e6_v12_deep_research.py`
- `backend/tests/test_v12_deep_research.py`
- V1.2 前端：`AttackSurfaceView.vue`、报告导出、复现包 UI
- `scan_engine.py` 的 V1.2 集成（当前仍为 336 行 V1.1 版本，无 `_research_loop`/`_explore_attack_surface`）

## 4. 基线验证结果（V1.1.1）

| 项 | 结果 |
|---|---|
| 后端测试 | `159 passed`（`PYTHONPATH=. python -m pytest tests -q`） |
| 前端构建 | `npm run build` 通过 |
| 数据库迁移 | head `c1d2e3f4a5b6`，upgrade 产生 26 表 |
| Python | 3.13.15 |
| 依赖 | `pip install -r requirements.txt pytest` 成功 |

## 5. 基线模块调用关系（V1.1.1 现状）

- `scan_engine.run_scan`：`_discover` → `_detect`（按 mode_level 过滤插件）→ `_run_agents`（Orchestrator 顺序分发）→ `_verify_findings` → `_gate_findings` → `_generate_report`。
- 无 Endpoint、无 ResearchPlanner、无 StrategyCatalog（V1.2 内容缺失）。
- 迁移链：`d9e34e83f8cb`(initial) → `b7c9e1d2a3f4`(V1.1 evidence) → `c1d2e3f4a5b6`(V1.1 evidence-gate head)。

## 6. 现有技术债 / 兼容性

- PostgreSQL 与 SQLite：迁移使用通用 SQL + JSON 字段（`JSON` 类型），SQLite 已验证；PostgreSQL 17 未实测（沙箱无 PG 服务）。
- 前端 `DashboardView`/`index` chunk > 500 kB（非阻塞）。
- 依赖版本告警：litellm 要求 pydantic>=2.11，当前 2.10.4（不影响现有测试，非 V1.3 阻塞项）。

## 7. V1.3 执行计划（含 V1.2 重建前置）

1. **重建 V1.2**：Endpoint/ResearchPlan/ReproductionPackage 模型 + 迁移、attack_surface/research_planner/finding_status 服务、strategy_catalog、reproduction、scan_engine 集成、report_service 5 段、API、测试、前端。
2. **V1.3 Batch 1**：Attack Surface Graph（nodes/edges 模型 + 迁移 + GraphService + API + 测试）。
3. **Batch 2**：Graph 前端可视化。
4. **Batch 3**：Research Timeline（events 模型 + 业务集成 + API + 测试）。
5. **Batch 4**：Timeline 前端。
6. **Batch 5**：Finding Merge/Split 历史。
7. **Batch 6**：Scope Manager。
8. **Batch 7**：多认证上下文扫描（接口先行）。
9. **Batch 8**：报告中心升级 + 完整 E2E + 回归 + 交付报告。
