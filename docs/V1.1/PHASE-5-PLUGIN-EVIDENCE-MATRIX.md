# Aegis AI V1.1 — PHASE 5 插件证据矩阵与四模式统一

> 基线：`ab05376`（PHASE 4）
> 目标：插件证据矩阵、结构化证据传递、四模式统一接入。

---

## 1. 实际修改 / 新增的文件

| 文件 | 变更 |
|---|---|
| `backend/app/scanners/plugin_base.py` | 插件基类新增 `captures_baseline` / `provides_indicator` 证据能力标志 |
| `backend/app/evidence/plugin_matrix.py` | **新增** 从已注册插件动态生成的证据能力矩阵（不会与代码漂移） |
| `backend/app/scanners/plugins/xxe.py` / `ssti.py` / `path_traversal.py` / `xss.py` | 设置 `provides_indicator=True`，`raw_data` 记录确定性 `indicator` |
| `backend/app/evidence/engine.py` | `record_from_finding` 生成结构化 evidence：`observation.outcome`/`redirect_chain`/`facts`/`limitations`、`evidence_level`（E1/E2）、`evidence_class=raw` |
| `backend/app/services/scan_engine.py` | 检测结果向 Agent 传递 `evidence_ids`（结构化证据传递） |
| `backend/tests/test_plugin_evidence_matrix.py` | **新增** 5 项单测 |

---

## 2. 插件证据矩阵

`plugin_evidence_profiles()` 遍历 `all_plugins()` 生成：`id / name / category / severity / active / min_mode / captures_baseline / provides_indicator`。

14 个插件全覆盖；其中 `xss/ssti/xxe/path-traversal` 标记 `provides_indicator=True`（确定性回显标记，供验证重放确认复用），`sql-injection/command-injection` 为签名/时间型检测，不设单一 indicator（如实）。

## 3. 结构化证据传递

- `record_from_finding` 现在把每条插件证据升级为与 `record_from_transaction` 一致的结构：`outcome` 分类、`evidence_level`（收到响应→E2，否则 E1）、`evidence_class=raw`、请求/响应哈希。
- `_detect` 返回的 finding 摘要新增 `evidence_ids`，analysis/verification/reviewer/report Agent 可据此引用证据。

## 4. 四模式统一接入

`available_plugins_for_mode(mode, authorized)`（既有）统一驱动四种模式：
- PASSIVE：仅被动插件（misconfiguration / exposed-services / known-cve）。
- BALANCED：+ SQLi/CMDi/XSS/SSTI/XXE/Path-Traversal/API 等。
- DEEP：+ SSRF/IDOR/File-Upload（不降级为指纹扫描，仍是主动检测）。
- RESEARCH：全部插件。
- 未授权时任何模式均不启用主动插件。

## 5. 测试结果

- 新增 `test_plugin_evidence_matrix.py`：5 项（14 插件覆盖、indicator 标志、profile 查询、四模式路由、结构化证据）。
- 后端全量回归：**105 passed**（原 100 + 新 5）。

## 6. 已知限制 / NOT VERIFIED

- `captures_baseline` 目前均未开启：基线响应尚未作为独立证据行落库（差异型误报分析依赖 AI 与响应比较）。后续如需增强，可对 sql-injection/command-injection 开启基线采集。
- 插件 `indicator` 仅覆盖具有确定性回显的 4 类；时间型/带外型漏洞仍依赖 signature/OOB 判定。
