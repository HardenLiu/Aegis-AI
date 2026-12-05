# Aegis AI V1.1.1 — PHASE 2 真实外部工具联调

> 结论：httpx / nuclei / subfinder **VERIFIED**；其余工具 NOT VERIFIED（未实跑）。
> 环境：PostgreSQL 17 测试库 + 本地授权测试资产（127.0.0.1 HTTP 服务）。

## 1. 工具安装（真实下载，非 stub）

| 工具 | 版本 | 来源 | 校验 |
|---|---|---|---|
| httpx | v1.13.0 | GitHub release `projectdiscovery/httpx` linux_amd64 | `httpx -version` = Current Version: v1.13.0 |
| nuclei | v3.11.1 | GitHub release `projectdiscovery/nuclei` | Nuclei Engine Version: v3.11.1 |
| subfinder | v2.17.0 | GitHub release `projectdiscovery/subfinder` | Current Version: v2.17.0 |

存放于 `/opt/aegis/tools/`，经 `binary_path` 配置注入适配器，避免被 `/usr/local/bin/httpx`（Python httpx 客户端 CLI）遮蔽。`version_marker` 机制正确区分两者。

## 2. 完整链路验证（24/24 PASS）

真实执行：`工具执行 → 原始 stdout/stderr → 结构化 parse → ToolExecution 行 → Evidence 行 → 完整性哈希`。

关键断言（`scripts/validate_tools.py`）：

| 项 | 结果 |
|---|---|
| 工具二进制存在 + 版本检测 | 3/3 PASS |
| httpx 探测本地资产（title=「Aegis Test Target」/status 200/tech） | PASS |
| httpx ToolExecution 记录 exit_code=0、真实 stdout、command、duration_ms | PASS |
| httpx Evidence 落库 + parsed 含 title + 完整性哈希 | PASS |
| nuclei 本地模板命中（template-id=aegis-test-header-detect） | PASS |
| nuclei Evidence parsed 含 template_id | PASS |
| subfinder example.com 真实被动枚举（25523 行） | PASS |
| **失败执行也留真实记录**（nuclei 不存在模板 → exit=1 → status=failed → evidence outcome=failed + error） | PASS |
| ToolExecution / Evidence 行数一致（各 4 行） | PASS |

## 3. 逐项确认（任务要求）

- 真实 Exit Code：`ToolExecution.exit_code` ✅（0 / 1 分别记录）
- 真实 stdout/stderr：全量入 `ToolExecution.stdout/stderr` ✅
- 实际执行参数：`ToolExecution.command`（含 binary_path 与参数）✅
- 执行时间：`ToolExecution.duration_ms` ✅
- 工具版本：`detect_version` 真实返回版本 ✅
- 解析错误：`run_tool_with_evidence` 在 `success=False` 时把 error/stderr 写入 raw_data ✅
- 原始输出：stdout 全量存 `ToolExecution.stdout`，截断副本存 evidence `raw_data`（含 `stdout_truncated`/`stdout_length`）✅
- 关联 Task ID / Execution ID：`run_tool_with_evidence` 支持 `scan_task_id` 注入（本验证未绑定 task，链路接口在）✅

## 4. NOT VERIFIED（未实跑，如实声明）

- amass / dnsx / naabu / katana / whatweb / zap / greenbone：本阶段按任务优先级只实测 httpx/nuclei/subfinder，其余工具适配器代码在、但未下载/运行真实二进制。

## 5. 新增文件

- `scripts/validate_tools.py`：幂等的真实工具链路验证脚本。
