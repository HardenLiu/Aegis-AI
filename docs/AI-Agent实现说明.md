# AI 多 Agent 实现说明

## 总体架构

多 Agent 系统基于「结构化消息 + 运行状态 + 失败重试」实现，每个 Agent 的执行都会写入 `agent_runs` 与 `agent_messages` 表，可在「Agent 监控」页追溯。

## Agent 清单

| Agent | 模块 | 职责 |
|-------|------|------|
| Orchestrator | `agents/orchestrator.py` | 任务分解、Agent 调度、状态管理、结果汇总、下一步规划 |
| Asset | `agents/asset_agent.py` | 资产发现、分类、关联、攻击面整理 |
| Strategy | `agents/strategy_agent.py` | 根据资产特征选择检测插件、生成检测计划 |
| Analysis | `agents/analysis_agent.py` | 漏洞分析、误报识别、风险判断、关联分析 |
| Verification | `agents/verification_agent.py` | 证据复核、置信度判断、验证归档 |
| Report | `agents/report_agent.py` | 报告摘要、技术细节、修复建议 |

## 通信机制

- 每个 Agent 通过 `send_message` 写入 `AgentMessage`（sender、recipient、message_type、content、text）。
- 消息类型包括 `start`、`done`、`retry`，记录执行生命周期。
- Orchestrator 通过 `steps` 配置按序调度子 Agent，并聚合各 Agent 的 `output_payload`。

## LLM 调用

- `app/services/llm.py` 提供 OpenAI 兼容的 `LLMClient`，支持 `complete`（文本）与 `complete_json`（结构化 JSON 输出），带指数退避重试与 Token 统计。
- 每个 Agent 通过 `model_key` 指定模型配置名；`resolve_model` 优先匹配同名配置，否则使用默认配置，再回退到环境变量。
- **未配置 API Key 时，Agent 自动降级为确定性规则逻辑**（例如 Analysis Agent 的误报/去重/风险评估），不阻塞扫描流水线。

## 与扫描引擎的协作

`scan_engine.run_scan` 在检测完成后调用 Orchestrator，依次调度 Analysis → Verification → Report 三个 Agent（存在发现时插入 Verification）。发现为空时仍执行 Analysis 与 Report，保证流水线完整。
