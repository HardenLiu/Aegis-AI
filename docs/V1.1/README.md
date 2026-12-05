# Aegis AI V1.1 — Evidence Intelligence & Verification Upgrade

V1.1 在 V1 主分支上渐进升级，主题：**证据完整度与真实性 + 验证升级**。

## 阶段文档索引

| 阶段 | 文档 | 提交 |
|---|---|---|
| 0 架构审查 | [PHASE-0-ARCHITECTURE-AUDIT.md](./PHASE-0-ARCHITECTURE-AUDIT.md) | `97b738c` |
| 1 证据数据层 | [PHASE-1-EVIDENCE-DATA-MODEL.md](./PHASE-1-EVIDENCE-DATA-MODEL.md) | `dc466ec` |
| 2 证据采集 | [PHASE-2-EVIDENCE-COLLECTOR.md](./PHASE-2-EVIDENCE-COLLECTOR.md) | `4975a9d` |
| 3 分析器与门控 | [PHASE-3-EVIDENCE-ANALYZER-GATE.md](./PHASE-3-EVIDENCE-ANALYZER-GATE.md) | `324e2ac` |
| 4 验证与独立复核 | [PHASE-4-VALIDATION-REVIEWER.md](./PHASE-4-VALIDATION-REVIEWER.md) | `ab05376` |
| 5 插件证据矩阵 | [PHASE-5-PLUGIN-EVIDENCE-MATRIX.md](./PHASE-5-PLUGIN-EVIDENCE-MATRIX.md) | `d503aa8` |
| 6 前端证据 UI | [PHASE-6-EVIDENCE-FRONTEND.md](./PHASE-6-EVIDENCE-FRONTEND.md) | `9fc5730` |
| 7 迁移与兼容 | [PHASE-7-MIGRATION-COMPAT.md](./PHASE-7-MIGRATION-COMPAT.md) | `13333c2` |
| 8 交付报告 | [DELIVERY-REPORT.md](./DELIVERY-REPORT.md) | 见最新提交 |

## 核心结论

- 证据采集、完整性哈希、等级/类别、结构化 observation、门控状态机、验证重放、独立复核、插件证据矩阵、前端证据中心与详情页均已落地并通过测试。
- 全程**不伪造扫描结果、不硬编码密钥**；无法实测的外部工具/生产 Postgres 迁移明确标记 NOT VERIFIED。
