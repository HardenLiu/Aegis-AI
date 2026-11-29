# Aegis AI — AI 漏洞研究平台

Aegis AI 是一个 AI 驱动的自动化资产发现、主动漏洞检测、智能漏洞分析、证据验证和报告管理平台。

## 功能特性

- **资产发现**：域名/子域名枚举、DNS 解析、IP 与端口发现、HTTP 服务识别、Web 指纹、页面/目录/API 发现。
- **漏洞检测引擎**：可扩展的漏洞插件框架，内置 SQL 注入（错误/布尔/时间盲注）、OS 命令注入、XSS、SSTI、XXE、SSRF、路径穿越、IDOR、认证问题、安全配置、已知 CVE、暴露服务、API 安全等 14 个插件。
- **四种扫描模式**：PASSIVE / BALANCED / DEEP / RESEARCH，均检查目标授权与范围。
- **多 Agent 系统**：Orchestrator、Asset、Strategy、Analysis、Verification、Report 六个 Agent，通过结构化消息协作。
- **证据系统**：每个漏洞关联原始请求/响应、工具来源、检测时间与验证记录。
- **AI 模型调用**：OpenAI 兼容接口（支持 DeepSeek 等），模型可配置，不同 Agent 可用不同模型，记录 Token 统计与错误重试。
- **报告生成**：HTML / Markdown 格式，含风险概览与修复建议。
- **任务管理**：启动、暂停、恢复、取消，WebSocket 实时状态推送。
- **操作审计**：记录关键操作与执行过程。

## 技术栈

- 前端：Vue 3 + TypeScript + Vite + Element Plus + ECharts + Pinia + Vue Router
- 后端：Python 3.12 + FastAPI + SQLAlchemy 2 + Alembic + Pydantic
- 数据：PostgreSQL 17 + pgvector + Redis + Celery
- 部署：Docker Compose（Ubuntu 24.04 / Windows WSL2）

## 快速开始（Docker Compose）

```bash
cp .env.example .env
# 编辑 .env，至少修改 SECRET_KEY，并按需填写 OPENAI_API_KEY
docker compose up -d --build
```

启动后：

- 前端：http://localhost:8080
- 后端 API：http://localhost:8000
- API 文档：http://localhost:8000/api/docs
- 默认管理员：admin / admin123（请在首次登录后修改）

## 本地开发

后端：

```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
# 需要 PostgreSQL/Redis，或用 SQLite 快速验证：
DATABASE_URL=sqlite:///./dev.db uvicorn app.main:app --reload
```

前端：

```bash
cd frontend
npm install
npm run dev
```

## 测试

```bash
cd backend
pip install pytest pytest-asyncio
DATABASE_URL=sqlite:///./test.db python -m pytest tests/ -q
```

## 目录结构

```
aegis-ai/
  frontend/        Vue 3 前端
  backend/         FastAPI 后端
  scanner-worker/  Celery Scanner Worker
  deploy/          Dockerfile 与 Nginx 配置
  docs/            中文文档
  scripts/         辅助脚本
  tests/           测试
```

## 文档

- [部署手册](docs/部署手册.md)
- [用户手册](docs/用户手册.md)
- [API 文档](docs/API文档.md)
- [工具集成清单](docs/工具集成清单.md)
- [AI Agent 实现说明](docs/AI-Agent实现说明.md)

## 安全声明

本项目仅用于**已授权**的安全测试。使用前请确保拥有目标的明确书面授权。破坏数据、植入持久化程序、窃取真实用户数据**不作为**自动化验证方式。请遵守当地法律法规。

## License

仅供安全研究与授权测试使用。
