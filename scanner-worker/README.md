# Scanner Worker

扫描任务由 Celery Worker 执行。Worker 进程会：

1. 从 Redis 拉取扫描任务。
2. 调用 `app.services.scan_engine.run_scan` 执行完整扫描流水线（发现 → 检测 → AI 分析 → 验证 → 报告）。
3. 将扫描结果、漏洞、证据写入数据库。
4. 通过进程内 Pub/Sub + WebSocket 向前端推送实时状态。

## 启动方式

```bash
cd backend
celery -A app.workers.celery_app:celery_app worker --loglevel=info --concurrency=2
```

在开发环境（未部署 Redis/Celery）中，后端会在进程内以线程方式执行扫描任务，行为等价。

## 外部扫描工具

Worker 容器未内置 subfinder/nuclei 等外部工具；扫描引擎内置了纯 Python 的发现与检测实现，因此无需外部工具即可运行。若要启用外部工具，可扩展 `deploy/Dockerfile.worker` 安装对应二进制，并在「工具配置」页面设置二进制路径。
