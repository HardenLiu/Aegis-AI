"""Celery app and scan task (used when Redis/Celery is available)."""
from celery import Celery

from app.core.config import settings

celery_app = Celery(
    "aegis",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
    include=["app.workers.celery_app"],
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,
    # Fail fast when Redis is down. The defaults retry the connection 20 times
    # with a one-second sleep, which turns a single "detect all tools" click
    # into a multi-minute hang while the API waits on `.get()`.
    broker_transport_options={
        "socket_connect_timeout": 3,
        "socket_timeout": 3,
        "retry_on_timeout": False,
        "max_retries": 1,
    },
    result_backend_transport_options={
        "socket_connect_timeout": 3,
        "socket_timeout": 3,
        "retry_policy": {"max_retries": 1},
    },
    redis_socket_connect_timeout=3,
    redis_socket_timeout=3,
)


@celery_app.task(bind=True, name="aegis.run_scan")
def run_scan_task(self, scan_task_id: int) -> dict:
    from app.services.scan_engine import run_scan

    return run_scan(scan_task_id)


@celery_app.task(bind=True, name="aegis.detect_tool")
def detect_tool_task(self, name: str, config: dict | None = None) -> dict:
    """Detect a scanner tool inside the worker environment.

    Scanner binaries are installed in the worker image, not the API image, so
    availability must be checked here (or in the ZAP sidecar) rather than in
    the web process.
    """
    from app.scanners.tools import get_adapter, load_tools

    load_tools()
    adapter_cls = get_adapter(name)
    if not adapter_cls:
        return {"name": name, "installed": False, "version": "", "error": "unknown adapter"}
    adapter = adapter_cls()
    installed, version = adapter.detect_version(config)
    warnings = adapter.environment_warnings(config) if installed else []
    return {"name": name, "installed": installed, "version": version, "warnings": warnings}
