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
    installed, version = adapter_cls().detect_version(config)
    return {"name": name, "installed": installed, "version": version}
