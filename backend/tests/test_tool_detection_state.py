"""Tool detection must never confuse "worker down" with "tool missing".

The reported bug: after a restart the UI showed every tool as not installed
even though the worker image ships them. Cause: an unreachable Celery worker
was written to the DB as ``installed=False``, permanently clobbering the real
state. These tests pin the three-way distinction.
"""
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app.api.v1.endpoints import tools as tools_api
from app.core.database import Base
from app.models.tool import ToolConfig


class _FakeResult:
    def __init__(self, payload):
        self._payload = payload

    def get(self, timeout=60):  # noqa: ARG002
        return self._payload


def _install_fake_task(monkeypatch, *, payload=None, exc=None):
    import importlib

    # ``app.workers.celery_app`` names both a module and the Celery instance
    # exported from it, so resolve the module explicitly instead of by dotted
    # attribute path.
    module = importlib.import_module("app.workers.celery_app")

    class _FakeTask:
        def apply_async(self, args, retry=False):  # noqa: ARG002
            if exc:
                raise exc
            return _FakeResult(payload)

    monkeypatch.setattr(module, "detect_tool_task", _FakeTask())


def _session():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


def _tool(session, name="httpx", installed=True, version="v1.13.0", state="installed"):
    cfg = ToolConfig(
        name=name, display_name=name, category="http", binary_path=name,
        version=version, installed=installed, enabled=True, default_args=[],
        extra_config={"detection": {"state": state, "source": "worker", "error": ""}},
        description="",
    )
    session.add(cfg)
    session.commit()
    return cfg


def test_unreachable_worker_is_reported_as_unavailable(monkeypatch):
    _install_fake_task(monkeypatch, exc=ConnectionError("redis refused"))

    result = tools_api._detect_in_worker("httpx")

    assert result["state"] == "unavailable"
    assert result["installed"] is False
    assert "Worker" in result["error"]


def test_unreachable_worker_does_not_overwrite_known_good_state(monkeypatch):
    """The regression that produced the stale "not installed" UI."""
    _install_fake_task(monkeypatch, exc=ConnectionError("redis refused"))
    session = _session()
    cfg = _tool(session, installed=True, version="v1.13.0")

    tools_api._apply_detection(cfg, tools_api._detect_in_worker("httpx"))
    session.commit()

    stored = session.scalar(select(ToolConfig).where(ToolConfig.name == "httpx"))
    assert stored.installed is True, "a worker outage must not clear a verified install"
    assert stored.version == "v1.13.0"
    assert stored.detection_state == "unavailable"


def test_worker_reported_missing_is_persisted(monkeypatch):
    _install_fake_task(monkeypatch, payload={"installed": False, "version": "", "error": "not found"})
    session = _session()
    cfg = _tool(session, installed=True, version="v1.13.0")

    tools_api._apply_detection(cfg, tools_api._detect_in_worker("httpx"))
    session.commit()

    stored = session.scalar(select(ToolConfig).where(ToolConfig.name == "httpx"))
    assert stored.installed is False
    assert stored.version == ""
    assert stored.detection_state == "missing"


def test_worker_reported_install_is_persisted(monkeypatch):
    _install_fake_task(monkeypatch, payload={"installed": True, "version": "v1.13.0"})
    session = _session()
    cfg = _tool(session, installed=False, version="", state="missing")

    tools_api._apply_detection(cfg, tools_api._detect_in_worker("httpx"))
    session.commit()

    stored = session.scalar(select(ToolConfig).where(ToolConfig.name == "httpx"))
    assert stored.installed is True
    assert stored.version == "v1.13.0"
    assert stored.detection_state == "installed"
