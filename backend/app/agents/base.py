"""Base agent infrastructure: structured messaging, run state, retry, LLM resolution."""
import json
import logging
from datetime import datetime, timezone
from typing import Any, Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.ai import AgentMessage, AgentRun, ModelConfig
from app.models.enums import AgentRunStatus
from app.services.llm import LLMClient, LLMError, extract_json

logger = logging.getLogger(__name__)

SessionFactory = Callable[[], Session]


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def resolve_model(db: Session, model_key: str | None = None) -> ModelConfig | None:
    stmt = select(ModelConfig).where(ModelConfig.enabled == True)  # noqa: E712
    if model_key:
        by_name = db.scalar(select(ModelConfig).where(ModelConfig.name == model_key, ModelConfig.enabled == True))  # noqa: E712
        if by_name:
            return by_name
    return db.scalar(stmt.where(ModelConfig.is_default == True)) or db.scalar(stmt)  # noqa: E712


def llm_from_model(mc: ModelConfig | None) -> LLMClient | None:
    # Agent calls must fail fast so a slow/unreachable model endpoint cannot
    # stall a scan for minutes (LLM_TIMEOUT_SECONDS x LLM_MAX_RETRIES). A single
    # 30s attempt is plenty for the JSON summaries these agents emit.
    if mc and mc.api_key:
        return LLMClient(base_url=mc.base_url, api_key=mc.api_key, model=mc.model_name,
                         timeout=30, max_retries=0)
    if settings.OPENAI_API_KEY:
        return LLMClient(timeout=30, max_retries=0)
    return None


class BaseAgent:
    name: str = "base"
    role: str = ""
    description: str = ""
    model_key: str | None = None
    max_attempts: int = 3

    def __init__(self, session_factory: SessionFactory):
        self.session_factory = session_factory

    # -- messaging ---------------------------------------------------------
    def send_message(self, db: Session, run_id: int, recipient: str, msg_type: str, content: dict[str, Any], text: str = "") -> AgentMessage:
        msg = AgentMessage(
            agent_run_id=run_id, sender=self.name, recipient=recipient,
            message_type=msg_type, content=content, text=text, meta={},
        )
        db.add(msg)
        db.commit()
        db.refresh(msg)
        return msg

    # -- LLM helper ----------------------------------------------------------
    def _llm(self, db: Session) -> LLMClient | None:
        mc = resolve_model(db, self.model_key)
        return llm_from_model(mc)

    def _ask_llm(self, db: Session, system: str, user: str) -> dict[str, Any] | None:
        llm = self._llm(db)
        if not llm:
            return None
        try:
            result = llm.complete_json([{"role": "system", "content": system}, {"role": "user", "content": user}], temperature=0.1)
            return result[0]
        except LLMError as exc:
            logger.warning("agent %s LLM error: %s", self.name, exc)
            return None

    # -- execution ----------------------------------------------------------
    def execute(self, ctx: dict[str, Any]) -> dict[str, Any]:
        db = self.session_factory()
        run = AgentRun(
            scan_task_id=ctx.get("scan_task_id"),
            agent_name=self.name,
            status=AgentRunStatus.RUNNING,
            input_payload=ctx,
            output_payload={},
            started_at=utcnow(),
            attempts=0,
        )
        db.add(run)
        db.commit()
        db.refresh(run)
        self.send_message(db, run.id, "orchestrator", "start", {"context_keys": list(ctx.keys())}, f"{self.name} 开始执行")

        last_error = ""
        for attempt in range(1, self.max_attempts + 1):
            run.attempts = attempt
            db.commit()
            try:
                output = self._run(db, ctx)
                run.status = AgentRunStatus.SUCCEEDED
                run.output_payload = output or {}
                run.finished_at = utcnow()
                db.commit()
                self.send_message(db, run.id, "orchestrator", "done", {"summary": self._summarize(output)}, f"{self.name} 执行完成")
                return output or {}
            except Exception as exc:  # noqa: BLE001
                last_error = str(exc)
                logger.exception("agent %s attempt %d failed: %s", self.name, attempt, exc)
                self.send_message(db, run.id, "orchestrator", "retry", {"attempt": attempt, "error": last_error})
        run.status = AgentRunStatus.FAILED
        run.error_message = last_error
        run.finished_at = utcnow()
        db.commit()
        db.close()
        raise RuntimeError(f"Agent {self.name} failed after {self.max_attempts} attempts: {last_error}")

    def _run(self, db: Session, ctx: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    def _summarize(self, output: dict[str, Any] | None) -> dict[str, Any]:
        if not output:
            return {}
        return {k: (len(v) if isinstance(v, (list, dict)) else v) for k, v in output.items()}

    # -- helpers ------------------------------------------------------------
    def _to_json(self, data: Any) -> str:
        return json.dumps(data, ensure_ascii=False, default=str)
