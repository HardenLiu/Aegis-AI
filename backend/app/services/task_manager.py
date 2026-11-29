"""Scan task lifecycle: create/start/pause/resume/cancel + dispatch."""
import logging
import threading
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import SessionLocal
from app.models.enums import TaskStatus
from app.models.scan import ScanTask
from app.services.pubsub import pubsub

logger = logging.getLogger(__name__)

_threads: dict[int, threading.Thread] = {}


def _run_in_thread(scan_task_id: int) -> None:
    from app.services.scan_engine import run_scan

    try:
        run_scan(scan_task_id)
    except Exception as exc:  # noqa: BLE001
        logger.exception("background scan %s crashed", scan_task_id)
        db = SessionLocal()
        try:
            task = db.get(ScanTask, scan_task_id)
            if task:
                task.status = TaskStatus.FAILED
                task.error_message = str(exc)
                db.commit()
        finally:
            db.close()


def dispatch(scan_task_id: int, use_celery: bool = False) -> None:
    """Start a scan task. Falls back to an in-process thread when Celery is unavailable."""
    if use_celery:
        try:
            from app.workers.celery_app import run_scan_task

            run_scan_task.delay(scan_task_id)
            return
        except Exception as exc:  # noqa: BLE001
            logger.warning("celery dispatch failed, falling back to thread: %s", exc)
    t = threading.Thread(target=_run_in_thread, args=(scan_task_id,), daemon=True)
    _threads[scan_task_id] = t
    t.start()


def create_task(db: Session, *, project_id: int, name: str, mode: str, policy_id: int | None,
                target_assets: list[int], created_by: int) -> ScanTask:
    task = ScanTask(
        project_id=project_id, name=name, mode=mode, policy_id=policy_id,
        target_assets=target_assets, status=TaskStatus.PENDING, created_by=created_by,
    )
    db.add(task)
    db.commit()
    db.refresh(task)
    return task


def start_task(db: Session, task_id: int) -> ScanTask:
    task = db.get(ScanTask, task_id)
    if not task:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在")
    if task.status not in (TaskStatus.PENDING, TaskStatus.QUEUED, TaskStatus.FAILED, TaskStatus.PAUSED):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="任务状态不允许启动")
    task.status = TaskStatus.QUEUED
    db.commit()
    db.refresh(task)
    dispatch(task.id)
    pubsub.publish(f"task:{task.id}", {"event": "queued", "task_id": task.id, "status": task.status})
    return task


def pause_task(db: Session, task_id: int) -> ScanTask:
    task = db.get(ScanTask, task_id)
    if not task:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在")
    if task.status != TaskStatus.RUNNING:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="仅运行中的任务可暂停")
    task.status = TaskStatus.PAUSED
    db.commit()
    db.refresh(task)
    pubsub.publish(f"task:{task.id}", {"event": "paused", "task_id": task.id, "status": task.status})
    return task


def resume_task(db: Session, task_id: int) -> ScanTask:
    task = db.get(ScanTask, task_id)
    if not task:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在")
    if task.status != TaskStatus.PAUSED:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="仅暂停中的任务可恢复")
    task.status = TaskStatus.RUNNING
    db.commit()
    db.refresh(task)
    pubsub.publish(f"task:{task.id}", {"event": "resumed", "task_id": task.id, "status": task.status})
    return task


def cancel_task(db: Session, task_id: int) -> ScanTask:
    task = db.get(ScanTask, task_id)
    if not task:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在")
    if task.status in (TaskStatus.COMPLETED, TaskStatus.CANCELLED):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="任务已结束")
    task.status = TaskStatus.CANCELLED
    db.commit()
    db.refresh(task)
    pubsub.publish(f"task:{task.id}", {"event": "cancelled", "task_id": task.id, "status": task.status})
    return task
