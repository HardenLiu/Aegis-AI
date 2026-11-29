import asyncio
import json

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.services.pubsub import pubsub

router = APIRouter()


@router.websocket("/ws/tasks/{task_id}")
async def ws_task(websocket: WebSocket, task_id: int):
    await websocket.accept()
    loop = asyncio.get_running_loop()

    def _on_event(channel: str, message: dict):
        asyncio.run_coroutine_threadsafe(websocket.send_text(json.dumps(message, ensure_ascii=False, default=str)), loop)

    pubsub.subscribe(f"task:{task_id}", _on_event)
    try:
        # Initial status snapshot
        await websocket.send_text(json.dumps({"event": "connected", "task_id": task_id}))
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text(json.dumps({"event": "pong"}))
    except WebSocketDisconnect:
        pass
    finally:
        pubsub.unsubscribe(f"task:{task_id}", _on_event)
