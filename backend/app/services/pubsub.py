"""Thread-safe in-process pub/sub for real-time scan status.

For multi-process deployments this should be backed by Redis pub/sub; the
interface below keeps a single in-memory bus that is adequate for the
modular-monolith (single backend + worker) deployment.
"""
import asyncio
import json
import logging
import threading
from collections import defaultdict
from typing import Any, Callable

logger = logging.getLogger(__name__)

Subscriber = Callable[[str, dict[str, Any]], None]


class PubSub:
    def __init__(self) -> None:
        self._subs: dict[str, set[Subscriber]] = defaultdict(set)
        self._lock = threading.Lock()

    def subscribe(self, channel: str, callback: Subscriber) -> None:
        with self._lock:
            self._subs[channel].add(callback)

    def unsubscribe(self, channel: str, callback: Subscriber) -> None:
        with self._lock:
            self._subs[channel].discard(callback)

    def publish(self, channel: str, message: dict[str, Any]) -> None:
        with self._lock:
            subs = list(self._subs.get(channel, set()))
        for cb in subs:
            try:
                cb(channel, message)
            except Exception:  # noqa: BLE001
                logger.exception("pubsub callback failed")

    def publish_json(self, channel: str, obj: Any) -> None:
        self.publish(channel, {"type": "event", "data": obj})


pubsub = PubSub()
