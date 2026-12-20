from __future__ import annotations

import asyncio
import json
import queue
import threading
from typing import Any


class RealtimeHub:
    """Thread-safe bounded pub/sub hub for pushing live SSE metadata notifications."""

    def __init__(self, max_queue_size: int = 100) -> None:
        self._lock = threading.Lock()
        self._subscribers: set[queue.Queue[str]] = set()
        self._max_queue_size = max_queue_size

    def subscribe(self) -> queue.Queue[str]:
        subscriber: queue.Queue[str] = queue.Queue(maxsize=self._max_queue_size)
        with self._lock:
            self._subscribers.add(subscriber)
        return subscriber

    def unsubscribe(self, subscriber: queue.Queue[str]) -> None:
        with self._lock:
            self._subscribers.discard(subscriber)

    def publish(self, event_type: str, payload: dict[str, Any] | None = None) -> None:
        message = json.dumps({"type": event_type, "data": payload or {}})
        frame = f"data: {message}\n\n"
        with self._lock:
            subscribers = list(self._subscribers)
        for sub in subscribers:
            try:
                sub.put_nowait(frame)
            except queue.Full:
                # Drop oldest item so fast bursts never block ingestion or grow memory
                try:
                    sub.get_nowait()
                    sub.put_nowait(frame)
                except (queue.Empty, queue.Full):
                    pass

    async def stream(self, keepalive_seconds: float = 15.0):
        sub = self.subscribe()
        try:
            yield ": connected\n\n"
            while True:
                try:
                    frame = await asyncio.to_thread(sub.get, True, keepalive_seconds)
                    yield frame
                except queue.Empty:
                    yield ": keepalive\n\n"
        finally:
            self.unsubscribe(sub)


realtime_hub = RealtimeHub()
