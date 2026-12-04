"""Thread-safe UI task dispatcher using SimpleQueue and main-thread polling.

Worker threads strictly enqueue callables into SimpleQueue and NEVER touch
Tcl/Tk objects or invoke root.after() directly.
"""

from __future__ import annotations

import queue
import threading
import tkinter as tk
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, TypeVar

T = TypeVar("T")


@dataclass(slots=True)
class _PendingRead:
    work: Callable[[], Any]
    on_success: Callable[[Any], None]
    on_error: Callable[[Exception], None] | None


class UiTaskRunner:
    """Coordinates exclusive background mutations and deduplicated read polls."""

    def __init__(
        self,
        root: tk.Misc,
        on_busy_change: Callable[[bool, str], None] | None = None,
        poll_interval_ms: int = 30,
    ) -> None:
        self._root = root
        self._on_busy_change = on_busy_change
        self._poll_interval_ms = max(15, int(poll_interval_ms))

        self._queue: queue.SimpleQueue[Callable[[], None]] = queue.SimpleQueue()
        self._closed = False
        self._busy = False
        self._busy_label = ""

        self._inflight_keys: set[str] = set()
        self._generations: dict[str, int] = {}
        self._pending_reruns: dict[str, _PendingRead] = {}
        self._poll_after_id: str | None = None

        self._schedule_next_poll()

    @property
    def is_busy(self) -> bool:
        return self._busy

    @property
    def is_closed(self) -> bool:
        return self._closed

    @property
    def busy_label(self) -> str:
        return self._busy_label

    def post_to_ui(self, callback: Callable[[], None]) -> None:
        """Thread-safe enqueue of a zero-arg UI callback."""
        if not self._closed:
            self._queue.put(callback)

    def make_log_callback(self, ui_sink: Callable[[str], None]) -> Callable[[str], None]:
        """Wrap a main-thread log sink so worker threads can stream lines safely."""

        def _emit(message: str) -> None:
            if not self._closed:
                text = str(message)
                self._queue.put(lambda: None if self._closed else ui_sink(text))

        return _emit

    def invalidate_reads(self, *keys: str) -> None:
        """Advance generation counters so in-flight reads discard stale snapshots."""
        targets = keys if keys else tuple(self._generations.keys())
        for key in targets:
            self._generations[key] = self._generations.get(key, 0) + 1

    def run_exclusive(
        self,
        label: str,
        work: Callable[[], T],
        on_success: Callable[[T], None],
        on_error: Callable[[Exception], None],
    ) -> bool:
        """Execute a mutating background operation under the global busy lock."""
        if self._closed or self._busy:
            return False

        self.invalidate_reads()
        self._busy = True
        self._busy_label = label
        if self._on_busy_change is not None:
            self._on_busy_change(True, label)

        def _worker() -> None:
            try:
                result = work()
            except Exception as exc:  # noqa: BLE001
                self.post_to_ui(lambda err=exc: self._finish_exclusive_error(err, on_error))
                return
            self.post_to_ui(lambda val=result: self._finish_exclusive_ok(val, on_success))

        thread = threading.Thread(target=_worker, name=f"ovpn-ui-mut-{label}", daemon=True)
        thread.start()
        return True

    def run_deduped(
        self,
        key: str,
        work: Callable[[], T],
        on_success: Callable[[T], None],
        on_error: Callable[[Exception], None] | None = None,
        *,
        rerun_if_inflight: bool = False,
    ) -> bool:
        """Run a keyed read task without concurrent overlap on the same key."""
        if self._closed:
            return False

        if key in self._inflight_keys:
            if rerun_if_inflight:
                self._generations[key] = self._generations.get(key, 0) + 1
                self._pending_reruns[key] = _PendingRead(
                    work=work,
                    on_success=on_success,
                    on_error=on_error,
                )
            return False

        gen = self._generations.get(key, 0) + 1
        self._generations[key] = gen
        self._inflight_keys.add(key)

        def _worker() -> None:
            try:
                result = work()
            except Exception as exc:  # noqa: BLE001
                self.post_to_ui(
                    lambda err=exc: self._finish_deduped(key, gen, None, err, on_success, on_error)
                )
                return
            self.post_to_ui(
                lambda val=result: self._finish_deduped(key, gen, val, None, on_success, on_error)
            )

        thread = threading.Thread(target=_worker, name=f"ovpn-ui-read-{key}", daemon=True)
        thread.start()
        return True

    def shutdown(self) -> None:
        """Engage shutdown barrier and stop scheduling main-thread polls."""
        self._closed = True
        self._pending_reruns.clear()
        if self._poll_after_id is not None:
            try:
                self._root.after_cancel(self._poll_after_id)
            except tk.TclError:
                pass
            self._poll_after_id = None
        while True:
            try:
                self._queue.get_nowait()
            except queue.Empty:
                break

    def _finish_exclusive_ok(self, result: T, on_success: Callable[[T], None]) -> None:
        if self._closed:
            return
        self._busy = False
        self._busy_label = ""
        if self._on_busy_change is not None:
            self._on_busy_change(False, "")
        on_success(result)

    def _finish_exclusive_error(self, exc: Exception, on_error: Callable[[Exception], None]) -> None:
        if self._closed:
            return
        self._busy = False
        self._busy_label = ""
        if self._on_busy_change is not None:
            self._on_busy_change(False, "")
        on_error(exc)

    def _finish_deduped(
        self,
        key: str,
        gen: int,
        result: Any,
        error: Exception | None,
        on_success: Callable[[Any], None],
        on_error: Callable[[Exception], None] | None,
    ) -> None:
        self._inflight_keys.discard(key)
        if self._closed:
            return

        is_current = self._generations.get(key, 0) == gen
        pending = self._pending_reruns.pop(key, None)

        if is_current and pending is None:
            if error is not None:
                if on_error is not None:
                    on_error(error)
            else:
                on_success(result)

        if pending is not None and not self._closed:
            self.run_deduped(
                key,
                pending.work,
                pending.on_success,
                pending.on_error,
                rerun_if_inflight=False,
            )

    def _schedule_next_poll(self) -> None:
        if self._closed:
            return
        try:
            self._poll_after_id = self._root.after(self._poll_interval_ms, self._drain_queue)
        except tk.TclError:
            self._closed = True
            self._poll_after_id = None

    def _drain_queue(self) -> None:
        self._poll_after_id = None
        if self._closed:
            return

        processed = 0
        while processed < 64 and not self._closed:
            try:
                callback = self._queue.get_nowait()
            except queue.Empty:
                break
            processed += 1
            callback()

        self._schedule_next_poll()
