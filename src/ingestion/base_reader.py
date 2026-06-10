"""
Abstract Base Reader
---------------------
Defines the interface that all log ingestion readers must implement,
ensuring consistent lifecycle management across SSH and API sources.
"""

import abc
import logging
import threading
from typing import Callable, Optional

logger = logging.getLogger(__name__)

# Type alias for the log line callback
LineCallback = Callable[[str, str, str], None]
# signature: callback(source_id: str, log_format: str, raw_line: str) -> None


class BaseLogReader(abc.ABC):
    """
    Abstract base class for all log data source readers.
    Enforces a common start / stop / is_alive interface and
    provides shared thread management utilities.
    """

    def __init__(self, source_id: str, line_callback: LineCallback):
        self.source_id     = source_id
        self.line_callback = line_callback
        self._stop_event   = threading.Event()
        self._thread: Optional[threading.Thread] = None

    # ──────────────────────────────────────────────────────────
    # Abstract interface — subclasses must implement these
    # ──────────────────────────────────────────────────────────

    @abc.abstractmethod
    def _run(self) -> None:
        """Main reader loop — runs inside a daemon thread."""

    # ──────────────────────────────────────────────────────────
    # Lifecycle management
    # ──────────────────────────────────────────────────────────

    def start(self) -> None:
        """Spawn the reader thread."""
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run,
            name=f"reader-{self.source_id}",
            daemon=True
        )
        self._thread.start()
        logger.info("[%s] Reader thread started.", self.source_id)

    def stop(self, timeout: float = 5.0) -> None:
        """Signal the reader to stop and wait up to `timeout` seconds."""
        logger.info("[%s] Stop requested.", self.source_id)
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=timeout)

    def is_alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    # ──────────────────────────────────────────────────────────
    # Shared helper
    # ──────────────────────────────────────────────────────────

    def _dispatch(self, log_format: str, raw_line: str) -> None:
        """
        Deliver a log line to the processing pipeline via callback.
        Catches callback exceptions so they never kill the reader thread.
        """
        try:
            self.line_callback(self.source_id, log_format, raw_line)
        except Exception as exc:   # pylint: disable=broad-except
            logger.error(
                "[%s] Callback exception on line dispatch: %s",