"""
Data Exfiltration Detector
----------------------------
Detects anomalous outbound data volumes using two strategies:
  1. Absolute threshold: total MB from one IP in a sliding window.
  2. Baseline deviation: N× above rolling historical average.
  3. Single-response threshold: one HTTP response larger than X MB.
"""

import logging
import threading
from collections import defaultdict, deque
from datetime import datetime, timezone, timedelta
from typing import Any, Dict

logger = logging.getLogger(__name__)


class BytesAccumulationTracker:
    """
    Tracks cumulative bytes sent per key (source IP) in a sliding window.
    Uses a deque of (timestamp, bytes) tuples for efficient purging.
    """

    def __init__(self, window_seconds: int):
        self._window = timedelta(seconds=window_seconds)
        self._store: Dict[str, deque] = defaultdict(deque)
        self._lock   = threading.Lock()

    def add_bytes(self, key: str, byte_count: int, ts: datetime) -> int:
        """Record bytes for key and return total within the window."""
        with self._lock:
            self._store[key].append((ts, byte_count))
            self._purge(key, ts)
            return sum(b for _, b in self._store[key])

    def get_total(self, key: str) -> int:
        now = datetime.now(timezone.utc)
        with self._lock:
            self._purge(key, now)
            return sum(b for _, b in self._store[key])

    def _purge(self, key: str, reference: datetime) -> None:
        cutoff = reference - self._window
        dq = self._store[key]
        while dq and dq[0][0] < cutoff:
            dq.popleft()


class BaselineTracker:
    """
    Maintains a rolling 24-hour average bytes/window for each key
    to support relative spike detection.
    """

    def __init__(self, baseline_window_hours: int = 24):
        self._baseline_window = timedelta(hours=baseline_window_hours)
        self._hourly: Dict[str, deque] = defaultdict(deque)
        self._lock   = threading.Lock()

    def record_hourly_total(self, key: str, total_bytes: int) -> None:
        """Record a new hourly byte total for the given key."""
        now = datetime.now(timezone.utc)
        with self._lock:
            self._hourly[key].append((now, total_bytes))
            self._purge(key, now)

    def get_average(self, key: str) -> float:
        """Return the rolling average bytes per window for this key."""
        now = datetime.now(timezone.utc)
        with self._lock:
            self._purge(key, now)
            data = list(self._hourly[key])
        if not data:
            return 0.0
        return sum(b for _, b in data) / len(data)

    def _purge(self, key: str, reference: datetime) -> None:
        cutoff = reference - self._baseline_window
        dq = self._hourly[key]
        while dq and dq[0][0] < cutoff:
            dq.popleft()


class ExfiltrationDetector:
    """
    Detects data exfiltration patterns from HTTP access log events.
    Combines absolute byte thresholds with baseline-relative detection.
    """

    def __init__(self):
        self._trackers: Dict[int, BytesAccumulationTracker] = {}
        self._baseline  = BaselineTracker()
        self._lock      = threading.Lock()

    def evaluate(self, rule: Dict[str, Any], event: Dict[str, Any]) -> bool:
        """
        Returns True if any configured exfiltration threshold is exceeded.
        """
        logic      = rule["detection"]
        det_type   = logic.get("type", "")
        source_ip  = event.get("source_ip", "unknown")
        bytes_sent = event.get("bytes_sent", 0)
        ts         = event.get("timestamp", datetime.now(timezone.utc))

        # ── Single large response detection ───────────────────
        if det_type == "single_response_bytes":
            threshold_bytes = logic.get("threshold_mb", 50) * 1024 * 1024
            if bytes_sent >= threshold_bytes:
                logger.info(
                    "ExfilDetector [single]: IP %s sent %.2f MB in one response.",
                    source_ip, bytes_sent / (1024 ** 2)
                )
                return True
            return False

        # ── Cumulative bytes in sliding window detection ───────
        if det_type == "bytes_accumulation":
            window_sec      = logic.get("window_sec", 300)
            threshold_bytes = logic.get("threshold_mb", 100) * 1024 * 1024
            use_baseline    = logic.get("use_baseline", False)
            multiplier      = logic.get("baseline_multiplier", 3.0)

            tracker = self._get_tracker(window_sec)
            total   = tracker.add_bytes(source_ip, bytes_sent, ts)

            # Record for baseline calculation
            self._baseline.record_hourly_total(source_ip, total)

            # Absolute threshold check
            if total >= threshold_bytes:
                logger.info(
                    "ExfilDetector [absolute]: IP %s accumulated "
                    "%.2f MB in %ds window (threshold: %.2f MB).",
                    source_ip,
                    total / (1024 ** 2),
                    window_sec,
                    threshold_bytes / (1024 ** 2)
                )
                return True

            # Baseline-relative spike check
            if use_baseline:
                baseline_avg = self._baseline.get_average(source_ip)
                if baseline_avg > 0 and total >= baseline_avg * multiplier:
                    logger.info(
                        "ExfilDetector [baseline]: IP %s is %.2fx "
                        "above baseline average.",
                        source_ip, total / baseline_avg
                    )
                    return True

        return False

    def _get_tracker(self, window_sec: int) -> BytesAccumulationTracker:
        """Return (or create) a tracker for the given window size."""
        with self._lock:
            if window_sec not in self._trackers:
                self._trackers[window_sec] = BytesAccumulationTracker(window_sec)
            return self._trackers[window_sec]