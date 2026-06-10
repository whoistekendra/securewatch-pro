"""
Brute-Force Attack Detector
-----------------------------
Implements sliding-window counters for pattern-based thresholding.
Tracks event counts per (rule_id, group_key) pair within a
configurable rolling time window.
"""

import logging
import threading
from collections import defaultdict, deque
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)


class SlidingWindowCounter:
    """
    Thread-safe sliding window event counter.

    Uses a deque of UTC timestamps. Events older than window_seconds
    are lazily purged on each add or query operation.
    """

    def __init__(self, window_seconds: int):
        self._window  = timedelta(seconds=window_seconds)
        self._events: deque = deque()
        self._lock    = threading.Lock()

    def add(self, ts: Optional[datetime] = None) -> int:
        """Record one event and return the current window count."""
        ts = ts or datetime.now(timezone.utc)
        with self._lock:
            self._events.append(ts)
            self._purge(ts)
            return len(self._events)

    def count(self) -> int:
        now = datetime.now(timezone.utc)
        with self._lock:
            self._purge(now)
            return len(self._events)

    def _purge(self, reference: datetime) -> None:
        cutoff = reference - self._window
        while self._events and self._events[0] < cutoff:
            self._events.popleft()


class BruteForceDetector:
    """
    Evaluates log events against brute-force sliding-window rules.

    Maintains a nested dict:
        _counters[rule_id][group_key] → SlidingWindowCounter

    This allows independent threshold tracking per source IP (or
    any configured group_by field) per rule.
    """

    def __init__(self):
        # rule_id → group_key → SlidingWindowCounter
        self._counters: Dict[str, Dict[str, SlidingWindowCounter]] = \
            defaultdict(dict)
        self._lock = threading.Lock()

    def evaluate(self, rule: Dict[str, Any], event: Dict[str, Any]) -> bool:
        """
        Returns True if the event causes the rule's threshold to be
        met or exceeded within its sliding time window.
        """
        logic      = rule["detection"]
        threshold  = logic.get("threshold", 5)
        window_sec = logic.get("window_sec", 60)
        group_by   = logic.get("group_by", "source_ip")
        group_key  = event.get(group_by, "unknown")
        patterns   = logic.get("match_any", [])
        status_ok  = self._check_status(logic, event)
        ts         = event.get("timestamp", datetime.now(timezone.utc))

        if not status_ok:
            return False

        # Check if any pattern matches the event's searchable text
        if patterns and not self._pattern_match(patterns, event, logic):
            return False

        counter = self._get_counter(rule["rule_id"], group_key, window_sec)
        count   = counter.add(ts)

        if count >= threshold:
            logger.debug(
                "BruteForce [%s] count=%d >= threshold=%d for key='%s'.",
                rule["rule_id"], count, threshold, group_key
            )
            return True
        return False

    def _get_counter(
        self, rule_id: str, key: str, window_sec: int
    ) -> SlidingWindowCounter:
        with self._lock:
            if key not in self._counters[rule_id]:
                self._counters[rule_id][key] = SlidingWindowCounter(window_sec)
            return self._counters[rule_id][key]

    @staticmethod
    def _pattern_match(
        patterns: list, event: Dict[str, Any], logic: Dict[str, Any]
    ) -> bool:
        """Check if any pattern appears in the event's searchable text."""
        search_text = " ".join(filter(None, [
            event.get("raw", ""),
            event.get("message", ""),
            event.get("path", ""),
        ]))
        if logic.get("case_insensitive"):
            search_text = search_text.lower()
            patterns    = [p.lower() for p in patterns]
        return any(p in search_text for p in patterns)

    @staticmethod
    def _check_status(logic: Dict[str, Any], event: Dict[str, Any]) -> bool:
        """If the rule specifies HTTP status codes, enforce the filter."""
        codes = logic.get("status_codes")
        if codes:
            return event.get("status_code") in codes
        return True