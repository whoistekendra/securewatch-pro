


"""
Threat Intelligence Feed Manager
----------------------------------
Downloads, parses, caches, and auto-refreshes external IP blocklists.
Provides O(1) IP reputation lookups via in-memory set.
"""

import re
import time
import logging
import ipaddress
import threading
import urllib.request
from typing import Dict, List, Set, Optional
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass
class FeedConfig:
    """Configuration for a single threat intelligence feed."""
    feed_id:        str
    name:           str
    url:            str
    format:         str          # "csv" | "plaintext"
    refresh_hours:  int = 6
    enabled:        bool = True


class ThreatFeedManager:
    """
    Manages multiple external threat intelligence feeds.

    Architecture:
      - Each feed is downloaded into a separate IP set.
      - A master union set is maintained for O(1) lookups.
      - Background threads refresh each feed on their own schedule.
      - All set mutations are protected by a single RW lock.
    """

    def __init__(self, feed_configs: List[Dict]):
        self._feeds: Dict[str, FeedConfig] = {}
        self._feed_ips: Dict[str, Set[str]] = {}
        self._master_set: Set[str] = set()
        self._lock = threading.RLock()
        self._stop = threading.Event()

        for cfg in feed_configs:
            if cfg.get("enabled", True):
                fc = FeedConfig(**{
                    k: v for k, v in cfg.items()
                    if k in FeedConfig.__dataclass_fields__
                })
                self._feeds[fc.feed_id]    = fc
                self._feed_ips[fc.feed_id] = set()

    # ──────────────────────────────────────────────────────────
    # Lifecycle
    # ──────────────────────────────────────────────────────────

    def start(self) -> None:
        """Initial load + start background refresh threads."""
        for feed_id in self._feeds:
            self._refresh_feed(feed_id)    # Synchronous first load
            self._schedule_refresh(feed_id)

        logger.info(
            "ThreatFeedManager initialized: %d feeds, %d total IPs.",
            len(self._feeds), len(self._master_set)
        )

    def stop(self) -> None:
        self._stop.set()

    # ──────────────────────────────────────────────────────────
    # Public API
    # ──────────────────────────────────────────────────────────

    def is_malicious(self, ip: str) -> bool:
        """Thread-safe O(1) lookup."""
        with self._lock:
            return ip in self._master_set

    def get_stats(self) -> Dict[str, int]:
        """Return per-feed IP counts for diagnostics."""
        with self._lock:
            return {fid: len(ips) for fid, ips in self._feed_ips.items()}

    # ──────────────────────────────────────────────────────────
    # Feed downloading & parsing
    # ──────────────────────────────────────────────────────────

    def _refresh_feed(self, feed_id: str) -> None:
        feed = self._feeds[feed_id]
        logger.info("Refreshing feed: %s (%s)", feed.name, feed.url)
        try:
            req = urllib.request.Request(
                feed.url,
                headers={"User-Agent": "SecureWatchPro/3.0 ThreatIntelCollector"}
            )
            with urllib.request.urlopen(req, timeout=20) as resp:
                content = resp.read().decode("utf-8", errors="ignore")

            ips = self._parse_ip_list(content)
            with self._lock:
                self._feed_ips[feed_id] = ips
                self._rebuild_master()

            logger.info(
                "Feed '%s' refreshed: %d IPs loaded.",
                feed.name, len(ips)
            )
        except Exception as exc:  # pylint: disable=broad-except
            logger.error("Failed to refresh feed '%s': %s", feed.name, exc)

    @staticmethod
    def _parse_ip_list(content: str) -> Set[str]:
        """Extract valid IPv4/IPv6 addresses from feed content."""
        result: Set[str] = set()
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith(("#", ";", "//")):
                continue
            # First token (handles CSV and space-delimited formats)
            candidate = re.split(r"[\s,;|]", line)[0].strip()
            # Strip trailing comments or tags
            candidate = candidate.split("#")[0].strip()
            try:
                ipaddress.ip_address(candidate)
                result.add(candidate)
            except ValueError:
                # Try CIDR block — expand small blocks only
                try:
                    network = ipaddress.ip_network(candidate, strict=False)
                    if network.num_addresses <= 256:
                        result.update(str(ip) for ip in network.hosts())
                except ValueError:
                    pass
        return result

    def _rebuild_master(self) -> None:
        """Recompute the master IP set (call with lock held)."""
        self._master_set = set().union(*self._feed_ips.values())

    # ──────────────────────────────────────────────────────────
    # Background refresh scheduler
    # ──────────────────────────────────────────────────────────

    def _schedule_refresh(self, feed_id: str) -> None:
        feed = self._feeds[feed_id]
        interval_sec = feed.refresh_hours * 3600

        def _loop():
            while not self._stop.wait(interval_sec):
                self._refresh_feed(feed_id)

        t = threading.Thread(
            target=_loop,
            name=f"intel-refresh-{feed_id}",
            daemon=True
        )
        t.start()