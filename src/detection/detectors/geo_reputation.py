"""
GeoIP & Threat Reputation Detector
-------------------------------------
Performs per-event IP lookups against:
  1. MaxMind GeoLite2 local database (country-based geo-blocking).
  2. ThreatFeedManager in-memory blocklist (threat intel matching).
"""

import logging
from typing import Any, Dict, Optional, Set

from src.detection.intel.threat_feed import ThreatFeedManager
from src.utils.crypto import SecretsManager

logger = logging.getLogger(__name__)


class GeoReputationDetector:
    """
    Combines GeoIP country lookups with threat intelligence IP matching.

    MaxMind GeoLite2:
      - Requires a local GeoLite2-City.mmdb file.
      - Download: https://dev.maxmind.com/geoip/geolite2-free-geolocation-data
      - Path configured via GEOIP_DB_PATH environment variable.

    Gracefully degrades if the GeoIP database is unavailable
    (logs a warning, skips geo checks, still runs threat intel checks).
    """

    def __init__(
        self,
        threat_feed_manager: ThreatFeedManager,
        geoip_db_path:       Optional[str] = None,
    ):
        self._feed_manager = threat_feed_manager
        self._geoip_reader = None
        self._geoip_available = False

        if geoip_db_path:
            self._init_geoip(geoip_db_path)

    def _init_geoip(self, db_path: str) -> None:
        try:
            import geoip2.database
            self._geoip_reader    = geoip2.database.Reader(db_path)
            self._geoip_available = True
            logger.info("MaxMind GeoIP2 database loaded from %s.", db_path)
        except ImportError:
            logger.warning(
                "geoip2 package not installed. Install with: pip install geoip2. "
                "GeoIP country-blocking disabled."
            )
        except FileNotFoundError:
            logger.warning(
                "GeoIP2 database not found at '%s'. "
                "Download from https://dev.maxmind.com/geoip/. "
                "GeoIP country-blocking disabled.",
                db_path
            )
        except Exception as exc:  # pylint: disable=broad-except
            logger.error("GeoIP2 initialization failed: %s", exc)

    # ──────────────────────────────────────────────────────────
    # Evaluation
    # ──────────────────────────────────────────────────────────

    def evaluate_geoip(
        self, rule: Dict[str, Any], event: Dict[str, Any]
    ) -> bool:
        """
        Returns True if the event's source IP originates from a
        country listed in the rule's blocked_countries.
        """
        if not self._geoip_available:
            return False

        source_ip = event.get("source_ip", "")
        if not source_ip or source_ip in ("unknown", "localhost", "127.0.0.1"):
            return False

        blocked = set(rule["detection"].get("blocked_countries", []))
        if not blocked:
            return False

        country = self._lookup_country(source_ip)
        if country and country in blocked:
            logger.info(
                "GeoIP block: IP %s → country '%s' is on blocklist.",
                source_ip, country
            )
            return True
        return False

    def evaluate_threat_intel(
        self, rule: Dict[str, Any], event: Dict[str, Any]
    ) -> bool:
        """
        Returns True if the event's source IP appears in
        the threat intelligence blocklist.
        """
        source_ip = event.get("source_ip", "")
        if not source_ip or source_ip == "unknown":
            return False

        is_bad = self._feed_manager.is_malicious(source_ip)
        if is_bad:
            logger.info(
                "Threat Intel match: IP %s is in blocklist.",
                source_ip
            )
        return is_bad

    def _lookup_country(self, ip: str) -> Optional[str]:
        """Return ISO 3166-1 alpha-2 country code for the given IP."""
        try:
            response = self._geoip_reader.city(ip)
            return response.country.iso_code
        except Exception:  # pylint: disable=broad-except
            return None