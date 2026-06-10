"""
REST API Log Ingestion Reader
-------------------------------
Polls a JSON-based log streaming endpoint with:
  - Bearer / API-key authentication via environment variables.
  - Pagination cursor tracking for high-volume streams.
  - Automatic retry with exponential back-off on transient errors.
  - Connection pool reuse via a persistent requests.Session.
"""

import time
import logging
import threading
from typing import Any, Callable, Dict, List, Optional

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from .base_reader import BaseLogReader, LineCallback
from src.utils.crypto import SecretsManager

logger = logging.getLogger(__name__)

CONNECT_TIMEOUT_SEC = 10
READ_TIMEOUT_SEC    = 45
MAX_CONSECUTIVE_ERRORS = 10


class APILogReader(BaseLogReader):
    """
    Polls a REST log API at a configurable interval.
    Supports pagination via next_cursor tokens and handles
    rate-limiting (HTTP 429) with Retry-After header respect.
    """

    def __init__(
        self,
        source_id:      str,
        endpoint:       str,
        api_key_env:    str,
        log_format:     str,
        poll_interval:  int,
        line_callback:  LineCallback,
        auth_header:    str = "X-API-Key",
        page_size:      int = 500,
        max_retries:    int = 5,
    ):
        super().__init__(source_id, line_callback)
        self.endpoint      = endpoint
        self.log_format    = log_format
        self.poll_interval = poll_interval
        self.page_size     = page_size
        self._cursor: Optional[str] = None
        self._session      = self._build_session(
            SecretsManager.get(api_key_env), auth_header, max_retries
        )

    # ──────────────────────────────────────────────────────────
    # BaseLogReader._run implementation
    # ──────────────────────────────────────────────────────────

    def _run(self) -> None:
        consecutive_errors = 0
        while not self._stop_event.is_set():
            try:
                params: Dict[str, Any] = {"limit": self.page_size}
                if self._cursor:
                    params["cursor"] = self._cursor

                resp = self._session.get(
                    self.endpoint,
                    params=params,
                    timeout=(CONNECT_TIMEOUT_SEC, READ_TIMEOUT_SEC)
                )
                resp.raise_for_status()

                data         = resp.json()
                entries      = self._extract_entries(data)
                next_cursor  = data.get("next_cursor") if isinstance(data, dict) else None

                for entry in entries:
                    raw = entry if isinstance(entry, str) else entry.get("message", str(entry))
                    if raw:
                        self._dispatch(self.log_format, raw)

                if next_cursor:
                    self._cursor = next_cursor

                consecutive_errors = 0

            except requests.exceptions.HTTPError as exc:
                code = exc.response.status_code if exc.response else 0
                consecutive_errors += 1
                if code in (401, 403):
                    logger.critical(
                        "[%s] HTTP %d — authentication rejected. Halting.",
                        self.source_id, code
                    )
                    break
                if code == 429:
                    retry_after = int(exc.response.headers.get("Retry-After", 60))
                    logger.warning(
                        "[%s] Rate-limited (HTTP 429). Waiting %ds.",
                        self.source_id, retry_after
                    )
                    self._stop_event.wait(retry_after)
                    continue
                logger.error("[%s] HTTP error %s.", self.source_id, exc)
                self._backoff_wait(consecutive_errors)
                continue

            except (requests.exceptions.ConnectionError,
                    requests.exceptions.Timeout) as exc:
                consecutive_errors += 1
                logger.error("[%s] Network error: %s", self.source_id, exc)
                self._backoff_wait(consecutive_errors)
                continue

            except Exception as exc:  # pylint: disable=broad-except
                consecutive_errors += 1
                logger.exception("[%s] Unexpected error: %s", self.source_id, exc)
                self._backoff_wait(consecutive_errors)
                continue

            if consecutive_errors >= MAX_CONSECUTIVE_ERRORS:
                logger.critical(
                    "[%s] %d consecutive errors. Halting API reader.",
                    self.source_id, consecutive_errors
                )
                break

            self._stop_event.wait(self.poll_interval)

    # ──────────────────────────────────────────────────────────
    # Helpers
    # ──────────────────────────────────────────────────────────

    @staticmethod
    def _build_session(api_key: str, auth_header: str, max_retries: int) -> requests.Session:
        """Build a requests.Session with retry adapter and auth header."""
        session = requests.Session()
        session.headers.update({
            auth_header:  api_key,
            "User-Agent": "SecureWatchPro/3.0",
            "Accept":     "application/json",
        })
        retry = Retry(
            total=max_retries,
            backoff_factor=1.5,
            status_forcelist=[500, 502, 503, 504],
            allowed_methods=["GET"],
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retry, pool_connections=4, pool_maxsize=10)
        session.mount("https://", adapter)
        session.mount("http://",  adapter)
        return session

    @staticmethod
    def _extract_entries(data: Any) -> List[Any]:
        """Extract the entries list from various API response structures."""
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            for key in ("entries", "events", "logs", "data", "results"):
                if key in data and isinstance(data[key], list):
                    return data[key]
        return []

    def _backoff_wait(self, attempt: int) -> None:
        wait = min(2.0 ** attempt, 300.0)
        logger.info("[%s] Retrying in %.1fs…", self.source_id, wait)
        self._stop_event.wait(wait)