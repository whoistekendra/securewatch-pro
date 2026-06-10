"""
SSH Log Ingestion Reader
--------------------------
Establishes key-authenticated SSH sessions, tails multiple remote
log files concurrently, and streams lines to the processing pipeline.
Implements exponential back-off reconnection and strict host-key
verification for transport security.
"""

import time
import logging
import threading
from dataclasses import dataclass, field
from typing import List, Optional

import paramiko
from paramiko.ssh_exception import (
    AuthenticationException,
    NoValidConnectionsError,
    SSHException,
)

from .base_reader import BaseLogReader, LineCallback
from src.utils.crypto import SecretsManager

logger = logging.getLogger(__name__)


@dataclass
class SSHSourceConfig:
    """Typed, validated configuration for one SSH log source."""
    source_id:           str
    host:                str
    port:                int
    username:            str
    key_env:             str             # Env var holding private key path
    remote_paths:        List[str]       # One or more log file paths to tail
    log_format:          str
    poll_interval_sec:   int   = 5
    max_retries:         int   = 8
    retry_backoff_base:  float = 2.0
    connect_timeout_sec: int   = 15

    @property
    def key_path(self) -> str:
        """Resolve the SSH key path from environment at runtime."""
        return SecretsManager.get(self.key_env)


class SSHLogReader(BaseLogReader):
    """
    Resilient SSH log reader:
      - Authenticates using RSA/Ed25519 private keys only (no passwords).
      - Tails each configured remote log path in a dedicated sub-thread.
      - 'tail -F' handles log rotation transparently.
      - Exponential back-off reconnects on any connection failure.
      - Strict host-key verification via known_hosts.
    """

    def __init__(self, config: SSHSourceConfig, line_callback: LineCallback):
        super().__init__(config.source_id, line_callback)
        self.cfg      = config
        self._client: Optional[paramiko.SSHClient] = None
        self._tail_threads: List[threading.Thread] = []

    # ──────────────────────────────────────────────────────────
    # BaseLogReader._run implementation
    # ──────────────────────────────────────────────────────────

    def _run(self) -> None:
        """Outer retry loop — reconnects with exponential back-off."""
        attempt = 0
        while not self._stop_event.is_set():
            try:
                logger.info(
                    "[%s] Connecting to %s:%d (attempt %d/%d).",
                    self.source_id, self.cfg.host, self.cfg.port,
                    attempt + 1, self.cfg.max_retries
                )
                self._connect()
                attempt = 0               # Reset counter on success

                # Tail all configured log files concurrently
                self._start_tail_threads()

                # Block until stop or any tail thread dies
                while not self._stop_event.is_set():
                    dead = [t for t in self._tail_threads if not t.is_alive()]
                    if dead:
                        logger.warning(
                            "[%s] %d tail thread(s) died unexpectedly — reconnecting.",
                            self.source_id, len(dead)
                        )
                        break
                    time.sleep(1.0)

            except AuthenticationException:
                logger.critical(
                    "[%s] SSH key authentication failed (key: %s). "
                    "Verify authorized_keys on the remote host.",
                    self.source_id, self.cfg.key_env
                )
                break    # Fatal — never retry auth failures

            except (NoValidConnectionsError, ConnectionRefusedError, OSError) as exc:
                logger.error("[%s] Network error: %s", self.source_id, exc)

            except SSHException as exc:
                logger.error("[%s] SSH protocol error: %s", self.source_id, exc)

            except Exception as exc:  # pylint: disable=broad-except
                logger.exception("[%s] Unexpected error: %s", self.source_id, exc)

            finally:
                self._cleanup()

            if self._stop_event.is_set():
                break

            attempt += 1
            if attempt >= self.cfg.max_retries:
                logger.critical(
                    "[%s] Max retries (%d) exceeded. Reader halted.",
                    self.source_id, self.cfg.max_retries
                )
                break

            backoff = min(self.cfg.retry_backoff_base ** attempt, 300.0)
            logger.info(
                "[%s] Reconnecting in %.1fs…",
                self.source_id, backoff
            )
            self._stop_event.wait(backoff)

    # ──────────────────────────────────────────────────────────
    # SSH connection
    # ──────────────────────────────────────────────────────────

    def _connect(self) -> None:
        """Establish a strict, key-authenticated SSH connection."""
        self._client = paramiko.SSHClient()

        # Strict host-key checking — never auto-add unknown hosts
        self._client.set_missing_host_key_policy(paramiko.RejectPolicy())
        self._client.load_system_host_keys()

        private_key = self._load_private_key()
        self._client.connect(
            hostname=self.cfg.host,
            port=self.cfg.port,
            username=self.cfg.username,
            pkey=private_key,
            timeout=self.cfg.connect_timeout_sec,
            look_for_keys=False,
            allow_agent=False,
            banner_timeout=30,
        )
        logger.info(
            "[%s] SSH session established → %s@%s.",
            self.source_id, self.cfg.username, self.cfg.host
        )

    def _load_private_key(self) -> paramiko.PKey:
        """
        Attempt to load the private key, trying RSA then Ed25519.
        """
        path = self.cfg.key_path
        for key_cls in (paramiko.RSAKey, paramiko.Ed25519Key, paramiko.ECDSAKey):
            try:
                return key_cls.from_private_key_file(path)
            except paramiko.SSHException:
                continue
        raise paramiko.SSHException(
            f"Could not parse private key at {path}. "
            "Supported types: RSA, Ed25519, ECDSA."
        )

    # ──────────────────────────────────────────────────────────
    # Tail threads — one per remote log path
    # ──────────────────────────────────────────────────────────

    def _start_tail_threads(self) -> None:
        self._tail_threads.clear()
        for path in self.cfg.remote_paths:
            t = threading.Thread(
                target=self._tail_single_file,
                args=(path,),
                name=f"tail-{self.source_id}-{path.split('/')[-1]}",
                daemon=True,
            )
            t.start()
            self._tail_threads.append(t)
            logger.info("[%s] Tailing: %s", self.source_id, path)

    def _tail_single_file(self, remote_path: str) -> None:
        """
        Open a dedicated SSH channel and stream lines from one file.
        Uses 'tail -F -n 0' to start from end and follow rotation.
        """
        transport = self._client.get_transport()
        if transport is None:
            return

        channel = transport.open_session()
        channel.settimeout(60.0)
        channel.exec_command(f"tail -F -n 0 {remote_path}")

        buffer = b""
        try:
            while not self._stop_event.is_set():
                if channel.recv_ready():
                    chunk = channel.recv(8192)
                    if not chunk:
                        logger.warning(
                            "[%s] EOF on channel for %s.",
                            self.source_id, remote_path
                        )
                        break
                    buffer += chunk
                    while b"\n" in buffer:
                        line_bytes, buffer = buffer.split(b"\n", 1)
                        line = line_bytes.decode("utf-8", errors="replace").strip()
                        if line:
                            self._dispatch(self.cfg.log_format, line)
                elif channel.exit_status_ready():
                    break
                else:
                    time.sleep(0.02)
        finally:
            try:
                channel.close()
            except Exception:  # pylint: disable=broad-except
                pass

    def _cleanup(self) -> None:
        """Close all SSH resources gracefully."""
        try:
            if self._client:
                self._client.close()
                self._client = None
        except Exception:  # pylint: disable=broad-except
            pass