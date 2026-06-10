"""
Multi-Format Log Parser
------------------------
Normalizes raw log lines from all supported formats into a
unified, schema-consistent event dictionary for downstream
detection and storage.

Supported formats:
  - nginx_combined     (NGINX access log)
  - apache_combined    (Apache HTTPD access log)
  - syslog_auth        (Linux auth.log / /var/log/secure)
  - windows_event      (Windows Security Event Log — text export)
  - json_structured    (JSON-formatted structured logs)
  - syslog_generic     (Generic RFC 3164 syslog)
"""

import re
import json
import logging
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────────────
# Compiled Regex Patterns
# ──────────────────────────────────────────────────────────────────

# NGINX / Apache Combined Log Format
# 192.168.1.1 - frank [10/Oct/2023:13:55:36 -0700] "GET /index HTTP/1.1" 200 2326
_RE_HTTP_COMBINED = re.compile(
    r'(?P<source_ip>\S+)\s+'
    r'\S+\s+'
    r'(?P<auth_user>\S+)\s+'
    r'\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]{2,10})\s+'
    r'(?P<path>\S+)\s+'
    r'(?P<protocol>[^"]+)"\s+'
    r'(?P<status_code>\d{3})\s+'
    r'(?P<bytes_sent>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
)

# Syslog auth.log
# Jan 15 14:23:01 server01 sshd[12345]: Failed password for root from 10.0.0.5 port 22 ssh2
_RE_SYSLOG        = re.compile(
    r'(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
    r'(?P<hostname>\S+)\s+'
    r'(?P<process>\S+?)(?:\[(?P<pid>\d+)\])?:\s+'
    r'(?P<message>.+)'
)
_RE_SSH_FAILED    = re.compile(
    r'(?:Failed (?:password|publickey)|authentication failure)'
    r'.*?(?:for(?:\s+invalid user)?\s+(?P<user>\S+)\s+)?'
    r'from\s+(?P<source_ip>\S+)\s+port\s+(?P<port>\d+)'
)
_RE_SSH_ACCEPTED  = re.compile(
    r'Accepted (?:password|publickey) for (?P<user>\S+) '
    r'from (?P<source_ip>\S+) port (?P<port>\d+)'
)
_RE_SSH_INVALID   = re.compile(
    r'Invalid user (?P<user>\S+) from (?P<source_ip>\S+) port (?P<port>\d+)'
)

# Windows Event Log (text export, simplified)
# EventID: 4625 ... IpAddress: 10.0.0.5
_RE_WIN_EVENT_ID  = re.compile(r'EventID[:\s]+(?P<event_id>\d+)')
_RE_WIN_IP        = re.compile(r'(?:IpAddress|Source Address)[:\s]+(?P<ip>[\d.]+|::1|-)')
_RE_WIN_USER      = re.compile(r'Account Name[:\s]+(?P<user>\S+)')

# Timestamp formats
_TS_HTTP  = "%d/%b/%Y:%H:%M:%S %z"
_TS_YEAR  = datetime.now(timezone.utc).year     # Syslog omits year


class LogParser:
    """
    Stateless, thread-safe log parser.
    Returns normalized event dicts or None for unparseable lines.

    Every returned dict is guaranteed to contain:
        source_id   str
        log_format  str
        source_ip   str
        timestamp   datetime (UTC)
        event_type  str
        raw         str
    """

    def parse(
        self, source_id: str, log_format: str, raw: str
    ) -> Optional[Dict[str, Any]]:
        """
        Dispatch raw line to the appropriate format parser.

        Returns:
            Normalized event dict, or None if parsing fails.
        """
        raw = raw.strip()
        if not raw:
            return None

        parser_map = {
            "nginx_combined":   self._parse_http_combined,
            "apache_combined":  self._parse_http_combined,
            "syslog_auth":      self._parse_syslog_auth,
            "json_structured":  self._parse_json,
            "windows_event":    self._parse_windows_event,
            "syslog_generic":   self._parse_syslog_generic,
        }

        try:
            parser = parser_map.get(log_format, self._parse_fallback)
            event  = parser(source_id, raw)
            if event:
                event["log_format"] = log_format
                event["raw"]        = raw
            return event
        except Exception as exc:    # pylint: disable=broad-except
            logger.debug("Parse error [%s/%s]: %s", source_id, log_format, exc)
            return None

    # ──────────────────────────────────────────────────────────
    # Format parsers
    # ──────────────────────────────────────────────────────────

    def _parse_http_combined(
        self, source_id: str, raw: str
    ) -> Optional[Dict[str, Any]]:
        m = _RE_HTTP_COMBINED.match(raw)
        if not m:
            return None

        bytes_sent_str = m.group("bytes_sent")
        bytes_sent     = int(bytes_sent_str) if bytes_sent_str != "-" else 0

        try:
            ts = datetime.strptime(m.group("timestamp"), _TS_HTTP).astimezone(timezone.utc)
        except ValueError:
            ts = datetime.now(timezone.utc)

        return {
            "source_id":     source_id,
            "event_type":    "http_request",
            "source_ip":     m.group("source_ip"),
            "auth_user":     m.group("auth_user"),
            "timestamp":     ts,
            "method":        m.group("method"),
            "path":          m.group("path"),
            "protocol":      m.group("protocol"),
            "status_code":   int(m.group("status_code")),
            "bytes_sent":    bytes_sent,
            "bytes_sent_mb": round(bytes_sent / (1024 ** 2), 6),
            "referer":       m.group("referer") or "",
            "user_agent":    m.group("user_agent") or "",
        }

    def _parse_syslog_auth(
        self, source_id: str, raw: str
    ) -> Optional[Dict[str, Any]]:
        m = _RE_SYSLOG.match(raw)
        if not m:
            return None

        message = m.group("message")

        try:
            ts_str = f"{m.group('timestamp')} {_TS_YEAR}"
            ts     = datetime.strptime(ts_str, "%b %d %H:%M:%S %Y").replace(
                tzinfo=timezone.utc
            )
        except ValueError:
            ts = datetime.now(timezone.utc)

        base = {
            "source_id":   source_id,
            "event_type":  "syslog_generic",
            "source_ip":   "unknown",
            "timestamp":   ts,
            "hostname":    m.group("hostname"),
            "process":     m.group("process"),
            "pid":         m.group("pid") or "",
            "message":     message,
        }

        # Attempt SSH-specific enrichment
        for pat, ev_type in [
            (_RE_SSH_FAILED,   "ssh_auth_failure"),
            (_RE_SSH_INVALID,  "ssh_invalid_user"),
            (_RE_SSH_ACCEPTED, "ssh_auth_success"),
        ]:
            hit = pat.search(message)
            if hit:
                base.update({
                    "event_type": ev_type,
                    "source_ip":  hit.group("source_ip"),
                    "user":       hit.group("user") if "user" in hit.groupdict() else "unknown",
                    "port":       int(hit.group("port")) if "port" in hit.groupdict() else 0,
                })
                break

        return base

    def _parse_json(
        self, source_id: str, raw: str
    ) -> Optional[Dict[str, Any]]:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return self._parse_fallback(source_id, raw)

        ts_raw = (
            data.get("timestamp") or data.get("time") or
            data.get("@timestamp") or data.get("ts")
        )
        try:
            ts = datetime.fromisoformat(str(ts_raw)).astimezone(timezone.utc)
        except (ValueError, TypeError):
            ts = datetime.now(timezone.utc)

        return {
            "source_id":  source_id,
            "event_type": data.get("event_type", "structured_log"),
            "source_ip":  (
                data.get("source_ip") or data.get("client_ip") or
                data.get("remote_addr") or "unknown"
            ),
            "timestamp":  ts,
            "user":       data.get("user") or data.get("username") or "",
            "message":    data.get("message") or data.get("msg") or "",
            "data":       data,
        }

    def _parse_windows_event(
        self, source_id: str, raw: str
    ) -> Optional[Dict[str, Any]]:
        eid_m  = _RE_WIN_EVENT_ID.search(raw)
        ip_m   = _RE_WIN_IP.search(raw)
        user_m = _RE_WIN_USER.search(raw)

        event_id  = int(eid_m.group("event_id")) if eid_m else 0
        source_ip = ip_m.group("ip") if ip_m else "unknown"
        user      = user_m.group("user") if user_m else "unknown"

        ev_type_map = {
            4624: "win_logon_success",
            4625: "win_logon_failure",
            4648: "win_logon_explicit_creds",
            4720: "win_account_created",
            4726: "win_account_deleted",
        }

        return {
            "source_id":  source_id,
            "event_type": ev_type_map.get(event_id, f"win_event_{event_id}"),
            "source_ip":  source_ip if source_ip not in ("-", "::1") else "localhost",
            "timestamp":  datetime.now(timezone.utc),
            "event_id":   event_id,
            "user":       user,
            "message":    raw[:500],
        }

    def _parse_syslog_generic(
        self, source_id: str, raw: str
    ) -> Optional[Dict[str, Any]]:
        m = _RE_SYSLOG.match(raw)
        if not m:
            return self._parse_fallback(source_id, raw)
        return {
            "source_id":  source_id,
            "event_type": "syslog_generic",
            "source_ip":  "unknown",
            "timestamp":  datetime.now(timezone.utc),
            "hostname":   m.group("hostname"),
            "process":    m.group("process"),
            "message":    m.group("message"),
        }

    @staticmethod
    def _parse_fallback(source_id: str, raw: str) -> Dict[str, Any]:
        return {
            "source_id":  source_id,
            "event_type": "unknown",
            "source_ip":  "unknown",
            "timestamp":  datetime.now(timezone.utc),
            "message":    raw,
        }