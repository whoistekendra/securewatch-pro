"""
Centralized Structured Logging
--------------------------------
Configures colorized console output and rotating file logging
for all SecureWatch modules from a single initialization call.
"""

import os
import logging
import logging.handlers
from typing import Optional

import colorlog


def configure_logging(
    level:      str = "INFO",
    log_dir:    str = "logs",
    max_bytes:  int = 50 * 1024 * 1024,   # 50 MB per file
    backup_count: int = 14,               # 14 rotated files retained
) -> None:
    """
    Initialize root logger with:
      - Colorized, timestamped console output.
      - Rotating file handler (one per day, 14 days retention).
      - Separate error-only file for rapid triage.

    Call once at application startup before importing any module
    that performs logging.
    """
    os.makedirs(log_dir, exist_ok=True)

    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))

    # ── Console Handler (colorized) ──────────────────────────────
    console = colorlog.StreamHandler()
    console.setFormatter(colorlog.ColoredFormatter(
        fmt=(
            "%(log_color)s%(asctime)s"
            " [%(levelname)-8s]"
            " %(name)-30s"
            " %(message)s%(reset)s"
        ),
        datefmt="%Y-%m-%d %H:%M:%S",
        log_colors={
            "DEBUG":    "cyan",
            "INFO":     "green",
            "WARNING":  "yellow",
            "ERROR":    "red",
            "CRITICAL": "bold_red,bg_white",
        },
        secondary_log_colors={},
        style="%"
    ))
    root.addHandler(console)

    # ── Rotating File Handler (all levels) ───────────────────────
    file_fmt = logging.Formatter(
        fmt="%(asctime)s [%(levelname)-8s] [%(name)s] %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S"
    )
    main_handler = logging.handlers.RotatingFileHandler(
        filename=os.path.join(log_dir, "secwatch.log"),
        maxBytes=max_bytes,
        backupCount=backup_count,
        encoding="utf-8"
    )
    main_handler.setFormatter(file_fmt)
    root.addHandler(main_handler)

    # ── Error-Only File Handler ──────────────────────────────────
    error_handler = logging.handlers.RotatingFileHandler(
        filename=os.path.join(log_dir, "secwatch_errors.log"),
        maxBytes=10 * 1024 * 1024,
        backupCount=7,
        encoding="utf-8"
    )
    error_handler.setLevel(logging.ERROR)
    error_handler.setFormatter(file_fmt)
    root.addHandler(error_handler)

    logging.getLogger("paramiko").setLevel(logging.WARNING)
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)