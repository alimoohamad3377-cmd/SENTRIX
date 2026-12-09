"""Console and rotating-file logging without security-event payloads."""

from __future__ import annotations

import logging
import time
from logging.handlers import RotatingFileHandler

from config.settings import Settings


def setup_logging(settings: Settings, *, console: bool = True) -> logging.Logger:
    """Configure the named application logger. Calling this again is safe."""
    settings.log_directory.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("os_sentinel")
    logger.setLevel(getattr(logging, settings.log_level))
    logger.propagate = False

    for handler in logger.handlers[:]:
        logger.removeHandler(handler)
        handler.close()

    formatter = logging.Formatter(
        fmt="%(asctime)sZ %(levelname)s %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )
    formatter.converter = time.gmtime

    file_handler = RotatingFileHandler(
        settings.log_directory / "os_sentinel.log",
        maxBytes=settings.log_max_bytes,
        backupCount=settings.log_backup_count,
        encoding="utf-8",
    )
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    if console:
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)

    return logger

