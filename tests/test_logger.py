"""Rotating logger initialization tests."""

from pathlib import Path
import logging

from config.settings import load_settings
from utils.logger import setup_logging


def test_logger_writes_formatted_file_records(project_scratch: Path) -> None:
    settings = load_settings(
        project_root=project_scratch,
        environ={"OS_SENTINEL_LOG_DIRECTORY": "test-logs"},
    )
    logger = setup_logging(settings, console=False)
    try:
        logger.info("foundation log check")
        try:
            raise ValueError("sample startup issue")
        except ValueError:
            logger.exception("exception logging check")
        for handler in logger.handlers:
            handler.flush()

        log_file = settings.log_directory / "os_sentinel.log"
        assert log_file.is_file()
        contents = log_file.read_text(encoding="utf-8")
        assert "INFO os_sentinel: foundation log check" in contents
        assert "ERROR os_sentinel: exception logging check" in contents
        assert "Traceback" in contents
        assert any(isinstance(h, logging.handlers.RotatingFileHandler) for h in logger.handlers)
    finally:
        for handler in logger.handlers[:]:
            logger.removeHandler(handler)
            handler.close()

