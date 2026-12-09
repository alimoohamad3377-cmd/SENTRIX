"""OS Sentinel application entry point."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from config.settings import APP_NAME, load_settings
from database.db_manager import DatabaseManager
from gui.main_window import run_main_window
from utils.logger import setup_logging


def main(argv: Sequence[str] | None = None) -> int:
    """Initialize the foundation and optionally open the minimal GUI."""
    parser = argparse.ArgumentParser(description=APP_NAME)
    parser.add_argument(
        "--check",
        action="store_true",
        help="initialize settings, logging, and the database without opening the GUI",
    )
    args = parser.parse_args(argv)

    logger = None
    try:
        settings = load_settings()
        logger = setup_logging(settings)
        logger.info("Starting %s %s", settings.app_name, settings.app_version)
        DatabaseManager(settings.database_path).initialize()

        if args.check:
            print("OS Sentinel startup check completed.")
            return 0

        run_main_window(settings)
        logger.info("Application window closed.")
        return 0
    except Exception as exc:
        if logger is not None:
            logger.exception("Application startup failed.")
            log_location = settings.log_directory / "os_sentinel.log"
            print(
                f"{APP_NAME} could not start. Review the application log at {log_location}.",
                file=sys.stderr,
            )
        else:
            print(f"{APP_NAME} configuration could not be loaded: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

