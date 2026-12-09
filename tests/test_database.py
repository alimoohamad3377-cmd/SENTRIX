"""SQLite schema-version foundation tests."""

from pathlib import Path
import sqlite3

from database.db_manager import DatabaseManager, SCHEMA_VERSION


def test_database_initialization_creates_version_marker(project_scratch: Path) -> None:
    database_path = project_scratch / "data" / "test.db"
    manager = DatabaseManager(database_path)

    manager.initialize()
    manager.initialize()

    assert database_path.is_file()
    connection = sqlite3.connect(database_path)
    try:
        row = connection.execute(
            "SELECT version FROM schema_version"
        ).fetchone()
    finally:
        connection.close()
    assert row == (SCHEMA_VERSION,)
