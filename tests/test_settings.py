"""Configuration loading and project-local path tests."""

from pathlib import Path

import pytest

from config.settings import APP_NAME, APP_VERSION, load_settings
from core.exceptions import ConfigurationError


def test_default_configuration_uses_project_relative_paths(project_scratch: Path) -> None:
    settings = load_settings(project_root=project_scratch, environ={})

    assert settings.app_name == APP_NAME
    assert settings.app_version == APP_VERSION
    assert settings.database_path == project_scratch / "data" / "os_sentinel.db"
    assert settings.log_directory == project_scratch / "logs"
    assert settings.export_directory == project_scratch / "data" / "exports"
    assert settings.simulation_mode_default is True


def test_environment_overrides_and_relative_path_resolution(project_scratch: Path) -> None:
    settings = load_settings(
        project_root=project_scratch,
        environ={
            "OS_SENTINEL_DATABASE_PATH": "state/custom.db",
            "OS_SENTINEL_REFRESH_INTERVAL_SECONDS": "12",
            "OS_SENTINEL_FAILED_LOGIN_THRESHOLD": "7",
            "OS_SENTINEL_SIMULATION_MODE_DEFAULT": "false",
        },
    )

    assert settings.database_path == project_scratch / "state" / "custom.db"
    assert settings.refresh_interval_seconds == 12
    assert settings.failed_login_threshold == 7
    assert settings.simulation_mode_default is False


def test_paths_outside_project_root_are_rejected(project_scratch: Path) -> None:
    outside = project_scratch.parent / "outside.db"
    with pytest.raises(ConfigurationError, match="inside the project root"):
        load_settings(
            project_root=project_scratch,
            environ={"OS_SENTINEL_DATABASE_PATH": str(outside)},
        )


def test_invalid_numeric_configuration_is_rejected(project_scratch: Path) -> None:
    with pytest.raises(ConfigurationError, match="integer"):
        load_settings(
            project_root=project_scratch,
            environ={"OS_SENTINEL_FAILED_LOGIN_THRESHOLD": "many"},
        )


@pytest.mark.parametrize(
    "key,value",
    [
        ("OS_SENTINEL_FAILED_LOGIN_THRESHOLD", "1"),
        ("OS_SENTINEL_FAILED_LOGIN_THRESHOLD", "10001"),
        ("OS_SENTINEL_FAILED_LOGIN_WINDOW_MINUTES", "0"),
        ("OS_SENTINEL_FAILED_LOGIN_WINDOW_MINUTES", "1441"),
    ],
)
def test_detection_environment_ranges_are_rejected(
    project_scratch: Path, key: str, value: str
) -> None:
    with pytest.raises(ConfigurationError):
        load_settings(project_root=project_scratch, environ={key: value})

