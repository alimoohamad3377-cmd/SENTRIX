"""Small configuration and path validators."""

from pathlib import Path

from core.exceptions import ConfigurationError


def parse_bool(value: str, setting_name: str) -> bool:
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ConfigurationError(f"{setting_name} must be a boolean value.")


def parse_positive_int(
    value: str, setting_name: str, *, allow_zero: bool = False
) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ConfigurationError(f"{setting_name} must be an integer.") from exc
    minimum = 0 if allow_zero else 1
    if parsed < minimum:
        qualifier = "zero or greater" if allow_zero else "greater than zero"
        raise ConfigurationError(f"{setting_name} must be {qualifier}.")
    return parsed


def resolve_project_path(value: str | Path, project_root: Path) -> Path:
    """Resolve a configured path and reject paths outside the project root."""
    root = Path(project_root).expanduser().resolve()
    candidate = Path(value).expanduser()
    if not candidate.is_absolute():
        candidate = root / candidate
    resolved = candidate.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ConfigurationError(
            "Configured paths must stay inside the project root."
        ) from exc
    return resolved

