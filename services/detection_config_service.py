"""Validated runtime rule configuration backed by SQLite settings."""

from __future__ import annotations

from collections.abc import Mapping
from contextlib import nullcontext
import json
from pathlib import Path
import sqlite3

from database.db_manager import DatabaseManager
from database.repositories import AuditRepository, RuleConfigRepository
from detection.detection_engine import DetectionEngine
from detection.rules import build_default_registry, load_rule_configuration

_RULE_DESCRIPTIONS = {
    "AUTH_FAILED_BURST": (
        "Repeated failed logins grouped by account or source within a time window.",
        "Benign typing errors and unavailable account/source fields can affect grouping.",
    ),
    "AUTH_MULTIPLE_ACCOUNTS": (
        "Repeated failures for multiple usernames from one source; a possible password-spraying pattern.",
        "This is a suspicious pattern, not proof of password spraying or compromise.",
    ),
    "LOGIN_OUTSIDE_EXPECTED_HOURS": (
        "Login activity outside the configured expected local-time range.",
        "Schedules, on-call work, time-zone configuration, and clock skew may explain the activity.",
    ),
    "RESOURCE_USAGE_SUSTAINED": (
        "CPU or memory readings above configured levels for the required samples and duration.",
        "High resource use is an anomaly for review and does not establish an attack.",
    ),
    "PROCESS_INDICATOR": (
        "Matches an explicitly configured process name or executable path prefix.",
        "An unfamiliar process or path alone is not considered malicious.",
    ),
}


class DetectionConfigService:
    """Overlay validated database rule settings on the shipped JSON defaults."""

    def __init__(
        self,
        database: DatabaseManager,
        engine: DetectionEngine,
        *,
        configuration_path: Path | str | None = None,
        settings: object | None = None,
    ) -> None:
        self.database = database
        self.engine = engine
        self.configuration_path = configuration_path
        self._environment_overrides = {
            key: value
            for key, value in {
                "threshold": getattr(settings, "failed_login_threshold_override", None),
                "window_seconds": (
                    None
                    if getattr(settings, "failed_login_window_minutes_override", None) is None
                    else int(getattr(settings, "failed_login_window_minutes_override")) * 60
                ),
            }.items()
            if value is not None
        }
        self._repository = RuleConfigRepository(database)
        self._audit = AuditRepository(database)
        self._configuration = self.load_configuration()
        self.engine.replace_registry(build_default_registry(self._configuration))

    def load_configuration(self) -> dict[str, object]:
        payload = load_rule_configuration(self.configuration_path)
        rules = payload.get("rules")
        if not isinstance(rules, dict):
            raise ValueError("Rule configuration does not contain a rules object.")
        failed_rule = rules.get("AUTH_FAILED_BURST")
        if isinstance(failed_rule, dict):
            rules["AUTH_FAILED_BURST"] = {**failed_rule, **self._environment_overrides}
        for rule_id in tuple(rules):
            stored = self._repository.get(rule_id)
            if stored is None:
                continue
            base = rules[rule_id]
            if not isinstance(base, dict):
                raise ValueError(f"Rule configuration for {rule_id} is invalid.")
            parameters = stored.get("parameters")
            if not isinstance(parameters, dict):
                raise ValueError(f"Stored parameters for {rule_id} are invalid.")
            rules[rule_id] = {**base, **parameters, "enabled": stored["enabled"]}
        build_default_registry(payload)
        self._configuration = payload
        return json.loads(json.dumps(payload))

    def list_rules(self) -> tuple[dict[str, object], ...]:
        config = self.load_configuration()
        rules = config["rules"]
        output = []
        for rule_id, rule_config in rules.items():
            description, limitation = _RULE_DESCRIPTIONS.get(
                rule_id, ("Configured rule.", "Review the matched evidence and input quality.")
            )
            output.append(
                {
                    "rule_id": rule_id,
                    "name": next(
                        (rule.name for rule in self.engine.registry.rules if rule.rule_id == rule_id),
                        rule_id,
                    ),
                    "enabled": bool(rule_config.get("enabled", False)),
                    "parameters": {key: value for key, value in rule_config.items() if key != "enabled"},
                    "description": description,
                    "limitation": limitation,
                    "version": 1,
                }
            )
        return tuple(output)

    def update_rule(
        self,
        rule_id: str,
        *,
        enabled: bool,
        parameters: Mapping[str, object],
        connection: sqlite3.Connection | None = None,
    ) -> dict[str, object]:
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be a boolean.")
        configuration = self.load_configuration()
        rules = configuration["rules"]
        if not isinstance(rules, dict) or rule_id not in rules:
            raise ValueError("Select a supported detection rule.")
        current = rules[rule_id]
        if not isinstance(current, dict):
            raise ValueError("Current rule configuration is invalid.")
        allowed = set(current) - {"enabled"}
        unknown = set(parameters) - allowed
        if unknown:
            raise ValueError("Unsupported rule parameters: " + ", ".join(sorted(unknown)))
        updated = {**current, **dict(parameters), "enabled": enabled}
        candidate = json.loads(json.dumps(configuration))
        candidate_rules = candidate["rules"]
        candidate_rules[rule_id] = updated
        registry = build_default_registry(candidate)
        stored_parameters = {key: value for key, value in updated.items() if key != "enabled"}
        previous_state = json.dumps(current, sort_keys=True)
        new_state = json.dumps(updated, sort_keys=True)
        context = self.database.connection() if connection is None else nullcontext(connection)
        with context as active_connection:
            if connection is None:
                active_connection.execute("BEGIN IMMEDIATE")
            self._repository.set(
                rule_id, enabled=enabled, version=1,
                parameters=stored_parameters, connection=active_connection,
            )
            self._audit.record(
                action="RULE_CONFIG_UPDATED",
                target_type="rule",
                target_id=rule_id,
                explanation="Validated rule configuration was updated.",
                previous_state=previous_state,
                new_state=new_state,
                details={"rule_id": rule_id},
                connection=active_connection,
            )
        if connection is None:
            self._activate(candidate, registry)
        return {
            "rule_id": rule_id,
            "name": next(
                (rule.name for rule in registry.rules if rule.rule_id == rule_id), rule_id
            ),
            "enabled": enabled,
            "parameters": stored_parameters,
            "description": _RULE_DESCRIPTIONS.get(rule_id, ("Configured rule.", "Review matched evidence."))[0],
            "limitation": _RULE_DESCRIPTIONS.get(rule_id, ("Configured rule.", "Review matched evidence."))[1],
            "version": 1,
        }

    def reload_active(self) -> dict[str, object]:
        """Rebuild the runtime registry from committed settings and rule values."""
        configuration = self.load_configuration()
        registry = build_default_registry(configuration)
        self._activate(configuration, registry)
        return configuration

    def _activate(self, configuration: dict[str, object], registry: object) -> None:
        self._configuration = configuration
        self.engine.replace_registry(registry)  # type: ignore[arg-type]

    def current_configuration(self) -> dict[str, object]:
        return self.load_configuration()
