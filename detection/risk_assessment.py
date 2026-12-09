"""Evidence-based severity and evidence-strength assessment."""

from __future__ import annotations

from enum import StrEnum
from typing import Mapping


class Severity(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class EvidenceStrength(StrEnum):
    """Qualitative evidence completeness, not probability of compromise."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


def assess_severity(
    rule_id: str,
    evidence: Mapping[str, object],
    configured_severity: Severity = Severity.LOW,
) -> Severity:
    """Apply explicit rule conditions; initial heuristics never emit CRITICAL."""
    try:
        configured = (
            configured_severity
            if isinstance(configured_severity, Severity)
            else Severity(str(configured_severity).upper())
        )
    except ValueError as exc:
        raise ValueError("configured_severity must be a supported severity.") from exc
    if configured == Severity.CRITICAL:
        raise ValueError("CRITICAL is reserved and cannot be configured for initial rules.")

    if rule_id == "AUTH_FAILED_BURST":
        count = _integer(evidence.get("event_count"))
        threshold = _integer(evidence.get("threshold"))
        if count is not None and threshold is not None and count >= threshold * 2:
            return _higher(configured, Severity.HIGH)
        return configured

    if rule_id == "AUTH_MULTIPLE_ACCOUNTS":
        count = _integer(evidence.get("event_count"))
        attempts = _integer(evidence.get("minimum_attempts"))
        users = _integer(evidence.get("unique_usernames"))
        minimum_users = _integer(evidence.get("minimum_unique_usernames"))
        if (
            count is not None
            and attempts is not None
            and users is not None
            and minimum_users is not None
            and count >= attempts * 2
            and users >= minimum_users + 2
        ):
            return _higher(configured, Severity.HIGH)
        return configured

    # Timing, resource, and explicit process indicators start at their
    # configured review priority. Their evidence is not proof of compromise.
    return configured


def assess_evidence_strength(
    rule_id: str, evidence: Mapping[str, object]
) -> EvidenceStrength:
    """Describe the amount and continuity of evidence separately from severity."""
    if rule_id == "AUTH_FAILED_BURST":
        count = _integer(evidence.get("event_count"))
        threshold = _integer(evidence.get("threshold"))
        if count is not None and threshold is not None and count >= threshold * 2:
            return EvidenceStrength.HIGH
        return EvidenceStrength.MEDIUM

    if rule_id == "AUTH_MULTIPLE_ACCOUNTS":
        count = _integer(evidence.get("event_count"))
        attempts = _integer(evidence.get("minimum_attempts"))
        users = _integer(evidence.get("unique_usernames"))
        minimum_users = _integer(evidence.get("minimum_unique_usernames"))
        if (
            count is not None
            and attempts is not None
            and users is not None
            and minimum_users is not None
            and count >= attempts * 2
            and users >= minimum_users + 2
        ):
            return EvidenceStrength.HIGH
        return EvidenceStrength.MEDIUM

    if rule_id == "RESOURCE_USAGE_SUSTAINED":
        sample_count = _integer(evidence.get("sample_count"))
        minimum_samples = _integer(evidence.get("minimum_samples"))
        if (
            sample_count is not None
            and minimum_samples is not None
            and sample_count >= minimum_samples + 2
        ):
            return EvidenceStrength.HIGH
        return EvidenceStrength.MEDIUM

    if rule_id == "PROCESS_INDICATOR":
        return EvidenceStrength.LOW
    return EvidenceStrength.LOW


def _integer(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _higher(current: Severity, candidate: Severity) -> Severity:
    order = {
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }
    return current if order[current] >= order[candidate] else candidate
