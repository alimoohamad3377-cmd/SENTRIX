"""The local scenario CLI emits normalized JSON Lines without host actions."""

import json

import pytest

from collectors.simulation_demo import main
from core.event_schema import SourceType


def test_cli_emits_normalized_simulated_json_lines(capsys: pytest.CaptureFixture[str]) -> None:
    result = main(["--scenario", "E", "--seed", "17"])
    output = capsys.readouterr().out.splitlines()
    events = [json.loads(line) for line in output]

    assert result == 0
    assert len(events) == 4
    assert all(event["schema_version"] == 3 for event in events)
    assert all(event["timestamp_utc"] == event["timestamp"] for event in events)
    assert all(event["source_type"] == SourceType.SIMULATED.value for event in events)
    assert all(event["metadata"]["scenario"] == "resource_anomaly" for event in events)


def test_cli_reports_invalid_scenario() -> None:
    with pytest.raises(SystemExit) as result:
        main(["--scenario", "unknown"])
    assert result.value.code == 2
