"""Command-line runner for local, safe OS Sentinel simulation scenarios."""

from __future__ import annotations

import argparse

from collectors.simulation_collector import (
    FIXED_SAMPLE_START,
    Scenario,
    SimulationCollector,
    SimulationConfig,
    normalize_scenario,
)
from core.exceptions import SimulationInputError


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate synthetic OS Sentinel events; no host activity is performed."
    )
    parser.add_argument(
        "--scenario",
        default="normal_activity",
        help="scenario A-E, scenario name, or 'all' for the fixed sample dataset",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--start-time",
        default=FIXED_SAMPLE_START.isoformat().replace("+00:00", "Z"),
        help="timezone-aware ISO-8601 timestamp (fixed default supports reproducibility)",
    )
    parser.add_argument("--failed-login-count", type=int, default=5)
    parser.add_argument("--window-seconds", type=int, default=600)
    parser.add_argument("--account-count", type=int, default=5)
    arguments = parser.parse_args(argv)

    try:
        config = SimulationConfig(
            failed_login_count=arguments.failed_login_count,
            failed_login_window_seconds=arguments.window_seconds,
            account_count=arguments.account_count,
            random_seed=arguments.seed,
        )
        simulator = SimulationCollector(config)
        if arguments.scenario.strip().casefold() == "all":
            events = simulator.generate_sample_dataset(
                seed=arguments.seed,
                start_time=arguments.start_time,
            )
        else:
            scenario = normalize_scenario(arguments.scenario)
            events = simulator.generate_scenario(
                scenario,
                seed=arguments.seed,
                start_time=arguments.start_time,
            )
    except SimulationInputError as exc:
        parser.error(str(exc))

    for event in events:
        print(event.to_json())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

