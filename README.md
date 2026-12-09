# OS Sentinel

OS Sentinel is an educational host-monitoring and intrusion-detection simulator for a university Operating Systems project. It demonstrates how software can observe selected system activity, normalize events, process them in background workers, apply explainable rules, persist results in SQLite, and present alerts and reports.

OS Sentinel is **not a production-grade IDS** and does not claim to detect every attack. Its safe simulation mode is suitable for demonstrations when Windows Security Log access or optional collector packages are unavailable.

## What it does

- Starts with a local SQLite database and an explicit empty-state welcome. It does not create events automatically.
- Generates clearly labeled simulated login, process, and resource activity.
- Optionally reads Windows Security login events and host process/resource metadata when the platform, packages, permissions, and audit configuration allow.
- Detects configurable patterns such as repeated failed logins and sustained resource readings. Alerts explain the evidence and recommend a safe review step.
- Stores events, detections, alerts, and alert audit history locally.
- Provides search, filters, dashboard pages, analytics, and CSV/JSON/PDF report exports.
- Shuts down collection and GUI query workers safely.
- Uses a backward-compatible schema v3 event contract with explicit REAL, SIMULATED, and DATASET provenance; DATASET ingestion is reserved for a future importer.
- Applies a backup-first SQLite v1→v2 migration and keeps the existing CustomTkinter + SQLite design.

## Requirements

- Windows 10 or 11 and PowerShell for the intended desktop experience.
- Standard Windows CPython 3.11 or newer with `pip` and `venv` support. This project was checked with Python 3.14.3.
- Required packages are listed in `requirements.txt`: CustomTkinter, Matplotlib, and pytest.
- `psutil` and `pywin32` are optional. Install them only inside `.venv` and only if compatible with the chosen interpreter. A missing optional package does not prevent simulation use.

## Install and launch (PowerShell)

The project is currently located at `$HOME\Desktop\OS_Intrusion Detection`. These commands use that real folder name. If you move the project, change the first command to its new path.

```powershell
Set-Location "$HOME\Desktop\OS_Intrusion Detection"
python --version
python -m venv .venv
. .\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python app.py
```

For a virtual environment that already exists, skip `python -m venv .venv`. If PowerShell blocks script activation, do not change the execution policy; use the venv interpreter directly:

```powershell
Set-Location "$HOME\Desktop\OS_Intrusion Detection"
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
& .\.venv\Scripts\python.exe app.py
```

To run a headless startup/database check instead of opening the window:

```powershell
python app.py --check
```

This check initializes or migrates the configured local database without generating sample events. On first launch the default database is `data\os_sentinel.db`; existing data is not reset. The app reads `OS_SENTINEL_*` variables from the process environment. `.env.example` documents them, but a `.env` file is not automatically loaded.

The repeated-login rule defaults to **5 failures within 60 seconds**. Explicit `OS_SENTINEL_FAILED_LOGIN_THRESHOLD` and `OS_SENTINEL_FAILED_LOGIN_WINDOW_MINUTES` values override shipped defaults until a user saves a rule configuration in Settings. See [CONFIGURATION.md](docs/CONFIGURATION.md).

## First launch

The Overview starts with an empty state that says the local database is ready and explains how to start **Normal Activity** in **Simulation Center**. No simulated or real events are generated until you choose an action. The dashboard labels REAL and SIMULATED records separately.

For an instructor walkthrough, use the timed [demo script](docs/DEMO_SCRIPT.md). Installation and optional collector notes are in [INSTALLATION_GUIDE.md](docs/INSTALLATION_GUIDE.md).

## Dashboard pages

- **Overview:** stored event/alert metrics, REAL/SIMULATED/DATASET counts, recent records, charts, and explicitly requested resource snapshots.
- **Live Monitoring:** live persisted event view and optional read-only collector controls/status.
- **Security Events:** searchable and filterable event history with event details.
- **Threat Detection:** rule descriptions, thresholds, evidence, and detection history.
- **Alerts Center:** alert evidence, related events, status actions, audit history, database-side source filters, and paging.
- **System Monitor:** a single read-only process/resource snapshot only when you press its collection button; no snapshot runs at startup.
- **Simulation Center:** plain-language scenarios, speed/lifecycle controls, and an honest single-event result that skips the batch marker.
- **Analytics & Reports:** stored-data charts, filters, and report/export controls.
- **Settings:** monitoring interval, detection threshold/window, theme, retention policy, and default source preference.

See [USER_GUIDE.md](docs/USER_GUIDE.md) for workflows and page details.

For screenshots, open the app on the target desktop, visit the pages you want to present, and capture with **Win+Shift+S**. No fabricated screenshots are included in the source tree. Avoid capturing private host or account information.

## Safe simulation and optional real collection

Simulation creates normalized local records only. It does not attempt logins, launch or stop host processes, execute shell commands, or modify system settings. Each event has `source_type=SIMULATED` and appears separately in the database and dashboard.

Optional real collection is read-only. The Windows Security collector reads only login events 4624 and 4625; process and resource observations require `psutil`. Permission and dependency failures appear as collector status, with no simulated substitution. See [WINDOWS_MONITORING.md](docs/WINDOWS_MONITORING.md).

## Data and exports

- SQLite database: `data\os_sentinel.db`
- Rotating logs: `logs\os_sentinel.log`
- Exports: `data\exports\`

Exports are created without silently overwriting existing files and are kept inside the configured export directory. Retention is disabled by default; it runs only after a user enables a policy and explicitly applies it. See [DATABASE_DESIGN.md](docs/DATABASE_DESIGN.md) and [ANALYTICS_AND_REPORTS.md](docs/ANALYTICS_AND_REPORTS.md).

## Tests and quality status

Activate `.venv`, then run:

```powershell
python -m pytest -q
```

The Phase 9 verification record is preserved in [QUALITY_ASSURANCE_REPORT.md](docs/QUALITY_ASSURANCE_REPORT.md). The latest stabilization, migration, and test results are in [the SENTRIX Phase 1 report](docs/phase-reports/PHASE_1_REPORT.md).

## Project material

- [Architecture overview](docs/ARCHITECTURE_OVERVIEW.md)
- [Configuration reference](docs/CONFIGURATION.md)
- [Simulation scenarios](docs/SIMULATION_SCENARIOS.md)
- [Database migration and recovery](docs/DATABASE_MIGRATION_GUIDE.md)
- [Phase 1 implementation report](docs/phase-reports/PHASE_1_REPORT.md)
- [Installation guide](docs/INSTALLATION_GUIDE.md)
- [User guide](docs/USER_GUIDE.md)
- [Demo script](docs/DEMO_SCRIPT.md)
- [Known limitations](docs/KNOWN_LIMITATIONS.md)
- [Project presentation](docs/PROJECT_PRESENTATION.md)
- [Possible viva questions](docs/POSSIBLE_VIVA_QUESTIONS.md)

The project is an educational demonstration of operating-system monitoring and rule-based intrusion indicators. An alert is a lead for investigation, not proof of compromise.
