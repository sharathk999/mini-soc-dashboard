# Mini SOC Dashboard

A beginner-friendly cybersecurity portfolio project that simulates a Security
Operations Center (SOC) workflow. It analyzes authentication logs, detects
suspicious behavior, applies explainable risk scores, stores incidents in
SQLite, and displays the results in a Streamlit dashboard.

## Features

- Parses and validates authentication security logs with Pandas
- Detects suspicious failed logins, brute-force patterns, and possible account
  compromise
- Gives privileged `admin` and `root` accounts additional risk weight
- Produces a numeric risk score, severity, and human-readable reasons
- Stores incidents in SQLite with analyst status and investigation notes
- Displays incident metrics, charts, filters, and CSV export in Streamlit

## Detection and risk rules

| Pattern | Detection result | Risk treatment |
| --- | --- | --- |
| 3 failed logins from one user/IP | Suspicious Failed Logins | Medium risk |
| 5 failed logins within 60 seconds | Brute Force Attack | Higher risk |
| Brute-force pattern followed by success | Possible Account Compromise | High risk |
| Targeting `admin` or `root` | Privileged account target | +20 risk points |

## SOC workflow

```mermaid
flowchart LR
    A[Security log CSV] --> B[Parser and validation]
    B --> C[Detection engine]
    C --> D[Risk engine]
    D --> E[SQLite incident store]
    D --> F[Streamlit dashboard]
    E --> F
```

## Tech stack

- Python
- Pandas
- Streamlit
- Plotly
- SQLite
- Pytest
- Git and GitHub

## Project structure

```text
mini-soc-dashboard/
├── data/
│   └── security_logs.csv
├── tests/
│   ├── conftest.py
│   ├── test_database.py
│   ├── test_detector.py
│   └── test_risk_engine.py
├── reports/
├── screenshots/
├── app.py
├── parser.py
├── detector.py
├── risk_engine.py
├── database.py
├── requirements.txt
└── README.md
```

## Setup and usage

Create and activate a virtual environment in PowerShell:

```powershell
python -m venv venv
venv\Scripts\Activate.ps1
```

Install dependencies:

```powershell
python -m pip install -r requirements.txt
```

Run the tests:

```powershell
pytest -v
```

Start the dashboard:

```powershell
python -m streamlit run app.py
```

## Screenshots

Add screenshots of the running dashboard to the `screenshots/` folder before
publishing to GitHub. Useful captures include the incident overview, the
detected-incidents table, and the incident-management workflow.

## Interview talking points

- The parser rejects log files that do not have the required fields and removes
  events that cannot be reliably analyzed.
- Detection is grouped by username and source IP, which helps distinguish a
  repeated attack pattern from unrelated login failures.
- Risk scoring is separate from detection, making the SOC decision process
  transparent and easy to adjust.
- SQLite models a lightweight incident queue; analyst status and notes represent
  the investigation workflow.
