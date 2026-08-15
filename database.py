"""SQLite storage for Mini SOC Dashboard incidents."""

import sqlite3
from pathlib import Path

import pandas as pd


DATABASE_FILE = "data/soc_incidents.db"
INCIDENT_STATUSES = ("Open", "Investigating", "Closed")
INCIDENT_COLUMNS = [
    "timestamp",
    "username",
    "source_ip",
    "alert_type",
    "failed_attempts",
    "risk_score",
    "severity",
    "risk_reasons",
]


def initialize_database(database_file=DATABASE_FILE):
    """Create the incidents table and migrate it to the current schema."""
    Path(database_file).parent.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(database_file) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                username TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                failed_attempts INTEGER NOT NULL,
                risk_score INTEGER NOT NULL,
                severity TEXT NOT NULL,
                risk_reasons TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Open',
                analyst_notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )

        # These ALTER statements keep databases created in earlier steps usable.
        existing_columns = {
            row[1] for row in connection.execute("PRAGMA table_info(incidents)")
        }
        if "status" not in existing_columns:
            connection.execute(
                "ALTER TABLE incidents ADD COLUMN status TEXT NOT NULL DEFAULT 'Open'"
            )
        if "analyst_notes" not in existing_columns:
            connection.execute(
                "ALTER TABLE incidents ADD COLUMN analyst_notes TEXT NOT NULL DEFAULT ''"
            )


def save_incidents(incidents, database_file=DATABASE_FILE):
    """Save a DataFrame of detected incidents and return the number saved."""
    missing_columns = set(INCIDENT_COLUMNS).difference(incidents.columns)
    if missing_columns:
        missing = ", ".join(sorted(missing_columns))
        raise ValueError(f"Missing incident columns: {missing}")

    initialize_database(database_file)
    if incidents.empty:
        return 0

    rows = []
    for incident in incidents[INCIDENT_COLUMNS].itertuples(index=False):
        rows.append(
            (
                pd.Timestamp(incident.timestamp).isoformat(sep=" "),
                incident.username,
                incident.source_ip,
                incident.alert_type,
                int(incident.failed_attempts),
                int(incident.risk_score),
                incident.severity,
                incident.risk_reasons,
            )
        )

    with sqlite3.connect(database_file) as connection:
        connection.executemany(
            """
            INSERT INTO incidents (
                timestamp, username, source_ip, alert_type, failed_attempts,
                risk_score, severity, risk_reasons
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )

    return len(rows)


def get_incidents(database_file=DATABASE_FILE):
    """Return saved incidents as a DataFrame, oldest incident first."""
    initialize_database(database_file)

    with sqlite3.connect(database_file) as connection:
        return pd.read_sql_query("SELECT * FROM incidents ORDER BY id", connection)


def update_incident(incident_id, status, analyst_notes, database_file=DATABASE_FILE):
    """Update an incident's analyst workflow status and investigation notes."""
    if status not in INCIDENT_STATUSES:
        valid_statuses = ", ".join(INCIDENT_STATUSES)
        raise ValueError(f"Status must be one of: {valid_statuses}")

    initialize_database(database_file)
    with sqlite3.connect(database_file) as connection:
        cursor = connection.execute(
            """
            UPDATE incidents
            SET status = ?, analyst_notes = ?
            WHERE id = ?
            """,
            (status, analyst_notes, incident_id),
        )

    if cursor.rowcount == 0:
        raise ValueError(f"Incident with id {incident_id} does not exist")
