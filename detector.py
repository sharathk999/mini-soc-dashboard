"""Detection rules for suspicious authentication activity."""

import pandas as pd

from risk_engine import score_incident


SUSPICIOUS_FAILURE_THRESHOLD = 3
BRUTE_FORCE_THRESHOLD = 5
TIME_WINDOW_SECONDS = 60


def _find_largest_failure_window(failures):
    """Return the largest number of failures occurring within 60 seconds."""
    largest_window = 0

    for start_index, start_time in enumerate(failures["timestamp"]):
        window_end = start_time + pd.Timedelta(seconds=TIME_WINDOW_SECONDS)
        window_size = failures[failures["timestamp"].between(start_time, window_end)].shape[0]
        largest_window = max(largest_window, window_size)

    return largest_window


def detect_incidents(logs):
    """Return alerts for suspicious failures, brute force, and compromise.

    Events are analyzed per username and source IP. Three failures generate a
    medium-severity suspicious-login alert. Five failures in 60 seconds are a
    brute-force pattern. A successful login after that pattern is treated as a
    possible account compromise.
    """
    required_columns = {"timestamp", "username", "source_ip", "status"}
    missing_columns = required_columns.difference(logs.columns)
    if missing_columns:
        missing = ", ".join(sorted(missing_columns))
        raise ValueError(f"Missing required columns: {missing}")

    events = logs.copy()
    events["timestamp"] = pd.to_datetime(events["timestamp"])
    events = events.sort_values("timestamp")
    alerts = []

    for (username, source_ip), group in events.groupby(["username", "source_ip"], sort=False):
        failures = group[group["status"] == "FAILED"].copy()
        if len(failures) < SUSPICIOUS_FAILURE_THRESHOLD:
            continue

        failures_in_window = _find_largest_failure_window(failures)
        last_failure_time = failures["timestamp"].max()
        successful_login = group[
            (group["status"] == "SUCCESS") & (group["timestamp"] > last_failure_time)
        ]

        if failures_in_window >= BRUTE_FORCE_THRESHOLD and not successful_login.empty:
            alert_type = "Possible Account Compromise"
            alert_time = successful_login.iloc[0]["timestamp"]
        elif failures_in_window >= BRUTE_FORCE_THRESHOLD:
            alert_type = "Brute Force Attack"
            alert_time = last_failure_time
        else:
            alert_type = "Suspicious Failed Logins"
            alert_time = last_failure_time

        risk = score_incident(username, failures_in_window, alert_type)
        alerts.append(
            {
                "timestamp": alert_time,
                "username": username,
                "source_ip": source_ip,
                "alert_type": alert_type,
                "failed_attempts": failures_in_window,
                **risk,
            }
        )

    return pd.DataFrame(
        alerts,
        columns=[
            "timestamp",
            "username",
            "source_ip",
            "alert_type",
            "failed_attempts",
            "risk_score",
            "severity",
            "risk_reasons",
        ],
    )
