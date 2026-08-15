import pandas as pd


LOG_FILE = "data/security_logs.csv"
REQUIRED_COLUMNS = {"timestamp", "username", "source_ip", "event_type", "status"}


def load_logs():
    """Load, validate, and clean authentication security logs."""
    logs = pd.read_csv(LOG_FILE)

    missing_columns = REQUIRED_COLUMNS.difference(logs.columns)
    if missing_columns:
        missing = ", ".join(sorted(missing_columns))
        raise ValueError(f"Missing required columns: {missing}")

    # Events missing essential data cannot be analyzed safely.
    logs = logs.dropna(subset=sorted(REQUIRED_COLUMNS)).copy()
    logs["timestamp"] = pd.to_datetime(logs["timestamp"], errors="coerce")
    logs = logs.dropna(subset=["timestamp"])

    return logs.sort_values("timestamp").reset_index(drop=True)


if __name__ == "__main__":
    logs = load_logs()
    print("Security logs loaded successfully!")
    print(f"Total log entries: {len(logs)}")
    print()
    print(logs.head())
