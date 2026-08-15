from database import get_incidents, save_incidents, update_incident
from detector import detect_incidents
from parser import load_logs


def test_saves_and_reads_detected_incidents(tmp_path):
    database_file = tmp_path / "test_incidents.db"
    detected_incidents = detect_incidents(load_logs())

    saved_count = save_incidents(detected_incidents, database_file)
    stored_incidents = get_incidents(database_file)

    assert saved_count == 3
    assert len(stored_incidents) == 3
    assert set(stored_incidents["username"]) == {"admin", "john", "root"}
    assert set(stored_incidents["severity"]) == {"MEDIUM", "CRITICAL"}


def test_empty_incident_dataframe_does_not_create_rows(tmp_path):
    database_file = tmp_path / "empty_incidents.db"
    empty_incidents = detect_incidents(load_logs()).iloc[0:0]

    saved_count = save_incidents(empty_incidents, database_file)
    stored_incidents = get_incidents(database_file)

    assert saved_count == 0
    assert stored_incidents.empty


def test_updates_incident_status_and_notes(tmp_path):
    database_file = tmp_path / "managed_incidents.db"
    detected_incidents = detect_incidents(load_logs())
    save_incidents(detected_incidents, database_file)

    update_incident(1, "Investigating", "Checking the login source.", database_file)
    stored_incident = get_incidents(database_file).iloc[0]

    assert stored_incident["status"] == "Investigating"
    assert stored_incident["analyst_notes"] == "Checking the login source."
