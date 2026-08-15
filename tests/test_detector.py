from detector import detect_incidents
from parser import load_logs


def test_detects_three_expected_accounts():
    alerts = detect_incidents(load_logs())

    assert set(alerts["username"]) == {"admin", "john", "root"}


def test_privileged_compromises_are_critical():
    alerts = detect_incidents(load_logs())
    privileged_alerts = alerts[alerts["username"].isin(["admin", "root"])]

    assert (privileged_alerts["alert_type"] == "Possible Account Compromise").all()
    assert (privileged_alerts["severity"] == "CRITICAL").all()


def test_three_failed_logins_are_medium_severity():
    alerts = detect_incidents(load_logs())
    john_alert = alerts[alerts["username"] == "john"].iloc[0]

    assert john_alert["alert_type"] == "Suspicious Failed Logins"
    assert john_alert["failed_attempts"] == 3
    assert john_alert["risk_score"] == 30
    assert john_alert["severity"] == "MEDIUM"


def test_privileged_compromises_receive_a_high_risk_score():
    alerts = detect_incidents(load_logs())
    privileged_alerts = alerts[alerts["username"].isin(["admin", "root"])]

    assert (privileged_alerts["risk_score"] == 100).all()
