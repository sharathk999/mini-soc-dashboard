from risk_engine import score_incident


def test_suspicious_failed_logins_are_medium_risk():
    risk = score_incident("john", 3, "Suspicious Failed Logins")

    assert risk["risk_score"] == 30
    assert risk["severity"] == "MEDIUM"


def test_privileged_account_compromise_is_critical():
    risk = score_incident("admin", 5, "Possible Account Compromise")

    assert risk["risk_score"] == 100
    assert risk["severity"] == "CRITICAL"
    assert "Privileged account targeted" in risk["risk_reasons"]
