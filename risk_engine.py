"""Explainable risk scoring for detected security incidents."""


PRIVILEGED_ACCOUNTS = {"admin", "root"}


def _severity_from_score(score):
    """Convert a numeric risk score into a SOC-friendly severity label."""
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    return "LOW"


def score_incident(username, failed_attempts, alert_type):
    """Calculate an incident score, severity, and reasons for the decision.

    The simple rules make the score easy to explain in an interview:
    suspicious failures start at 30, brute force at 60, and a possible
    compromise at 75. Privileged accounts receive an additional 20 points.
    """
    base_scores = {
        "Suspicious Failed Logins": 30,
        "Brute Force Attack": 60,
        "Possible Account Compromise": 75,
    }

    score = base_scores.get(alert_type, 0)
    reasons = [f"Alert type: {alert_type} (+{score})"]

    if failed_attempts >= 5:
        score += 5
        reasons.append("Five or more failed login attempts (+5)")

    if username.lower() in PRIVILEGED_ACCOUNTS:
        score += 20
        reasons.append("Privileged account targeted (+20)")

    score = min(score, 100)
    return {
        "risk_score": score,
        "severity": _severity_from_score(score),
        "risk_reasons": "; ".join(reasons),
    }
