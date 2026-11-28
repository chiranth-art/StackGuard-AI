
from app.analyzers.risk_engine import calculate_risk


def test_safe_risk_level():
    data = {"vulnerabilities": []}

    result = calculate_risk(data)

    assert result["risk_score"] == 0
    assert result["risk_level"] == "SAFE"


def test_low_risk_level():
    data = {
        "vulnerabilities": [
            {"id": "TEST-001", "severity": "1.5"}
        ]
    }

    result = calculate_risk(data)

    assert result["risk_score"] == 15
    assert result["risk_level"] == "LOW"


def test_moderate_risk_level():
    data = {
        "vulnerabilities": [
            {"id": "TEST-002", "severity": "3.5"}
        ]
    }

    result = calculate_risk(data)

    assert result["risk_score"] == 35
    assert result["risk_level"] == "MODERATE"


def test_high_risk_level():
    data = {
        "vulnerabilities": [
            {"id": "TEST-003", "severity": "7.0"}
        ]
    }

    result = calculate_risk(data)

    assert result["risk_score"] == 70
    assert result["risk_level"] == "HIGH"


def test_critical_risk_level():
    data = {
        "vulnerabilities": [
            {"id": "TEST-004", "severity": "9.0"}
        ]
    }

    result = calculate_risk(data)

    assert result["risk_score"] == 90
    assert result["risk_level"] == "CRITICAL"


def test_multiple_vulnerabilities():
    data = {
        "vulnerabilities": [
            {"id": "TEST-005", "severity": "9.8"},
            {"id": "TEST-006", "severity": "7.5"}
        ]
    }

    result = calculate_risk(data)

    assert result["risk_score"] == 100
    assert result["risk_level"] == "CRITICAL"


def test_missing_cvss_severity():
    data = {
        "vulnerabilities": [
            {"id": "TEST-007", "severity": "UNKNOWN"}
        ]
    }

    result = calculate_risk(data)

    assert result["risk_score"] == 30
    assert result["risk_level"] == "MODERATE"


def test_failed_scan():
    data = {
        "error": "OSV API unavailable",
        "vulnerabilities": []
    }

    result = calculate_risk(data)

    assert result["risk_score"] is None
    assert result["risk_level"] == "UNKNOWN"

