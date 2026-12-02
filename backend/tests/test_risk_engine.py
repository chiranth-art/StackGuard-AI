
from app.analyzers.risk_engine import calculate_risk
from app.integrations.osv_scanner import extract_vulnerability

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
def test_cvss_vector_score_produces_correct_risk():
    scan_result = {
        "vulnerabilities": [
            {
                "id": "TEST-2026-001",
                "severity": "9.8"
            }
        ]
    }

    result = calculate_risk(scan_result)

    assert result["risk_score"] == 98
    assert result["risk_level"] == "CRITICAL"


def test_cvss_vector_score_with_multiple_vulnerabilities():
    scan_result = {
        "vulnerabilities": [
            {"id": "TEST-001", "severity": "9.8"},
            {"id": "TEST-002", "severity": "7.5"}
        ]
    }

    result = calculate_risk(scan_result)

    assert result["risk_score"] == 100
    assert result["risk_level"] == "CRITICAL"
# --------------------------------------------------
# CVSS to risk-engine integration test
# --------------------------------------------------

def test_osv_cvss_vector_flows_into_risk_calculation():
    """Verify that an OSV CVSS vector produces the correct project risk."""

    # Simulate the structure returned by the OSV API.
    osv_vulnerability = {
        "id": "TEST-2026-001",
        "summary": "Test vulnerability",
        "severity": [
            {
                "type": "CVSS_V3",
                "score": (
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/"
                    "S:U/C:H/I:H/A:H"
                )
            }
        ],
        "references": [],
    }

    # Extract and normalize the OSV vulnerability.
    extracted = extract_vulnerability(osv_vulnerability)

    assert extracted["severity"] == "9.8"

    # Pass the normalized result into the risk engine.
    result = calculate_risk({
        "vulnerabilities": [extracted]
    })

    assert result["risk_score"] == 98
    assert result["risk_level"] == "CRITICAL"
    assert result["reason"] == "1 known vulnerability(s) detected"