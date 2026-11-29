
from unittest.mock import AsyncMock, patch

import pytest

from app.services.scan_service import scan_requirements


@pytest.mark.asyncio
async def test_scan_exact_version_successfully():
    """Test scanning an exact dependency version."""

    mock_result = {
        "package": "requests",
        "version": "2.19.1",
        "vulnerable": True,
        "vulnerability_count": 1,
        "vulnerabilities": [
            {
                "id": "GHSA-TEST-1234",
                "severity": "7.0"
            }
        ]
    }

    with patch(
        "app.services.scan_service.scan_package",
        new_callable=AsyncMock,
        return_value=mock_result
    ) as mock_scan:

        result = await scan_requirements("requests==2.19.1")

    mock_scan.assert_awaited_once_with("requests", "2.19.1")

    summary = result["project_summary"]
    dependency = result["dependencies"][0]

    assert summary["total_dependencies"] == 1
    assert summary["scanned_dependencies"] == 1
    assert summary["vulnerable_packages"] == 1
    assert summary["total_vulnerabilities"] == 1

    assert dependency["scan_status"] == "COMPLETED"
    assert dependency["vulnerable"] is True
    assert dependency["risk"]["risk_score"] == 70
    assert dependency["risk"]["risk_level"] == "HIGH"


@pytest.mark.asyncio
async def test_scan_skips_non_exact_version():
    """Test that version ranges are not sent to OSV."""

    with patch(
        "app.services.scan_service.scan_package",
        new_callable=AsyncMock
    ) as mock_scan:

        result = await scan_requirements("requests>=2.0")

    mock_scan.assert_not_awaited()

    summary = result["project_summary"]
    dependency = result["dependencies"][0]

    assert summary["total_dependencies"] == 1
    assert summary["scanned_dependencies"] == 0
    assert summary["skipped_dependencies"] == 1

    assert dependency["scan_status"] == "SKIPPED_VERSION_NOT_EXACT"
    assert dependency["vulnerable"] is None
    assert dependency["risk"]["risk_level"] == "UNKNOWN"


@pytest.mark.asyncio
async def test_scan_handles_osv_failure():
    """Test how the scan service handles an OSV API failure."""

    mock_result = {
        "package": "requests",
        "version": "2.19.1",
        "error": "OSV API unavailable",
        "vulnerable": None,
        "vulnerability_count": None,
        "vulnerabilities": []
    }

    with patch(
        "app.services.scan_service.scan_package",
        new_callable=AsyncMock,
        return_value=mock_result
    ):

        result = await scan_requirements("requests==2.19.1")

    summary = result["project_summary"]
    dependency = result["dependencies"][0]

    assert summary["total_dependencies"] == 1
    assert summary["scanned_dependencies"] == 0
    assert summary["failed_scans"] == 1

    assert dependency["scan_status"] == "FAILED"
    assert dependency["risk"]["risk_score"] is None
    assert dependency["risk"]["risk_level"] == "UNKNOWN"


@pytest.mark.asyncio
async def test_scan_multiple_dependencies():
    """Test project summary with multiple dependencies."""

    mock_results = [
        {
            "package": "requests",
            "version": "2.19.1",
            "vulnerable": True,
            "vulnerability_count": 1,
            "vulnerabilities": [
                {"id": "GHSA-TEST-1234", "severity": "9.0"}
            ]
        },
        {
            "package": "numpy",
            "version": "1.26.4",
            "vulnerable": False,
            "vulnerability_count": 0,
            "vulnerabilities": []
        }
    ]

    with patch(
        "app.services.scan_service.scan_package",
        new_callable=AsyncMock,
        side_effect=mock_results
    ):

        result = await scan_requirements(
            "requests==2.19.1\nnumpy==1.26.4\nflask>=2.0"
        )

    summary = result["project_summary"]

    assert summary["total_dependencies"] == 3
    assert summary["scanned_dependencies"] == 2
    assert summary["skipped_dependencies"] == 1
    assert summary["vulnerable_packages"] == 1
    assert summary["total_vulnerabilities"] == 1

    assert summary["project_risk_score"] == 90
    assert summary["project_risk_level"] == "CRITICAL"

@pytest.mark.asyncio
async def test_scan_calculates_low_project_risk():
    """Test that a project with a risk score below 30 is LOW."""

    mock_scan_result = {
        "package": "requests",
        "version": "2.31.0",
        "vulnerable": True,
        "vulnerability_count": 1,
        "vulnerabilities": [
            {
                "id": "GHSA-LOW-RISK",
                "severity": "2.0"
            }
        ]
    }

    with (
        patch(
            "app.services.scan_service.scan_package",
            new_callable=AsyncMock,
            return_value=mock_scan_result
        ),
        patch(
            "app.services.scan_service.analyze_maintenance",
            new_callable=AsyncMock,
            return_value={"maintenance_status": "ACTIVE"}
        ),
        patch(
            "app.services.scan_service.analyze_license",
            new_callable=AsyncMock,
            return_value={"category": "PERMISSIVE"}
        ),
        patch(
            "app.services.scan_service.analyze_version",
            new_callable=AsyncMock,
            return_value={"version_status": "UP_TO_DATE"}
        )
    ):
        result = await scan_requirements("requests==2.31.0")

    summary = result["project_summary"]
    dependency = result["dependencies"][0]

    assert dependency["risk"]["risk_score"] == 20
    assert dependency["risk"]["risk_level"] == "LOW"

    assert summary["project_risk_score"] == 20
    assert summary["project_risk_level"] == "LOW"
