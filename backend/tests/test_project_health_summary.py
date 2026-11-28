
from unittest.mock import AsyncMock, patch

import pytest

from app.services.scan_service import scan_requirements


@pytest.mark.asyncio
async def test_project_health_summary_counts():
    """Verify project-level maintenance, license and version counts."""

    osv_results = [
        {
            "vulnerable": False,
            "vulnerability_count": 0,
            "vulnerabilities": []
        },
        {
            "vulnerable": True,
            "vulnerability_count": 1,
            "vulnerabilities": [{"id": "GHSA-TEST-1234"}]
        }
    ]

    maintenance_results = [
        {"maintenance_status": "ACTIVE"},
        {"maintenance_status": "STALE"},
        {"maintenance_status": "UNKNOWN"}
    ]

    license_results = [
        {"category": "PERMISSIVE"},
        {"category": "COPYLEFT"},
        {"category": "UNKNOWN"}
    ]

    version_results = [
        {"version_status": "UP_TO_DATE"},
        {"version_status": "OUTDATED"}
    ]

    with (
        patch(
            "app.services.scan_service.scan_package",
            new_callable=AsyncMock,
            side_effect=osv_results
        ),
        patch(
            "app.services.scan_service.analyze_maintenance",
            new_callable=AsyncMock,
            side_effect=maintenance_results
        ),
        patch(
            "app.services.scan_service.analyze_license",
            new_callable=AsyncMock,
            side_effect=license_results
        ),
        patch(
            "app.services.scan_service.analyze_version",
            new_callable=AsyncMock,
            side_effect=version_results
        )
    ):

        result = await scan_requirements(
            "requests==2.31.0\n"
            "numpy==2.0.0\n"
            "flask>=3.0"
        )

    summary = result["project_summary"]
    health = result["health_summary"]

    assert summary["total_dependencies"] == 3
    assert summary["scanned_dependencies"] == 2
    assert summary["skipped_dependencies"] == 1
    assert summary["vulnerable_packages"] == 1
    assert summary["total_vulnerabilities"] == 1

    assert health["maintenance"] == {
        "active": 1,
        "moderate": 0,
        "low": 0,
        "stale": 1,
        "unknown": 1
    }

    assert health["licenses"] == {
        "permissive": 1,
        "weak_copyleft": 0,
        "copyleft": 1,
        "public_domain": 0,
        "unknown": 1
    }

    assert health["versions"] == {
        "up_to_date": 1,
        "outdated": 1,
        "ahead_of_pypi": 0,
        "skipped": 1,
        "unknown": 0,
        "failed": 0
    }


@pytest.mark.asyncio
async def test_project_health_summary_with_empty_dependencies():
    """Verify summaries when no dependencies are provided."""

    result = await scan_requirements("")

    assert result["project_summary"]["total_dependencies"] == 0

    assert result["health_summary"]["maintenance"]["unknown"] == 0
    assert result["health_summary"]["licenses"]["unknown"] == 0
    assert result["health_summary"]["versions"]["unknown"] == 0
