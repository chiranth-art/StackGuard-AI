
from unittest.mock import AsyncMock, patch

import pytest

from app.services.scan_service import scan_requirements


@pytest.mark.asyncio
async def test_unified_analysis_for_exact_dependency():
    """All five analysis components should run for exact versions."""

    mock_osv = {
        "package": "requests",
        "version": "2.31.0",
        "vulnerable": False,
        "vulnerability_count": 0,
        "vulnerabilities": []
    }

    mock_maintenance = {
        "package": "requests",
        "maintenance_status": "ACTIVE",
        "maintenance_score": 100
    }

    mock_license = {
        "package": "requests",
        "license": "Apache-2.0",
        "category": "PERMISSIVE",
        "risk_level": "LOW"
    }

    mock_version = {
        "package": "requests",
        "declared_version": "2.31.0",
        "latest_version": "2.34.2",
        "version_status": "OUTDATED",
        "update_available": True
    }

    with (
        patch(
            "app.services.scan_service.scan_package",
            new_callable=AsyncMock,
            return_value=mock_osv
        ) as mock_scan,
        patch(
            "app.services.scan_service.analyze_maintenance",
            new_callable=AsyncMock,
            return_value=mock_maintenance
        ) as mock_maintenance_call,
        patch(
            "app.services.scan_service.analyze_license",
            new_callable=AsyncMock,
            return_value=mock_license
        ) as mock_license_call,
        patch(
            "app.services.scan_service.analyze_version",
            new_callable=AsyncMock,
            return_value=mock_version
        ) as mock_version_call
    ):

        result = await scan_requirements("requests==2.31.0")

    dependency = result["dependencies"][0]

    mock_scan.assert_awaited_once_with("requests", "2.31.0")
    mock_maintenance_call.assert_awaited_once_with("requests")
    mock_license_call.assert_awaited_once_with("requests")
    mock_version_call.assert_awaited_once_with("requests", "2.31.0")

    assert dependency["scan_status"] == "COMPLETED"
    assert dependency["maintenance"]["maintenance_status"] == "ACTIVE"
    assert dependency["license"]["category"] == "PERMISSIVE"
    assert dependency["version_health"]["version_status"] == "OUTDATED"


@pytest.mark.asyncio
async def test_unpinned_dependency_still_gets_maintenance_and_license():
    """Unpinned dependencies should still receive available analysis."""

    with (
        patch(
            "app.services.scan_service.scan_package",
            new_callable=AsyncMock
        ) as mock_scan,
        patch(
            "app.services.scan_service.analyze_version",
            new_callable=AsyncMock
        ) as mock_version,
        patch(
            "app.services.scan_service.analyze_maintenance",
            new_callable=AsyncMock,
            return_value={"maintenance_status": "ACTIVE"}
        ) as mock_maintenance,
        patch(
            "app.services.scan_service.analyze_license",
            new_callable=AsyncMock,
            return_value={"category": "PERMISSIVE"}
        ) as mock_license
    ):

        result = await scan_requirements("requests>=2.0")

    dependency = result["dependencies"][0]

    mock_scan.assert_not_awaited()
    mock_version.assert_not_awaited()
    mock_maintenance.assert_awaited_once_with("requests")
    mock_license.assert_awaited_once_with("requests")

    assert dependency["scan_status"] == "SKIPPED_VERSION_NOT_EXACT"
    assert dependency["maintenance"]["maintenance_status"] == "ACTIVE"
    assert dependency["license"]["category"] == "PERMISSIVE"


@pytest.mark.asyncio
async def test_one_analyzer_failure_does_not_stop_other_analyses():
    """A maintenance API failure should not stop other analyzers."""

    with (
        patch(
            "app.services.scan_service.scan_package",
            new_callable=AsyncMock,
            return_value={
                "vulnerable": False,
                "vulnerability_count": 0,
                "vulnerabilities": []
            }
        ),
        patch(
            "app.services.scan_service.analyze_maintenance",
            new_callable=AsyncMock,
            side_effect=RuntimeError("PyPI unavailable")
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

    dependency = result["dependencies"][0]

    assert dependency["maintenance"]["status"] == "FAILED"
    assert dependency["license"]["category"] == "PERMISSIVE"
    assert dependency["version_health"]["version_status"] == "UP_TO_DATE"
    assert dependency["scan_status"] == "COMPLETED"
