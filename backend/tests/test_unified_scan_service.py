import asyncio
from unittest.mock import AsyncMock, patch

import pytest

from app.services.scan_service import (
    scan_requirements,
    MAX_DEPENDENCIES_PER_SCAN,
    DependencyLimitExceededError,
    MAX_CONCURRENT_SCANS,
    SCAN_QUEUE_TIMEOUT,
    ScanCapacityExceededError,
)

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

@pytest.mark.asyncio
async def test_project_summary_with_multiple_dependencies():
    """Project summary should aggregate vulnerability and risk results."""

    def mock_osv_result(package, version, vulnerabilities):
        return {
            "package": package,
            "version": version,
            "vulnerable": bool(vulnerabilities),
            "vulnerability_count": len(vulnerabilities),
            "vulnerabilities": vulnerabilities
        }

    async def mock_scan_package(package, version):
        if package == "requests":
            return mock_osv_result(
                package,
                version,
                [{"id": "CVE-2025-0001", "severity": "6.5"}]
            )

        return mock_osv_result(
            package,
            version,
            [
                {"id": "CVE-2025-0002", "severity": "9.0"},
                {"id": "CVE-2025-0003", "severity": "7.5"}
            ]
        )

    with (
        patch(
            "app.services.scan_service.scan_package",
            new_callable=AsyncMock,
            side_effect=mock_scan_package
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
        result = await scan_requirements(
            "requests==2.31.0\nurllib3==2.2.0"
        )

    summary = result["project_summary"]

    assert summary["total_dependencies"] == 2
    assert summary["scanned_dependencies"] == 2
    assert summary["skipped_dependencies"] == 0
    assert summary["failed_scans"] == 0

    assert summary["vulnerable_packages"] == 2
    assert summary["total_vulnerabilities"] == 3

    assert summary["project_risk_score"] == 95
    assert summary["project_risk_level"] == "CRITICAL"

    assert len(result["dependencies"]) == 2

@pytest.mark.asyncio
async def test_project_summary_when_one_vulnerability_scan_fails():
    """A failed vulnerability scan should not count as a successful scan."""

    async def mock_scan_package(package, version):
        if package == "requests":
            raise RuntimeError("OSV API unavailable")

        return {
            "package": package,
            "version": version,
            "vulnerable": False,
            "vulnerability_count": 0,
            "vulnerabilities": []
        }

    with (
        patch(
            "app.services.scan_service.scan_package",
            new_callable=AsyncMock,
            side_effect=mock_scan_package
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
        result = await scan_requirements(
            "requests==2.31.0\nurllib3==2.2.0"
        )

    summary = result["project_summary"]

    assert summary["total_dependencies"] == 2
    assert summary["scanned_dependencies"] == 1
    assert summary["failed_scans"] == 1
    assert summary["vulnerable_packages"] == 0
    assert summary["total_vulnerabilities"] == 0

    assert summary["project_risk_score"] == 0
    assert summary["project_risk_level"] == "SAFE"

    failed_dependency = result["dependencies"][0]

    assert failed_dependency["scan_status"] == "FAILED"
    assert failed_dependency["risk"]["risk_score"] is None
    assert failed_dependency["risk"]["risk_level"] == "UNKNOWN"

@pytest.mark.asyncio
async def test_project_health_summary_with_mixed_dependencies():
    """Health summaries should aggregate statuses across dependencies."""

    async def mock_maintenance(package):
        statuses = {
            "requests": "ACTIVE",
            "urllib3": "STALE",
            "numpy": "MODERATE"
        }
        return {"maintenance_status": statuses[package]}

    async def mock_license(package):
        categories = {
            "requests": "PERMISSIVE",
            "urllib3": "WEAK_COPYLEFT",
            "numpy": "UNKNOWN"
        }
        return {"category": categories[package]}

    async def mock_version(package, version):
        statuses = {
            "requests": "UP_TO_DATE",
            "urllib3": "OUTDATED"
        }
        return {"version_status": statuses[package]}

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
            side_effect=mock_maintenance
        ),
        patch(
            "app.services.scan_service.analyze_license",
            new_callable=AsyncMock,
            side_effect=mock_license
        ),
        patch(
            "app.services.scan_service.analyze_version",
            new_callable=AsyncMock,
            side_effect=mock_version
        )
    ):
        result = await scan_requirements(
            "requests==2.31.0\n"
            "urllib3==2.2.0\n"
            "numpy>=1.20"
        )

    summary = result["project_summary"]
    health = result["health_summary"]

    assert summary["total_dependencies"] == 3
    assert summary["scanned_dependencies"] == 2
    assert summary["skipped_dependencies"] == 1

    assert health["maintenance"] == {
        "active": 1,
        "moderate": 1,
        "low": 0,
        "stale": 1,
        "unknown": 0
    }

    assert health["licenses"] == {
        "permissive": 1,
        "weak_copyleft": 1,
        "copyleft": 0,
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
async def test_project_summary_when_all_dependencies_are_unpinned():
    """Project risk should be UNKNOWN when no vulnerability scans run."""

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
        ),
        patch(
            "app.services.scan_service.analyze_license",
            new_callable=AsyncMock,
            return_value={"category": "PERMISSIVE"}
        )
    ):
        result = await scan_requirements(
            "requests>=2.0\nnumpy>=1.20"
        )

    summary = result["project_summary"]
    health = result["health_summary"]

    mock_scan.assert_not_awaited()
    mock_version.assert_not_awaited()

    assert summary["total_dependencies"] == 2
    assert summary["scanned_dependencies"] == 0
    assert summary["skipped_dependencies"] == 2
    assert summary["failed_scans"] == 0

    assert summary["project_risk_score"] is None
    assert summary["project_risk_level"] == "UNKNOWN"

    assert health["versions"]["skipped"] == 2

    for dependency in result["dependencies"]:
        assert dependency["scan_status"] == "SKIPPED_VERSION_NOT_EXACT"
        assert dependency["risk"]["risk_level"] == "UNKNOWN"

@pytest.mark.asyncio
async def test_empty_requirements_returns_empty_project_summary():
    """An empty requirements file should return empty summaries."""

    with (
        patch(
            "app.services.scan_service.scan_package",
            new_callable=AsyncMock
        ) as mock_scan,
        patch(
            "app.services.scan_service.analyze_maintenance",
            new_callable=AsyncMock
        ) as mock_maintenance,
        patch(
            "app.services.scan_service.analyze_license",
            new_callable=AsyncMock
        ) as mock_license,
        patch(
            "app.services.scan_service.analyze_version",
            new_callable=AsyncMock
        ) as mock_version
    ):
        result = await scan_requirements("")

    summary = result["project_summary"]
    health = result["health_summary"]

    mock_scan.assert_not_awaited()
    mock_maintenance.assert_not_awaited()
    mock_license.assert_not_awaited()
    mock_version.assert_not_awaited()

    assert summary["total_dependencies"] == 0
    assert summary["scanned_dependencies"] == 0
    assert summary["skipped_dependencies"] == 0
    assert summary["failed_scans"] == 0
    assert summary["vulnerable_packages"] == 0
    assert summary["total_vulnerabilities"] == 0

    assert summary["project_risk_score"] is None
    assert summary["project_risk_level"] == "UNKNOWN"

    assert result["dependencies"] == []

    assert health["maintenance"]["unknown"] == 0
    assert health["licenses"]["unknown"] == 0
    assert health["versions"]["unknown"] == 0

@pytest.mark.asyncio
async def test_project_summary_when_all_vulnerability_scans_fail():
    """Project risk should be UNKNOWN when every vulnerability scan fails."""

    with (
        patch(
            "app.services.scan_service.scan_package",
            new_callable=AsyncMock,
            side_effect=RuntimeError("OSV API unavailable")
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
        result = await scan_requirements(
            "requests==2.31.0\nurllib3==2.2.0"
        )

    summary = result["project_summary"]

    assert summary["total_dependencies"] == 2
    assert summary["scanned_dependencies"] == 0
    assert summary["failed_scans"] == 2
    assert summary["vulnerable_packages"] == 0
    assert summary["total_vulnerabilities"] == 0

    assert summary["project_risk_score"] is None
    assert summary["project_risk_level"] == "UNKNOWN"

    for dependency in result["dependencies"]:
        assert dependency["scan_status"] == "FAILED"
        assert dependency["risk"]["risk_score"] is None
        assert dependency["risk"]["risk_level"] == "UNKNOWN"
@pytest.mark.asyncio
async def test_scan_accepts_maximum_dependency_count():
    """Exactly 100 dependencies should be accepted."""

    content = "\n".join(
        f"package-{index}"
        for index in range(MAX_DEPENDENCIES_PER_SCAN)
    )

    with (
        patch(
            "app.services.scan_service.analyze_maintenance",
            new_callable=AsyncMock,
            return_value={"maintenance_status": "ACTIVE"}
        ),
        patch(
            "app.services.scan_service.analyze_license",
            new_callable=AsyncMock,
            return_value={"category": "PERMISSIVE"}
        )
    ):
        result = await scan_requirements(content)

    assert result["project_summary"]["total_dependencies"] == 100
    assert len(result["dependencies"]) == 100


@pytest.mark.asyncio
async def test_scan_rejects_excessive_dependency_count():
    """More than 100 dependencies should be rejected."""

    content = "\n".join(
        f"package-{index}"
        for index in range(MAX_DEPENDENCIES_PER_SCAN + 1)
    )

    with (
        patch(
            "app.services.scan_service.analyze_maintenance",
            new_callable=AsyncMock
        ) as mock_maintenance,
        patch(
            "app.services.scan_service.analyze_license",
            new_callable=AsyncMock
        ) as mock_license
    ):
        with pytest.raises(
            DependencyLimitExceededError,
            match="maximum allowed is 100"
        ):
            await scan_requirements(content)

    mock_maintenance.assert_not_awaited()
    mock_license.assert_not_awaited()

@pytest.mark.asyncio
async def test_scan_service_limits_concurrent_scans(monkeypatch):
    """No more than three scans should execute simultaneously."""

    test_semaphore = asyncio.Semaphore(MAX_CONCURRENT_SCANS)

    monkeypatch.setattr(
        "app.services.scan_service.scan_semaphore",
        test_semaphore
    )

    started = asyncio.Event()
    release = asyncio.Event()

    active_scans = 0
    maximum_active_scans = 0

    async def controlled_scan(content):
        nonlocal active_scans, maximum_active_scans

        active_scans += 1
        maximum_active_scans = max(
            maximum_active_scans,
            active_scans
        )

        if active_scans == MAX_CONCURRENT_SCANS:
            started.set()

        try:
            await release.wait()
            return {"content": content}

        finally:
            active_scans -= 1

    with patch(
        "app.services.scan_service._run_scan",
        new_callable=AsyncMock,
        side_effect=controlled_scan
    ) as mock_scan:

        tasks = [
            asyncio.create_task(scan_requirements(f"scan-{index}"))
            for index in range(MAX_CONCURRENT_SCANS)
        ]

        await asyncio.wait_for(started.wait(), timeout=2)

        fourth_task = asyncio.create_task(
            scan_requirements("scan-four")
        )

        # Allow the fourth task to attempt semaphore acquisition.
        await asyncio.sleep(0)

        assert mock_scan.await_count == MAX_CONCURRENT_SCANS

        # Allow the active scans to finish.
        release.set()

        results = await asyncio.gather(*tasks, fourth_task)

    assert len(results) == MAX_CONCURRENT_SCANS + 1
    assert maximum_active_scans == MAX_CONCURRENT_SCANS
    assert mock_scan.await_count == MAX_CONCURRENT_SCANS + 1
@pytest.mark.asyncio
async def test_scan_service_rejects_when_capacity_timeout_expires(monkeypatch):
    """Reject a scan when all concurrency slots remain occupied."""

    test_semaphore = asyncio.Semaphore(MAX_CONCURRENT_SCANS)

    monkeypatch.setattr(
        "app.services.scan_service.scan_semaphore",
        test_semaphore
    )

    monkeypatch.setattr(
        "app.services.scan_service.SCAN_QUEUE_TIMEOUT",
        0.01
    )

    # Occupy all available scan slots.
    for _ in range(MAX_CONCURRENT_SCANS):
        await test_semaphore.acquire()

    try:
        with patch(
            "app.services.scan_service._run_scan",
            new_callable=AsyncMock
        ) as mock_scan:

            with pytest.raises(
                ScanCapacityExceededError,
                match="too many scans"
            ):
                await scan_requirements("requests==2.31.0")

            mock_scan.assert_not_awaited()

    finally:
        # Release all slots after the test.
        for _ in range(MAX_CONCURRENT_SCANS):
            test_semaphore.release()
@pytest.mark.asyncio
async def test_scan_service_releases_slot_after_scan_error(monkeypatch):
    """Ensure a failed scan releases its concurrency slot."""

    test_semaphore = asyncio.Semaphore(MAX_CONCURRENT_SCANS)

    monkeypatch.setattr(
        "app.services.scan_service.scan_semaphore",
        test_semaphore
    )

    with patch(
        "app.services.scan_service._run_scan",
        new_callable=AsyncMock,
        side_effect=RuntimeError("Simulated scan failure")
    ):
        with pytest.raises(RuntimeError, match="Simulated scan failure"):
            await scan_requirements("requests==2.31.0")

    # The failed scan must have released its slot.
    assert test_semaphore._value == MAX_CONCURRENT_SCANS