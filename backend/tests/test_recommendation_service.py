
from app.services.recommendation_service import generate_recommendations


def sample_dependency():
    return {
        "name": "requests",
        "version": "2.28.0",
        "version_constraint": "==2.28.0",
        "is_exact": True,
        "scan_status": "COMPLETED",
        "vulnerable": False,
        "vulnerability_count": 0,
        "vulnerabilities": [],
        "risk": {
            "risk_score": 0,
            "risk_level": "SAFE",
            "reason": "No known vulnerabilities detected",
        },
        "maintenance": {
            "maintenance_status": "ACTIVE",
            "days_since_last_release": 30,
        },
        "license": {
            "license": "Apache-2.0",
            "category": "PERMISSIVE",
        },
        "version_health": {
            "version_status": "UP_TO_DATE",
            "latest_version": "2.28.0",
        },
    }


def sample_scan(dependencies=None):
    return {
        "project_summary": {},
        "health_summary": {},
        "dependencies": dependencies or [],
    }


def test_empty_scan_returns_no_recommendations():
    result = generate_recommendations(sample_scan())

    assert result["summary"]["total_recommendations"] == 0
    assert result["recommendations"] == []


def test_detects_critical_vulnerability():
    dependency = sample_dependency()
    dependency["vulnerable"] = True
    dependency["vulnerability_count"] = 1
    dependency["risk"] = {
        "risk_score": 95,
        "risk_level": "CRITICAL",
    }
    dependency["vulnerabilities"] = [
        {"id": "CVE-2026-12345"}
    ]

    result = generate_recommendations(sample_scan([dependency]))

    security = [
        item for item in result["recommendations"]
        if item["category"] == "SECURITY"
    ]

    assert len(security) == 1
    assert security[0]["priority"] == "CRITICAL"
    assert "CVE-2026-12345" in security[0]["evidence"][2]


def test_detects_outdated_dependency():
    dependency = sample_dependency()
    dependency["version_health"] = {
        "version_status": "OUTDATED",
        "latest_version": "2.32.0",
        "reason": "A newer version is available",
    }

    result = generate_recommendations(sample_scan([dependency]))

    version_items = [
        item for item in result["recommendations"]
        if item["category"] == "VERSION"
    ]

    assert len(version_items) == 1
    assert version_items[0]["priority"] == "MEDIUM"
    assert "2.32.0" in version_items[0]["recommended_action"]


def test_detects_stale_maintenance_status():
    dependency = sample_dependency()
    dependency["maintenance"] = {
        "maintenance_status": "STALE",
        "days_since_last_release": 900,
    }

    result = generate_recommendations(sample_scan([dependency]))

    maintenance_items = [
        item for item in result["recommendations"]
        if item["category"] == "MAINTENANCE"
    ]

    assert len(maintenance_items) == 1
    assert maintenance_items[0]["priority"] == "MEDIUM"


def test_flags_copyleft_license_for_review():
    dependency = sample_dependency()
    dependency["license"] = {
        "license": "GPL-3.0",
        "category": "COPYLEFT",
    }

    result = generate_recommendations(sample_scan([dependency]))

    license_items = [
        item for item in result["recommendations"]
        if item["category"] == "LICENSE"
    ]

    assert len(license_items) == 1
    assert "license" in license_items[0]["title"].lower()


def test_flags_unknown_license():
    dependency = sample_dependency()
    dependency["license"] = {
        "license": "UNKNOWN",
        "category": "UNKNOWN",
    }

    result = generate_recommendations(sample_scan([dependency]))

    license_items = [
        item for item in result["recommendations"]
        if item["category"] == "LICENSE"
    ]

    assert len(license_items) == 1
    assert license_items[0]["priority"] == "LOW"


def test_flags_dependency_without_exact_version():
    dependency = sample_dependency()
    dependency["version"] = None
    dependency["version_constraint"] = ">=2.0"
    dependency["is_exact"] = False
    dependency["scan_status"] = "SKIPPED_VERSION_NOT_EXACT"
    dependency["vulnerable"] = None
    dependency["vulnerability_count"] = None

    result = generate_recommendations(sample_scan([dependency]))

    coverage_items = [
        item for item in result["recommendations"]
        if item["category"] == "SCAN_COVERAGE"
    ]

    assert len(coverage_items) == 1
    assert coverage_items[0]["priority"] == "MEDIUM"


def test_recommendations_are_sorted_by_priority():
    dependency = sample_dependency()
    dependency["vulnerable"] = True
    dependency["vulnerability_count"] = 1
    dependency["risk"] = {
        "risk_score": 95,
        "risk_level": "CRITICAL",
    }
    dependency["version_health"] = {
        "version_status": "OUTDATED",
        "latest_version": "2.32.0",
    }
    dependency["maintenance"] = {
        "maintenance_status": "STALE",
        "days_since_last_release": 900,
    }

    result = generate_recommendations(sample_scan([dependency]))

    priorities = [
        item["priority"]
        for item in result["recommendations"]
    ]

    assert priorities == sorted(
        priorities,
        key=lambda priority: {
            "CRITICAL": 1,
            "HIGH": 2,
            "MEDIUM": 3,
            "LOW": 4,
        }[priority],
    )
    assert result["summary"]["total_recommendations"] == 3
    assert result["summary"]["critical"] == 1
    assert result["summary"]["medium"] == 2


def test_flags_failed_vulnerability_scan():
    dependency = sample_dependency()
    dependency["scan_status"] = "FAILED"
    dependency["vulnerable"] = None
    dependency["vulnerability_count"] = None
    dependency["risk"] = {
        "risk_score": None,
        "risk_level": "UNKNOWN",
    }

    result = generate_recommendations(sample_scan([dependency]))

    coverage_items = [
        item for item in result["recommendations"]
        if item["category"] == "SCAN_COVERAGE"
    ]

    assert len(coverage_items) == 1
    assert coverage_items[0]["priority"] == "MEDIUM"
    assert "failed" in coverage_items[0]["reason"].lower()
    assert "unknown" in " ".join(
        coverage_items[0]["evidence"]
    ).lower()
