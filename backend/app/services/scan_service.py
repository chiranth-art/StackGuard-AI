
import asyncio

from app.analyzers.dependency_parser import parse_requirements
from app.analyzers.risk_engine import calculate_risk
from app.analyzers.maintenance_analyzer import analyze_maintenance
from app.analyzers.license_analyzer import analyze_license
from app.analyzers.version_analyzer import analyze_version
from app.integrations.osv_scanner import scan_package


async def run_analyzer(analyzer, *args):
    """
    Run an analyzer without allowing its failure
    to interrupt the complete dependency scan.
    """
    try:
        return await analyzer(*args)

    except Exception as exc:
        return {
            "error": str(exc),
            "status": "FAILED"
        }


async def scan_requirements(content: str) -> dict:
    """
    Run unified dependency analysis on requirements.txt.

    Includes:
    - Vulnerability detection
    - Vulnerability risk scoring
    - Maintenance analysis
    - License classification
    - Version health comparison
    """

    dependencies = parse_requirements(content)
    results = []

    for dependency in dependencies:

        name = dependency["name"]
        version = dependency["version"]
        is_exact = dependency["is_exact"] and bool(version)

        # Maintenance and license analysis do not
        # require an exact declared version.
        maintenance_task = run_analyzer(
            analyze_maintenance, name
        )

        license_task = run_analyzer(
            analyze_license, name
        )

        maintenance, license_result = await asyncio.gather(
            maintenance_task,
            license_task
        )

        # Default vulnerability and version results.
        vulnerability = {
            "scan_status": "SKIPPED_VERSION_NOT_EXACT",
            "vulnerable": None,
            "vulnerability_count": None,
            "vulnerabilities": [],
            "risk": {
                "risk_score": None,
                "risk_level": "UNKNOWN",
                "reason": "Exact declared version required for scanning"
            }
        }

        version_result = {
            "package": name,
            "declared_version": version,
            "latest_version": None,
            "version_status": "SKIPPED_VERSION_NOT_EXACT",
            "update_available": None,
            "versions_behind": None,
            "reason": "Exact declared version required for comparison"
        }

        if is_exact:

            # Run vulnerability and version analysis.
            osv_task = run_analyzer(scan_package, name, version)
            version_task = run_analyzer(
                analyze_version, name, version
            )

            scan_result, version_result = await asyncio.gather(
                osv_task,
                version_task
            )

            risk = calculate_risk(scan_result)

            vulnerability = {
                "scan_status": (
                    "FAILED" if scan_result.get("error")
                    else "COMPLETED"
                ),
                "vulnerable": scan_result.get("vulnerable"),
                "vulnerability_count": scan_result.get(
                    "vulnerability_count"
                ),
                "vulnerabilities": scan_result.get(
                    "vulnerabilities", []
                ),
                "risk": risk
            }

        # Assemble unified dependency result.
        results.append({
            **dependency,
            "scan_status": vulnerability["scan_status"],
            "vulnerable": vulnerability["vulnerable"],
            "vulnerability_count": vulnerability[
                "vulnerability_count"
            ],
            "vulnerabilities": vulnerability["vulnerabilities"],
            "risk": vulnerability["risk"],
            "maintenance": maintenance,
            "license": license_result,
            "version_health": version_result
        })

    
    # Project-level vulnerability summary.
    successfully_scanned = [
        package for package in results
        if package["scan_status"] == "COMPLETED"
    ]

    vulnerable_packages = [
        package for package in successfully_scanned
        if package["vulnerable"]
    ]

    total_vulnerabilities = sum(
        package["vulnerability_count"] or 0
        for package in successfully_scanned
    )

    scores = [
        package["risk"]["risk_score"]
        for package in successfully_scanned
        if package["risk"]["risk_score"] is not None
    ]

    if scores:
        project_risk_score = max(scores)

        if project_risk_score >= 80:
            project_risk_level = "CRITICAL"
        elif project_risk_score >= 60:
            project_risk_level = "HIGH"
        elif project_risk_score >= 30:
            project_risk_level = "MODERATE"
        elif project_risk_score > 0:
            project_risk_level = "LOW"
        else:
            project_risk_level = "SAFE"

    else:
        project_risk_score = None
        project_risk_level = "UNKNOWN"

    # Maintenance summary.
    maintenance_statuses = [
        package["maintenance"].get(
            "maintenance_status", "UNKNOWN"
        )
        for package in results
    ]

    maintenance_summary = {
        "active": maintenance_statuses.count("ACTIVE"),
        "moderate": maintenance_statuses.count("MODERATE"),
        "low": maintenance_statuses.count("LOW"),
        "stale": maintenance_statuses.count("STALE"),
        "unknown": maintenance_statuses.count("UNKNOWN")
    }

    # License summary.
    license_categories = [
        package["license"].get("category", "UNKNOWN")
        for package in results
    ]

    license_summary = {
        "permissive": license_categories.count("PERMISSIVE"),
        "weak_copyleft": license_categories.count("WEAK_COPYLEFT"),
        "copyleft": license_categories.count("COPYLEFT"),
        "public_domain": license_categories.count("PUBLIC_DOMAIN"),
        "unknown": license_categories.count("UNKNOWN")
    }

    # Version health summary.
    version_statuses = [
        package["version_health"].get(
            "version_status", "UNKNOWN"
        )
        for package in results
    ]

    version_summary = {
        "up_to_date": version_statuses.count("UP_TO_DATE"),
        "outdated": version_statuses.count("OUTDATED"),
        "ahead_of_pypi": version_statuses.count("AHEAD_OF_PYPI"),
        "skipped": version_statuses.count(
            "SKIPPED_VERSION_NOT_EXACT"
        ),
        "unknown": version_statuses.count("UNKNOWN"),
        "failed": sum(
            1 for package in results
            if package["version_health"].get("status") == "FAILED"
        )
    }

    return {
        "project_summary": {
            "total_dependencies": len(dependencies),
            "scanned_dependencies": len(successfully_scanned),
            "skipped_dependencies": sum(
                1 for package in results
                if package["scan_status"]
                == "SKIPPED_VERSION_NOT_EXACT"
            ),
            "failed_scans": sum(
                1 for package in results
                if package["scan_status"] == "FAILED"
            ),
            "vulnerable_packages": len(vulnerable_packages),
            "total_vulnerabilities": total_vulnerabilities,
            "project_risk_score": project_risk_score,
            "project_risk_level": project_risk_level
        },
        "health_summary": {
            "maintenance": maintenance_summary,
            "licenses": license_summary,
            "versions": version_summary
        },
        "dependencies": results
    }
