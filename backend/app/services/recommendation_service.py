
PRIORITY_ORDER = {
    "CRITICAL": 1,
    "HIGH": 2,
    "MEDIUM": 3,
    "LOW": 4,
}


def _add_recommendation(
    recommendations: list,
    package: str,
    category: str,
    priority: str,
    title: str,
    reason: str,
    action: str,
    evidence: list,
):
    recommendations.append({
        "package": package,
        "category": category,
        "priority": priority,
        "title": title,
        "reason": reason,
        "recommended_action": action,
        "evidence": evidence,
    })


def generate_recommendations(scan_result: dict) -> dict:
    """
    Generate rule-based recommendations from StackGuard AI scan results.

    Recommendations are based only on evidence returned by the
    existing dependency analysis pipeline.
    """

    recommendations = []

    dependencies = scan_result.get("dependencies", [])

    for dependency in dependencies:
        package = dependency.get("name", "Unknown package")

        risk = dependency.get("risk") or {}
        maintenance = dependency.get("maintenance") or {}
        license_result = dependency.get("license") or {}
        version_health = dependency.get("version_health") or {}

        # 1. Security recommendations
        if (
            dependency.get("scan_status") == "COMPLETED"
            and (
                dependency.get("vulnerable") is True
                or (dependency.get("vulnerability_count") or 0) > 0
            )
        ):
            risk_level = risk.get("risk_level", "UNKNOWN")

            priority = {
                "CRITICAL": "CRITICAL",
                "HIGH": "HIGH",
                "MODERATE": "MEDIUM",
                "LOW": "LOW",
            }.get(risk_level, "MEDIUM")

            vulnerabilities = dependency.get("vulnerabilities", [])
            vulnerability_ids = [
                item.get("id")
                for item in vulnerabilities
                if item.get("id")
            ]

            _add_recommendation(
                recommendations,
                package,
                "SECURITY",
                priority,
                "Review and resolve known vulnerabilities",
                (
                    f"{package} has "
                    f"{dependency.get('vulnerability_count', 0)} "
                    "known vulnerability finding(s)."
                ),
                (
                    "Review the vulnerability advisories and identify "
                    "a patched compatible version before upgrading."
                ),
                [
                    f"Risk level: {risk_level}",
                    f"Risk score: {risk.get('risk_score')}",
                    f"Vulnerability IDs: {', '.join(vulnerability_ids) or 'Not provided'}",
                ],
            )

        # 2. Version recommendations
        if version_health.get("version_status") == "OUTDATED":
            latest_version = version_health.get("latest_version")

            action = (
                f"Review compatibility and consider upgrading to "
                f"version {latest_version}."
                if latest_version
                else "Review available releases and consider a compatible upgrade."
            )

            _add_recommendation(
                recommendations,
                package,
                "VERSION",
                "MEDIUM",
                "Review outdated dependency version",
                version_health.get(
                    "reason",
                    f"{package} is behind the latest available release."
                ),
                action,
                [
                    f"Declared version: {dependency.get('version')}",
                    f"Latest version: {latest_version or 'Unknown'}",
                ],
            )

        # 3. Maintenance recommendations
        if maintenance.get("maintenance_status") == "STALE":
            _add_recommendation(
                recommendations,
                package,
                "MAINTENANCE",
                "MEDIUM",
                "Review package maintenance status",
                (
                    f"{package} has a stale release-recency indicator "
                    "according to the maintenance analyzer."
                ),
                (
                    "Review the project's recent activity, issue history "
                    "and release plans. Consider alternatives only if "
                    "the package no longer meets project requirements."
                ),
                [
                    f"Maintenance status: {maintenance.get('maintenance_status')}",
                    f"Days since last release: {maintenance.get('days_since_last_release')}",
                ],
            )

        # 4. License recommendations
        license_category = license_result.get("category", "UNKNOWN")

        if license_category in ("COPYLEFT", "WEAK_COPYLEFT"):
            _add_recommendation(
                recommendations,
                package,
                "LICENSE",
                "MEDIUM",
                "Review package license obligations",
                (
                    f"{package} is classified as {license_category}. "
                    "This may involve conditions on distribution or use."
                ),
                (
                    "Review the package's actual license text and "
                    "check compatibility with your project's distribution "
                    "and licensing requirements."
                ),
                [
                    f"License: {license_result.get('license', 'UNKNOWN')}",
                    f"License category: {license_category}",
                ],
            )

        elif license_category == "UNKNOWN":
            _add_recommendation(
                recommendations,
                package,
                "LICENSE",
                "LOW",
                "Verify package license information",
                (
                    f"Reliable license classification is unavailable "
                    f"for {package}."
                ),
                (
                    "Check the package repository and published license "
                    "text before using or distributing the dependency."
                ),
                [
                    f"License metadata: {license_result.get('license', 'UNKNOWN')}",
                ],
            )


        # 5. Scan coverage recommendations
        scan_status = dependency.get("scan_status")

        if scan_status in (
            "SKIPPED_VERSION_NOT_EXACT",
            "FAILED",
        ):
            if scan_status == "FAILED":
                reason = (
                    f"{package} could not be checked for vulnerabilities "
                    "because the vulnerability scan failed."
                )
                action = (
                    "Retry the vulnerability scan later. Verify the "
                    "dependency against a trusted vulnerability database "
                    "before considering it safe."
                )
                evidence = [
                    "Vulnerability scan: failed",
                    "Vulnerability status: unknown",
                ]
            else:
                reason = (
                    f"{package} could not be checked for vulnerabilities "
                    "because its declared version is not exact."
                )
                action = (
                    "Resolve the dependency to a specific version using "
                    "a lockfile or resolved dependency list, then scan "
                    "that version."
                )
                evidence = [
                    f"Version constraint: {dependency.get('version_constraint', 'unspecified')}",
                    "Vulnerability scan: skipped",
                ]

            _add_recommendation(
                recommendations,
                package,
                "SCAN_COVERAGE",
                "MEDIUM",
                "Improve vulnerability scan coverage",
                reason,
                action,
                evidence,
            )


    # Sort recommendations by priority.
    recommendations.sort(
        key=lambda item: PRIORITY_ORDER.get(item["priority"], 99)
    )

    summary = {
        "total_recommendations": len(recommendations),
        "critical": sum(
            item["priority"] == "CRITICAL" for item in recommendations
        ),
        "high": sum(
            item["priority"] == "HIGH" for item in recommendations
        ),
        "medium": sum(
            item["priority"] == "MEDIUM" for item in recommendations
        ),
        "low": sum(
            item["priority"] == "LOW" for item in recommendations
        ),
    }

    return {
        "summary": summary,
        "recommendations": recommendations,
    }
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