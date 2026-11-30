
import re
from app.core.http_retry import request_with_retry

import httpx
from app.core.http_config import (
    create_http_timeout,
    OSV_READ_TIMEOUT,
)


OSV_API_URL = "https://api.osv.dev/v1/query"

MAX_PACKAGE_NAME_LENGTH = 200
MAX_VERSION_LENGTH = 128

PACKAGE_NAME_PATTERN = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*$"
)


def create_error_result(
    package_name: str,
    version: str,
    error_message: str,
) -> dict:
    """Create a consistent error response."""

    return {
        "package": package_name,
        "version": version,
        "error": error_message,
        "vulnerable": None,
        "vulnerability_count": None,
        "vulnerabilities": [],
    }


def validate_package_input(
    package_name: str,
    version: str,
) -> None:
    """Validate package name and version before making an API request."""

    if not isinstance(package_name, str):
        raise ValueError("Package name must be a string")

    if not isinstance(version, str):
        raise ValueError("Package version must be a string")

    if not package_name or package_name != package_name.strip():
        raise ValueError("Package name cannot be empty or contain surrounding whitespace")

    if len(package_name) > MAX_PACKAGE_NAME_LENGTH:
        raise ValueError("Package name exceeds the maximum allowed length")

    if not PACKAGE_NAME_PATTERN.fullmatch(package_name):
        raise ValueError("Invalid package name")

    if not version or version != version.strip():
        raise ValueError("Package version cannot be empty or contain surrounding whitespace")

    if len(version) > MAX_VERSION_LENGTH:
        raise ValueError("Package version exceeds the maximum allowed length")

    if any(ord(character) < 32 or ord(character) == 127 for character in version):
        raise ValueError("Package version contains invalid characters")


def extract_vulnerability(vulnerability: dict) -> dict:
    """Safely extract useful information from an OSV vulnerability."""

    severity = "UNKNOWN"

    severity_data = vulnerability.get("severity", [])

    if isinstance(severity_data, list):
        for item in severity_data:
            if not isinstance(item, dict):
                continue

            severity_type = item.get("type", "")
            severity_score = item.get("score", "UNKNOWN")

            if (
                isinstance(severity_type, str)
                and severity_type.upper().startswith("CVSS")
                and isinstance(severity_score, str)
            ):
                severity = severity_score
                break

    references = []

    reference_data = vulnerability.get("references", [])

    if isinstance(reference_data, list):
        for reference in reference_data:
            if not isinstance(reference, dict):
                continue

            url = reference.get("url")

            if isinstance(url, str) and url.startswith(("https://", "http://")):
                references.append(url)

    vulnerability_id = vulnerability.get("id")
    summary = vulnerability.get("summary")
    modified = vulnerability.get("modified")

    return {
        "id": vulnerability_id if isinstance(vulnerability_id, str) else None,
        "summary": (
            summary
            if isinstance(summary, str) and summary
            else "No summary available"
        ),
        "severity": severity,
        "modified": modified if isinstance(modified, str) else None,
        "references": references,
    }


async def scan_package(package_name: str, version: str) -> dict:
    """
    Check a specific Python package version against the OSV database.

    Returns vulnerability information or a structured error response.
    """

    try:
        validate_package_input(package_name, version)

    except ValueError as exc:
        return create_error_result(
            package_name,
            version,
            str(exc),
        )

    payload = {
        "package": {
            "name": package_name,
            "ecosystem": "PyPI",
        },
        "version": version,
    }

    try:
        async with httpx.AsyncClient(
    timeout=create_http_timeout(OSV_READ_TIMEOUT),
    follow_redirects=False,
) as client:

            response = await request_with_retry(
    client.post,
    OSV_API_URL,
    json=payload,
)

            response.raise_for_status()
            data = response.json()

        if not isinstance(data, dict):
            raise ValueError("OSV returned an invalid response")

        vulnerabilities = data.get("vulns", [])

        if not isinstance(vulnerabilities, list):
            raise ValueError("OSV returned an invalid vulnerabilities list")

        results = []

        for vulnerability in vulnerabilities:

            if not isinstance(vulnerability, dict):
                raise ValueError("OSV returned an invalid vulnerability entry")

            results.append(
                extract_vulnerability(vulnerability)
            )

        return {
            "package": package_name,
            "version": version,
            "vulnerable": len(results) > 0,
            "vulnerability_count": len(results),
            "vulnerabilities": results,
        }

    except httpx.HTTPError as exc:
        return create_error_result(
            package_name,
            version,
            str(exc),
        )

    except (ValueError, TypeError) as exc:
        return create_error_result(
            package_name,
            version,
            str(exc),
        )
