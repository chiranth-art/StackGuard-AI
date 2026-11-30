
import httpx

from packaging.version import InvalidVersion, Version
from app.core.http_config import (
    create_http_timeout,
    PYPI_READ_TIMEOUT,
)


PYPI_API_URL = "https://pypi.org/pypi/{package_name}/json"


async def analyze_version(
    package_name: str,
    installed_version: str
) -> dict:
    """
    Compare an installed package version with the latest
    stable version available on PyPI.
    """

    base_result = {
        "package": package_name,
        "installed_version": installed_version,
        "latest_version": None,
        "version_status": "UNKNOWN",
        "update_available": None,
        "versions_behind": None,
        "reason": None
    }

    # Validate installed version
    try:
        installed = Version(installed_version)

    except (InvalidVersion, TypeError):
        return {
            **base_result,
            "reason": "Installed version is invalid or unsupported"
        }

    try:
        async with httpx.AsyncClient(
    timeout=create_http_timeout(PYPI_READ_TIMEOUT)
) as client:
            response = await client.get(
                PYPI_API_URL.format(package_name=package_name)
            )

            if response.status_code == 404:
                return {
                    **base_result,
                    "reason": "Package was not found on PyPI"
                }

            response.raise_for_status()
            data = response.json()

        info = data.get("info", {})

        latest_version_string = info.get("version")

        if not latest_version_string:
            return {
                **base_result,
                "reason": "Latest version information is unavailable"
            }

        try:
            latest = Version(latest_version_string)

        except InvalidVersion:
            return {
                **base_result,
                "reason": "PyPI returned an invalid latest version"
            }

        # Ignore a latest pre-release if a stable release
        # can be found in the available PyPI releases.
        releases = data.get("releases", {})

        stable_versions = []

        for version_string in releases:
            try:
                candidate = Version(version_string)

                if not candidate.is_prerelease and not candidate.is_devrelease:
                    stable_versions.append(candidate)

            except InvalidVersion:
                continue

        if stable_versions:
            latest = max(stable_versions)

        # Compare installed and latest versions
        if installed == latest:
            status = "UP_TO_DATE"
            update_available = False
            versions_behind = 0
            reason = "Installed version matches the latest stable version"

        elif installed < latest:
            status = "OUTDATED"
            update_available = True
            versions_behind = None
            reason = "A newer stable version is available"

        else:
            status = "AHEAD_OF_PYPI"
            update_available = False
            versions_behind = None
            reason = "Installed version is newer than the latest stable PyPI version"

        return {
            **base_result,
            "latest_version": str(latest),
            "version_status": status,
            "update_available": update_available,
            "versions_behind": versions_behind,
            "reason": reason
        }

    except httpx.HTTPError as exc:
        return {
            **base_result,
            "reason": f"PyPI request failed: {str(exc)}"
        }
