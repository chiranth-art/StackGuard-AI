
from datetime import datetime, timezone

import httpx
from app.core.http_config import (
    create_http_timeout,
    PYPI_READ_TIMEOUT,
)
from app.core.http_retry import request_with_retry


PYPI_API_URL = "https://pypi.org/pypi/{package_name}/json"


async def analyze_maintenance(package_name: str) -> dict:
    """
    Analyze the maintenance health of a Python package using PyPI metadata.

    This is a basic maintenance indicator, not a definitive judgment
    about whether a project is actively maintained.
    """

    try:
        async with httpx.AsyncClient(
            timeout=create_http_timeout(PYPI_READ_TIMEOUT)
        ) as client:
            response = await request_with_retry(
                client.get,
                PYPI_API_URL.format(package_name=package_name),
            )

            # Package does not exist on PyPI
            if response.status_code == 404:
                return {
                    "package": package_name,
                    "maintenance_status": "UNKNOWN",
                    "maintenance_score": None,
                    "last_release": None,
                    "days_since_last_release": None,
                    "reason": "Package was not found on PyPI"
                }

            response.raise_for_status()
            data = response.json()

        info = data.get("info", {})
        releases = data.get("releases", {})

        # Collect valid release timestamps
        release_dates = []

        for release_files in releases.values():
            for release_file in release_files:
                upload_time = release_file.get("upload_time_iso_8601")

                if not upload_time:
                    continue

                try:
                    release_date = datetime.fromisoformat(
                        upload_time.replace("Z", "+00:00")
                    )

                    if release_date.tzinfo is None:
                        release_date = release_date.replace(
                            tzinfo=timezone.utc
                        )

                    release_dates.append(release_date)

                except ValueError:
                    continue

        # No release dates available
        if not release_dates:
            return {
                "package": package_name,
                "maintenance_status": "UNKNOWN",
                "maintenance_score": None,
                "last_release": None,
                "days_since_last_release": None,
                "reason": "No valid release dates available"
            }

        latest_release = max(release_dates)

        current_time = datetime.now(timezone.utc)

        days_since_release = max(
            0,
            (current_time - latest_release).days
        )

        # Calculate a maintenance score from 0 to 100
        if days_since_release <= 180:
            score = 100
            status = "ACTIVE"
            reason = "A release was published within the last 6 months"

        elif days_since_release <= 365:
            score = 75
            status = "MODERATE"
            reason = "No release in the last 6 months, but one within a year"

        elif days_since_release <= 730:
            score = 50
            status = "LOW"
            reason = "No release in the last year"

        else:
            score = 20
            status = "STALE"
            reason = "No release in more than 2 years"

        return {
            "package": package_name,
            "maintenance_status": status,
            "maintenance_score": score,
            "last_release": latest_release.isoformat(),
            "days_since_last_release": days_since_release,
            "reason": reason,
            "project_url": info.get("project_url"),
            "homepage": info.get("home_page")
        }

    except httpx.HTTPError as exc:
        return {
            "package": package_name,
            "maintenance_status": "UNKNOWN",
            "maintenance_score": None,
            "last_release": None,
            "days_since_last_release": None,
            "reason": f"PyPI request failed: {str(exc)}"
        }
