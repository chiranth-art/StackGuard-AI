
import httpx

from app.core.http_config import (
    create_http_timeout,
    PYPI_READ_TIMEOUT,
)
from app.core.http_retry import request_with_retry


PYPI_API_URL = "https://pypi.org/pypi/{package_name}/json"


# License classification rules
LICENSE_RULES = {
    "MIT": {
        "category": "PERMISSIVE",
        "risk_score": 0,
        "risk_level": "LOW",
        "description": "Permissive license with attribution requirements"
    },
    "BSD": {
        "category": "PERMISSIVE",
        "risk_score": 0,
        "risk_level": "LOW",
        "description": "Permissive license with notice requirements"
    },
    "APACHE": {
        "category": "PERMISSIVE",
        "risk_score": 0,
        "risk_level": "LOW",
        "description": "Permissive license with patent and notice provisions"
    },
    "ISC": {
        "category": "PERMISSIVE",
        "risk_score": 0,
        "risk_level": "LOW",
        "description": "Simple permissive license"
    },
    "MPL": {
        "category": "WEAK_COPYLEFT",
        "risk_score": 40,
        "risk_level": "MODERATE",
        "description": "File-level copyleft obligations may apply"
    },
    "LGPL": {
        "category": "WEAK_COPYLEFT",
        "risk_score": 50,
        "risk_level": "MODERATE",
        "description": "Library copyleft obligations may apply"
    },
    "GPL": {
        "category": "COPYLEFT",
        "risk_score": 70,
        "risk_level": "HIGH",
        "description": "Strong copyleft obligations may apply"
    },
    "AGPL": {
        "category": "COPYLEFT",
        "risk_score": 85,
        "risk_level": "HIGH",
        "description": "Network-use copyleft obligations may apply"
    },
    "UNLICENSE": {
        "category": "PUBLIC_DOMAIN",
        "risk_score": 0,
        "risk_level": "LOW",
        "description": "Public-domain dedication or equivalent"
    },
    "CC0": {
        "category": "PUBLIC_DOMAIN",
        "risk_score": 0,
        "risk_level": "LOW",
        "description": "Public-domain dedication"
    }
}


def classify_license(license_name: str) -> dict:
    """
    Classify a license using known license identifiers.

    Unknown licenses are not automatically considered unsafe.
    """

    if (
        not isinstance(license_name, str)
        or not license_name.strip()
    ):
        return {
            "license": "UNKNOWN",
            "category": "UNKNOWN",
            "risk_score": None,
            "risk_level": "UNKNOWN",
            "description": "License information is not available"
        }

    normalized = license_name.upper().strip()

    # Check specific identifiers before general identifiers.
    # This prevents AGPL and LGPL from being classified as GPL.

    if "AGPL" in normalized:
        key = "AGPL"

    elif "LGPL" in normalized:
        key = "LGPL"

    elif "GPL" in normalized:
        key = "GPL"

    elif (
        "MPL" in normalized
        or "MOZILLA PUBLIC LICENSE" in normalized
    ):
        key = "MPL"

    elif "APACHE" in normalized:
        key = "APACHE"

    elif "BSD" in normalized:
        key = "BSD"

    elif "MIT" in normalized:
        key = "MIT"

    elif "ISC" in normalized:
        key = "ISC"

    elif "UNLICENSE" in normalized:
        key = "UNLICENSE"

    elif "CC0" in normalized:
        key = "CC0"

    else:
        return {
            "license": license_name,
            "category": "UNKNOWN",
            "risk_score": None,
            "risk_level": "UNKNOWN",
            "description": (
                "License requires manual identification and review"
            )
        }

    return {
        "license": license_name,
        **LICENSE_RULES[key]
    }


def extract_license_from_pypi(data: object) -> str:
    """
    Extract license information from PyPI metadata.

    PyPI may provide license information through:
    1. info.license
    2. info.classifiers
    """

    if not isinstance(data, dict):
        return ""

    info = data.get("info", {})

    if not isinstance(info, dict):
        return ""

    license_name = info.get("license")

    if isinstance(license_name, str) and license_name.strip():
        return license_name

    classifiers = info.get("classifiers", [])

    if not isinstance(classifiers, list):
        return ""

    prefix = "License :: OSI Approved :: "

    for classifier in classifiers:

        if not isinstance(classifier, str):
            continue

        if classifier.startswith(prefix):
            extracted_name = classifier[len(prefix):]

            if extracted_name.strip():
                return extracted_name

    return ""


async def analyze_license(package_name: str) -> dict:
    """
    Retrieve package license information from PyPI
    and calculate its license risk classification.

    This is a heuristic classification, not legal advice.
    """

    try:
        async with httpx.AsyncClient(
            timeout=create_http_timeout(PYPI_READ_TIMEOUT)
        ) as client:

            response = await request_with_retry(
                client.get,
                PYPI_API_URL.format(package_name=package_name),
                allowed_status_codes={404},
            )

            # Package does not exist on PyPI.
            if response.status_code == 404:
                return {
                    "package": package_name,
                    **classify_license("")
                }

            data = response.json()

        license_name = extract_license_from_pypi(data)

        result = classify_license(license_name)

        return {
            "package": package_name,
            **result
        }

    except (
        httpx.HTTPError,
        ValueError,
        TypeError
    ) as exc:

        return {
            "package": package_name,
            "license": "UNKNOWN",
            "category": "UNKNOWN",
            "risk_score": None,
            "risk_level": "UNKNOWN",
            "description": f"PyPI request failed: {str(exc)}"
        }
