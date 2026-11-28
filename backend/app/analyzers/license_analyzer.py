
import httpx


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

    if not license_name or not license_name.strip():
        return {
            "license": "UNKNOWN",
            "category": "UNKNOWN",
            "risk_score": None,
            "risk_level": "UNKNOWN",
            "description": "License information is not available"
        }

    normalized = license_name.upper().strip()

    # Check specific identifiers before general identifiers
    if "AGPL" in normalized:
        key = "AGPL"

    elif "LGPL" in normalized:
        key = "LGPL"

    elif "GPL" in normalized:
        key = "GPL"

    elif "MPL" in normalized:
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
            "description": "License requires manual identification and review"
        }

    return {
        "license": license_name,
        **LICENSE_RULES[key]
    }


async def analyze_license(package_name: str) -> dict:
    """
    Retrieve package license information from PyPI
    and calculate its license risk classification.
    """

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:

            response = await client.get(
                PYPI_API_URL.format(package_name=package_name)
            )

            if response.status_code == 404:
                return {
                    "package": package_name,
                    **classify_license("")
                }

            response.raise_for_status()
            data = response.json()

        info = data.get("info", {})

        # PyPI may provide license information in different fields
        license_name = info.get("license")

        if not license_name:
            classifiers = info.get("classifiers", [])

            for classifier in classifiers:
                prefix = "License :: OSI Approved :: "

                if classifier.startswith(prefix):
                    license_name = classifier[len(prefix):]
                    break

        if not license_name:
            license_name = ""

        result = classify_license(license_name)

        return {
            "package": package_name,
            **result
        }

    except httpx.HTTPError as exc:
        return {
            "package": package_name,
            "license": "UNKNOWN",
            "category": "UNKNOWN",
            "risk_score": None,
            "risk_level": "UNKNOWN",
            "description": f"PyPI request failed: {str(exc)}"
        }
