
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from app.analyzers.license_analyzer import (
    analyze_license,
    classify_license
)


def test_mit_license():
    result = classify_license("MIT")

    assert result["category"] == "PERMISSIVE"
    assert result["risk_score"] == 0
    assert result["risk_level"] == "LOW"


def test_apache_license():
    result = classify_license("Apache-2.0")

    assert result["category"] == "PERMISSIVE"
    assert result["risk_score"] == 0


def test_gpl_license():
    result = classify_license("GPL-3.0")

    assert result["category"] == "COPYLEFT"
    assert result["risk_score"] == 70
    assert result["risk_level"] == "HIGH"


def test_agpl_license():
    result = classify_license("AGPL-3.0")

    assert result["category"] == "COPYLEFT"
    assert result["risk_score"] == 85


def test_lgpl_license():
    result = classify_license("LGPL-3.0")

    assert result["category"] == "WEAK_COPYLEFT"
    assert result["risk_score"] == 50


def test_unknown_license():
    result = classify_license("Custom License")

    assert result["category"] == "UNKNOWN"
    assert result["risk_score"] is None
    assert result["risk_level"] == "UNKNOWN"


def test_empty_license():
    result = classify_license("")

    assert result["category"] == "UNKNOWN"
    assert result["risk_score"] is None


@pytest.mark.asyncio
async def test_live_package_metadata():
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "info": {
            "license": "MIT",
            "classifiers": []
        }
    }

    mock_client = AsyncMock()
    mock_client.get.return_value = mock_response
    mock_client.__aenter__.return_value = mock_client

    with patch(
        "app.analyzers.license_analyzer.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await analyze_license("example-package")

    assert result["package"] == "example-package"
    assert result["license"] == "MIT"
    assert result["category"] == "PERMISSIVE"
    assert result["risk_score"] == 0


@pytest.mark.asyncio
async def test_license_from_classifier():
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "info": {
            "license": "",
            "classifiers": [
                "License :: OSI Approved :: GNU General Public License v3 (GPLv3)"
            ]
        }
    }

    mock_client = AsyncMock()
    mock_client.get.return_value = mock_response
    mock_client.__aenter__.return_value = mock_client

    with patch(
        "app.analyzers.license_analyzer.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await analyze_license("example-package")

    assert result["category"] == "COPYLEFT"
    assert result["risk_score"] == 70


@pytest.mark.asyncio
async def test_package_not_found():
    mock_response = MagicMock()
    mock_response.status_code = 404

    mock_client = AsyncMock()
    mock_client.get.return_value = mock_response
    mock_client.__aenter__.return_value = mock_client

    with patch(
        "app.analyzers.license_analyzer.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await analyze_license("unknown-package")

    assert result["category"] == "UNKNOWN"
    assert result["risk_score"] is None


@pytest.mark.asyncio
async def test_pypi_connection_error():
    mock_client = AsyncMock()
    mock_client.__aenter__.side_effect = httpx.ConnectError(
        "Connection failed"
    )

    with patch(
        "app.analyzers.license_analyzer.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await analyze_license("example-package")

    assert result["category"] == "UNKNOWN"
    assert result["risk_score"] is None
    assert "PyPI request failed" in result["description"]
