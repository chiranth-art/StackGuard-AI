
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from app.analyzers.maintenance_analyzer import analyze_maintenance


@pytest.mark.asyncio
async def test_active_package():
    """Test a package with a recent release."""

    recent_date = (
        datetime.now(timezone.utc) - timedelta(days=10)
    ).isoformat()

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "info": {
            "project_url": "https://example.com",
            "home_page": "https://example.com"
        },
        "releases": {
            "1.0.0": [
                {
                    "upload_time_iso_8601": recent_date
                }
            ]
        }
    }

    mock_client = AsyncMock()
    mock_client.get.return_value = mock_response
    mock_client.__aenter__.return_value = mock_client

    with patch(
        "app.analyzers.maintenance_analyzer.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await analyze_maintenance("example-package")

    assert result["maintenance_status"] == "ACTIVE"
    assert result["maintenance_score"] == 100
    assert result["days_since_last_release"] <= 10


@pytest.mark.asyncio
async def test_package_not_found():
    """Test handling of a package that does not exist."""

    mock_response = MagicMock()
    mock_response.status_code = 404

    mock_client = AsyncMock()
    mock_client.get.return_value = mock_response
    mock_client.__aenter__.return_value = mock_client

    with patch(
        "app.analyzers.maintenance_analyzer.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await analyze_maintenance("unknown-package")

    assert result["maintenance_status"] == "UNKNOWN"
    assert result["maintenance_score"] is None
    assert result["last_release"] is None


@pytest.mark.asyncio
async def test_package_without_release_dates():
    """Test handling of packages without valid release dates."""

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "info": {},
        "releases": {}
    }

    mock_client = AsyncMock()
    mock_client.get.return_value = mock_response
    mock_client.__aenter__.return_value = mock_client

    with patch(
        "app.analyzers.maintenance_analyzer.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await analyze_maintenance("example-package")

    assert result["maintenance_status"] == "UNKNOWN"
    assert result["maintenance_score"] is None


@pytest.mark.asyncio
async def test_pypi_connection_error():
    """Test handling of PyPI connection failures."""

    mock_client = AsyncMock()
    mock_client.__aenter__.side_effect = httpx.ConnectError(
        "Connection failed"
    )

    with patch(
        "app.analyzers.maintenance_analyzer.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await analyze_maintenance("example-package")

    assert result["maintenance_status"] == "UNKNOWN"
    assert result["maintenance_score"] is None
    assert "PyPI request failed" in result["reason"]
