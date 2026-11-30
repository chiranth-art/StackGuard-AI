from app.core.http_config import MAX_RETRY_ATTEMPTS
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

@pytest.mark.asyncio
@pytest.mark.parametrize(
    "days_ago, expected_status, expected_score",
    [
        (200, "MODERATE", 75),
        (500, "LOW", 50),
        (800, "STALE", 20),
    ],
)
async def test_maintenance_status_by_release_age(
    days_ago,
    expected_status,
    expected_score
):
    """Test maintenance classifications for older releases."""

    release_date = (
        datetime.now(timezone.utc) - timedelta(days=days_ago)
    ).isoformat()

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "info": {},
        "releases": {
            "1.0.0": [
                {"upload_time_iso_8601": release_date}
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

    assert result["maintenance_status"] == expected_status
    assert result["maintenance_score"] == expected_score


@pytest.mark.asyncio
async def test_release_dates_missing_and_invalid():
    """Test handling of missing and malformed release timestamps."""

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "info": {},
        "releases": {
            "1.0.0": [
                {},
                {"upload_time_iso_8601": "invalid-date"}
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

    assert result["maintenance_status"] == "UNKNOWN"
    assert result["maintenance_score"] is None
    assert result["reason"] == "No valid release dates available"


@pytest.mark.asyncio
async def test_release_timestamp_without_timezone():
    """Test that timestamps without timezone information use UTC."""

    release_date = (
        datetime.now(timezone.utc) - timedelta(days=5)
    ).strftime("%Y-%m-%dT%H:%M:%S")

    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "info": {},
        "releases": {
            "1.0.0": [
                {"upload_time_iso_8601": release_date}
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
    assert "+00:00" in result["last_release"]


@pytest.mark.asyncio
async def test_pypi_http_status_error():
    """Test handling of HTTP errors returned by PyPI."""

    request = httpx.Request(
        "GET",
        "https://pypi.org/pypi/example-package/json"
    )

    response = httpx.Response(
        500,
        request=request
    )

    mock_response = MagicMock()
    mock_response.status_code = 500
    mock_response.raise_for_status.side_effect = (
        httpx.HTTPStatusError(
            "PyPI server error",
            request=request,
            response=response
        )
    )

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
    assert "PyPI request failed" in result["reason"]
@pytest.mark.asyncio
async def test_pypi_read_timeout():
    """Test handling of PyPI response read timeouts."""

    mock_client = AsyncMock()
    mock_client.get.side_effect = httpx.ReadTimeout(
        "Read timed out"
    )
    mock_client.__aenter__.return_value = mock_client

    with patch(
        "app.analyzers.maintenance_analyzer.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await analyze_maintenance("example-package")

    assert result["maintenance_status"] == "UNKNOWN"
    assert result["maintenance_score"] is None
    assert "PyPI request failed" in result["reason"]
    assert "Read timed out" in result["reason"]

@pytest.mark.asyncio
async def test_pypi_server_error_retries_and_succeeds():
    """Test that a temporary PyPI 503 error is retried."""

    request = httpx.Request(
        "GET",
        "https://pypi.org/pypi/example-package/json"
    )

    retry_response = httpx.Response(503, request=request)

    success_response = httpx.Response(
        200,
        request=request,
        json={"info": {}, "releases": {}}
    )

    mock_client = AsyncMock()
    mock_client.get.side_effect = [
        retry_response,
        success_response
    ]
    mock_client.__aenter__.return_value = mock_client

    with patch(
        "app.analyzers.maintenance_analyzer.httpx.AsyncClient",
        return_value=mock_client
    ), patch(
        "app.core.http_retry.asyncio.sleep",
        new_callable=AsyncMock
    ):
        result = await analyze_maintenance("example-package")

    assert mock_client.get.call_count == 2
    assert result["maintenance_status"] == "UNKNOWN"
    assert result["reason"] == "No valid release dates available"


@pytest.mark.asyncio
async def test_pypi_connection_error_retries_and_succeeds():
    """Test that a connection error is retried."""

    request = httpx.Request(
        "GET",
        "https://pypi.org/pypi/example-package/json"
    )

    success_response = httpx.Response(
        200,
        request=request,
        json={"info": {}, "releases": {}}
    )

    mock_client = AsyncMock()
    mock_client.get.side_effect = [
        httpx.ConnectError("Connection failed"),
        success_response
    ]
    mock_client.__aenter__.return_value = mock_client

    with patch(
        "app.analyzers.maintenance_analyzer.httpx.AsyncClient",
        return_value=mock_client
    ), patch(
        "app.core.http_retry.asyncio.sleep",
        new_callable=AsyncMock
    ):
        result = await analyze_maintenance("example-package")

    assert mock_client.get.call_count == 2
    assert result["maintenance_status"] == "UNKNOWN"
    assert result["reason"] == "No valid release dates available"


@pytest.mark.asyncio
async def test_pypi_server_error_stops_after_max_retries():
    """Test that retries stop after the configured maximum attempts."""

    request = httpx.Request(
        "GET",
        "https://pypi.org/pypi/example-package/json"
    )

    server_error_response = httpx.Response(
        503,
        request=request
    )

    mock_client = AsyncMock()
    mock_client.get.return_value = server_error_response
    mock_client.__aenter__.return_value = mock_client

    with patch(
        "app.analyzers.maintenance_analyzer.httpx.AsyncClient",
        return_value=mock_client
    ), patch(
        "app.core.http_retry.asyncio.sleep",
        new_callable=AsyncMock
    ):
        result = await analyze_maintenance("example-package")

    assert mock_client.get.call_count == MAX_RETRY_ATTEMPTS
    assert result["maintenance_status"] == "UNKNOWN"
    assert "PyPI request failed" in result["reason"]
