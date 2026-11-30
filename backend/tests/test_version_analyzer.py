
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from app.analyzers.version_analyzer import analyze_version


def create_mock_client(response):
    mock_client = AsyncMock()
    mock_client.get.return_value = response
    mock_client.__aenter__.return_value = mock_client
    return mock_client


def create_response(data, status_code=200):
    response = MagicMock()
    response.status_code = status_code
    response.json.return_value = data
    return response


@pytest.mark.asyncio
async def test_outdated_package():
    """Test detection of an outdated package."""

    response = create_response({
        "info": {"version": "2.0.0"},
        "releases": {
            "1.0.0": [],
            "2.0.0": []
        }
    })

    mock_client = create_mock_client(response)

    with patch(
        "app.analyzers.version_analyzer.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await analyze_version("example", "1.0.0")

    assert result["version_status"] == "OUTDATED"
    assert result["update_available"] is True
    assert result["latest_version"] == "2.0.0"


@pytest.mark.asyncio
async def test_up_to_date_package():
    """Test detection of an up-to-date package."""

    response = create_response({
        "info": {"version": "2.0.0"},
        "releases": {
            "2.0.0": []
        }
    })

    mock_client = create_mock_client(response)

    with patch(
        "app.analyzers.version_analyzer.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await analyze_version("example", "2.0.0")

    assert result["version_status"] == "UP_TO_DATE"
    assert result["update_available"] is False
    assert result["versions_behind"] == 0


@pytest.mark.asyncio
async def test_installed_version_ahead_of_pypi():
    """Test when installed version is newer than PyPI."""

    response = create_response({
        "info": {"version": "2.0.0"},
        "releases": {
            "2.0.0": []
        }
    })

    mock_client = create_mock_client(response)

    with patch(
        "app.analyzers.version_analyzer.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await analyze_version("example", "3.0.0")

    assert result["version_status"] == "AHEAD_OF_PYPI"
    assert result["update_available"] is False


@pytest.mark.asyncio
async def test_invalid_installed_version():
    """Test rejection of an invalid installed version."""

    result = await analyze_version("example", "invalid-version")

    assert result["version_status"] == "UNKNOWN"
    assert result["update_available"] is None
    assert result["reason"] == (
        "Installed version is invalid or unsupported"
    )


@pytest.mark.asyncio
async def test_package_not_found():
    """Test handling of a package missing from PyPI."""

    response = create_response({}, status_code=404)
    mock_client = create_mock_client(response)

    with patch(
        "app.analyzers.version_analyzer.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await analyze_version("unknown-package", "1.0.0")

    assert result["version_status"] == "UNKNOWN"
    assert result["latest_version"] is None
    assert result["reason"] == "Package was not found on PyPI"


@pytest.mark.asyncio
async def test_missing_latest_version():
    """Test handling of missing PyPI version information."""

    response = create_response({
        "info": {},
        "releases": {}
    })

    mock_client = create_mock_client(response)

    with patch(
        "app.analyzers.version_analyzer.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await analyze_version("example", "1.0.0")

    assert result["version_status"] == "UNKNOWN"
    assert result["reason"] == (
        "Latest version information is unavailable"
    )


@pytest.mark.asyncio
async def test_latest_stable_version_is_selected():
    """Test that a stable version is preferred over a prerelease."""

    response = create_response({
        "info": {"version": "3.0.0rc1"},
        "releases": {
            "1.0.0": [],
            "2.0.0": [],
            "3.0.0rc1": []
        }
    })

    mock_client = create_mock_client(response)

    with patch(
        "app.analyzers.version_analyzer.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await analyze_version("example", "1.0.0")

    assert result["latest_version"] == "2.0.0"
    assert result["version_status"] == "OUTDATED"


@pytest.mark.asyncio
async def test_invalid_latest_version():
    """Test handling of an invalid latest version returned by PyPI."""

    response = create_response({
        "info": {"version": "invalid-version"},
        "releases": {}
    })

    mock_client = create_mock_client(response)

    with patch(
        "app.analyzers.version_analyzer.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await analyze_version("example", "1.0.0")

    assert result["version_status"] == "UNKNOWN"
    assert result["reason"] == (
        "PyPI returned an invalid latest version"
    )


@pytest.mark.asyncio
async def test_invalid_version_in_release_list():
    """Test skipping invalid versions in the PyPI release list."""

    response = create_response({
        "info": {"version": "2.0.0"},
        "releases": {
            "invalid-version": [],
            "1.0.0": [],
            "2.0.0": []
        }
    })

    mock_client = create_mock_client(response)

    with patch(
        "app.analyzers.version_analyzer.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await analyze_version("example", "1.0.0")

    assert result["latest_version"] == "2.0.0"
    assert result["version_status"] == "OUTDATED"


@pytest.mark.asyncio
async def test_pypi_connection_error():
    """Test handling of PyPI connection failures."""

    mock_client = AsyncMock()
    mock_client.__aenter__.side_effect = httpx.ConnectError(
        "Connection failed"
    )

    with patch(
        "app.analyzers.version_analyzer.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await analyze_version("example", "1.0.0")

    assert result["version_status"] == "UNKNOWN"
    assert result["update_available"] is None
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
        "app.analyzers.version_analyzer.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await analyze_version("example", "1.0.0")

    assert result["version_status"] == "UNKNOWN"
    assert result["update_available"] is None
    assert "PyPI request failed" in result["reason"]
    assert "Read timed out" in result["reason"]    