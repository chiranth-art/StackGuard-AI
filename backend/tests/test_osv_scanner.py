
from unittest.mock import AsyncMock, MagicMock, patch
from app.integrations.osv_scanner import parse_cvss_score
import httpx
import pytest

from app.integrations.osv_scanner import scan_package


def create_mock_client(response=None, error=None):
    """Create a mock async HTTP client without making network requests."""

    mock_client = MagicMock()
    mock_client.__aenter__ = AsyncMock(return_value=mock_client)
    mock_client.__aexit__ = AsyncMock(return_value=None)

    if error:
        mock_client.post = AsyncMock(side_effect=error)
    else:
        mock_client.post = AsyncMock(return_value=response)

    return mock_client


@pytest.mark.asyncio
async def test_package_with_vulnerabilities():
    response = MagicMock()
    response.raise_for_status = MagicMock()
    response.json = MagicMock(return_value={
        "vulns": [
            {
                "id": "GHSA-TEST-1234",
                "summary": "A test security vulnerability",
                "severity": [
                    {
                        "type": "CVSS_V3",
                        "score": "7.5"
                    }
                ],
                "modified": "2026-01-01T00:00:00Z",
                "references": [
                    {"url": "https://example.com/advisory"}
                ]
            }
        ]
    })

    mock_client = create_mock_client(response=response)

    with patch(
        "app.integrations.osv_scanner.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await scan_package("requests", "2.19.1")

    assert result["package"] == "requests"
    assert result["version"] == "2.19.1"
    assert result["vulnerable"] is True
    assert result["vulnerability_count"] == 1
    assert result["vulnerabilities"][0]["id"] == "GHSA-TEST-1234"


@pytest.mark.asyncio
async def test_package_without_vulnerabilities():
    response = MagicMock()
    response.raise_for_status = MagicMock()
    response.json = MagicMock(return_value={"vulns": []})

    mock_client = create_mock_client(response=response)

    with patch(
        "app.integrations.osv_scanner.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await scan_package("numpy", "1.26.4")

    assert result["package"] == "numpy"
    assert result["version"] == "1.26.4"
    assert result["vulnerable"] is False
    assert result["vulnerability_count"] == 0
    assert result["vulnerabilities"] == []


@pytest.mark.asyncio
async def test_osv_connection_error():
    mock_client = create_mock_client(
        error=httpx.ConnectError("Connection failed")
    )

    with patch(
        "app.integrations.osv_scanner.httpx.AsyncClient",
        return_value=mock_client
    ), patch(
        "app.core.http_retry.asyncio.sleep",
        new_callable=AsyncMock,
    ):
        result = await scan_package("requests", "2.19.1")

    assert result["package"] == "requests"
    assert result["version"] == "2.19.1"
    assert result["error"] == "Connection failed"
    assert result["vulnerable"] is None
    assert result["vulnerability_count"] is None
    assert result["vulnerabilities"] == []
    assert mock_client.post.call_count == 3


# --------------------------------------------------
# OSV scanner security tests
# --------------------------------------------------

@pytest.mark.asyncio
async def test_rejects_invalid_package_name():
    result = await scan_package("../requests", "2.19.1")

    assert result["error"] == "Invalid package name"
    assert result["vulnerable"] is None
    assert result["vulnerabilities"] == []


@pytest.mark.asyncio
async def test_rejects_empty_package_name():
    result = await scan_package("", "2.19.1")

    assert "Package name cannot be empty" in result["error"]
    assert result["vulnerable"] is None


@pytest.mark.asyncio
async def test_rejects_empty_version():
    result = await scan_package("requests", "")

    assert "Package version cannot be empty" in result["error"]
    assert result["vulnerable"] is None


@pytest.mark.asyncio
async def test_rejects_invalid_osv_response():
    response = MagicMock()
    response.raise_for_status = MagicMock()
    response.json = MagicMock(return_value=["unexpected", "data"])

    mock_client = create_mock_client(response=response)

    with patch(
        "app.integrations.osv_scanner.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await scan_package("requests", "2.19.1")

    assert "invalid response" in result["error"]
    assert result["vulnerable"] is None


@pytest.mark.asyncio
async def test_rejects_invalid_vulnerabilities_list():
    response = MagicMock()
    response.raise_for_status = MagicMock()
    response.json = MagicMock(return_value={
        "vulns": "unexpected data"
    })

    mock_client = create_mock_client(response=response)

    with patch(
        "app.integrations.osv_scanner.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await scan_package("requests", "2.19.1")

    assert "invalid vulnerabilities list" in result["error"]
    assert result["vulnerable"] is None


@pytest.mark.asyncio
async def test_handles_malformed_vulnerability_fields():
    response = MagicMock()
    response.raise_for_status = MagicMock()
    response.json = MagicMock(return_value={
        "vulns": ["unexpected vulnerability entry"]
    })

    mock_client = create_mock_client(response=response)

    with patch(
        "app.integrations.osv_scanner.httpx.AsyncClient",
        return_value=mock_client
    ):
        result = await scan_package("requests", "2.19.1")

    assert "invalid vulnerability entry" in result["error"]
    assert result["vulnerable"] is None


@pytest.mark.parametrize(
    "package_name, version, expected_error",
    [
        (123, "1.0.0", "Package name must be a string"),
        ("requests", 123, "Package version must be a string"),
        (
            "a" * 201,
            "1.0.0",
            "Package name exceeds the maximum allowed length",
        ),
        (
            "requests",
            "1" * 129,
            "Package version exceeds the maximum allowed length",
        ),
        (
            "requests",
            "1.0.0\ninvalid",
            "Package version contains invalid characters",
        ),
    ],
)
@pytest.mark.asyncio
async def test_rejects_invalid_package_input_types_and_lengths(
    package_name,
    version,
    expected_error,
):
    result = await scan_package(package_name, version)

    assert result["error"] == expected_error
    assert result["vulnerable"] is None
    assert result["vulnerabilities"] == []


@pytest.mark.asyncio
async def test_handles_non_dictionary_severity_item():
    response = MagicMock()
    response.json.return_value = {
        "vulns": [
            {
                "id": "GHSA-TEST",
                "severity": ["invalid-severity"],
                "references": [],
            }
        ]
    }
    response.raise_for_status.return_value = None

    mock_client = create_mock_client(response=response)

    with patch(
        "app.integrations.osv_scanner.httpx.AsyncClient",
        return_value=mock_client,
    ):
        result = await scan_package("requests", "2.31.0")

    assert result["vulnerable"] is True
    assert result["vulnerabilities"][0]["severity"] == "UNKNOWN"


@pytest.mark.asyncio
async def test_handles_non_dictionary_reference_item():
    response = MagicMock()
    response.json.return_value = {
        "vulns": [
            {
                "id": "GHSA-TEST",
                "severity": [],
                "references": ["invalid-reference"],
            }
        ]
    }
    response.raise_for_status.return_value = None

    mock_client = create_mock_client(response=response)

    with patch(
        "app.integrations.osv_scanner.httpx.AsyncClient",
        return_value=mock_client,
    ):
        result = await scan_package("requests", "2.31.0")

    assert result["vulnerable"] is True
    assert result["vulnerabilities"][0]["references"] == []


@pytest.mark.asyncio
async def test_osv_read_timeout():
    mock_client = create_mock_client(
        error=httpx.ReadTimeout("Read timed out")
    )

    with patch(
        "app.integrations.osv_scanner.httpx.AsyncClient",
        return_value=mock_client
    ), patch(
        "app.core.http_retry.asyncio.sleep",
        new_callable=AsyncMock,
    ):
        result = await scan_package("requests", "2.19.1")

    assert result["package"] == "requests"
    assert result["version"] == "2.19.1"
    assert result["error"] == "Read timed out"
    assert result["vulnerable"] is None
    assert result["vulnerability_count"] is None
    assert result["vulnerabilities"] == []
    assert mock_client.post.call_count == 3


# --------------------------------------------------
# OSV retry tests
# --------------------------------------------------

@pytest.mark.asyncio
async def test_osv_retries_after_connection_error():
    response = MagicMock()
    response.status_code = 200
    response.raise_for_status.return_value = None
    response.json.return_value = {"vulns": []}

    mock_client = create_mock_client(response=response)
    mock_client.post = AsyncMock(
        side_effect=[
            httpx.ConnectError("Connection failed"),
            response,
        ]
    )

    with patch(
        "app.integrations.osv_scanner.httpx.AsyncClient",
        return_value=mock_client,
    ), patch(
        "app.core.http_retry.asyncio.sleep",
        new_callable=AsyncMock,
    ):
        result = await scan_package("requests", "2.19.1")

    assert result["vulnerable"] is False
    assert result["vulnerability_count"] == 0
    assert mock_client.post.call_count == 2


@pytest.mark.asyncio
async def test_osv_retries_after_server_error():
    failed_response = MagicMock()
    failed_response.status_code = 503

    successful_response = MagicMock()
    successful_response.status_code = 200
    successful_response.raise_for_status.return_value = None
    successful_response.json.return_value = {"vulns": []}

    mock_client = create_mock_client(response=successful_response)
    mock_client.post = AsyncMock(
        side_effect=[
            failed_response,
            successful_response,
        ]
    )

    with patch(
        "app.integrations.osv_scanner.httpx.AsyncClient",
        return_value=mock_client,
    ), patch(
        "app.core.http_retry.asyncio.sleep",
        new_callable=AsyncMock,
    ):
        result = await scan_package("requests", "2.19.1")

    assert result["vulnerable"] is False
    assert result["vulnerability_count"] == 0
    assert mock_client.post.call_count == 2
@pytest.mark.asyncio
async def test_osv_retry_exhaustion():
    failed_response = MagicMock()
    failed_response.status_code = 503
    failed_response.raise_for_status.side_effect = (
        httpx.HTTPStatusError(
            "503 Service Unavailable",
            request=MagicMock(),
            response=MagicMock(),
        )
    )

    mock_client = create_mock_client(response=failed_response)

    with patch(
        "app.integrations.osv_scanner.httpx.AsyncClient",
        return_value=mock_client,
    ), patch(
        "app.core.http_retry.asyncio.sleep",
        new_callable=AsyncMock,
    ):
        result = await scan_package("requests", "2.19.1")

    assert result["package"] == "requests"
    assert result["version"] == "2.19.1"
    assert result["vulnerable"] is None
    assert result["vulnerability_count"] is None
    assert result["error"] == "503 Service Unavailable"
    assert mock_client.post.call_count == 3
# --------------------------------------------------
# CVSS severity parsing tests
# --------------------------------------------------

def test_parse_cvss_v3_vector():
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

    assert parse_cvss_score("CVSS_V3", vector) == "9.8"


def test_parse_cvss_v4_vector():
    vector = (
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/"
        "VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    )

    assert parse_cvss_score("CVSS_V4", vector) == "9.3"


def test_parse_cvss_v2_vector():
    vector = "AV:N/AC:L/Au:N/C:C/I:C/A:C"

    assert parse_cvss_score("CVSS_V2", vector) == "10.0"


def test_parse_invalid_cvss_vector():
    assert parse_cvss_score("CVSS_V3", "invalid-vector") == "UNKNOWN"


def test_parse_numeric_cvss_score():
    assert parse_cvss_score("CVSS_V3", "7.5") == "7.5"    