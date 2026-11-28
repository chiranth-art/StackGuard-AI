
from unittest.mock import AsyncMock, patch

import pytest

from app.services.repository_service import scan_github_repository


@pytest.mark.asyncio
async def test_scan_github_repository_success():
    """Test successful GitHub repository scanning."""

    repository_url = "https://github.com/fastapi/fastapi"

    requirements_text = (
        "fastapi==0.115.0\n"
        "requests==2.32.0"
    )

    mock_scan_result = {
        "project_summary": {
            "total_dependencies": 2,
            "scanned_dependencies": 2,
            "skipped_dependencies": 0,
            "failed_scans": 0,
            "vulnerable_packages": 0,
            "total_vulnerabilities": 0,
            "project_risk_score": 0,
            "project_risk_level": "SAFE"
        },
        "health_summary": {
            "maintenance": {
                "active": 2,
                "moderate": 0,
                "low": 0,
                "stale": 0,
                "unknown": 0
            },
            "licenses": {
                "permissive": 2,
                "weak_copyleft": 0,
                "copyleft": 0,
                "public_domain": 0,
                "unknown": 0
            },
            "versions": {
                "up_to_date": 2,
                "outdated": 0,
                "ahead_of_pypi": 0,
                "skipped": 0,
                "unknown": 0,
                "failed": 0
            }
        },
        "dependencies": []
    }

    with patch(
        "app.services.repository_service.fetch_requirements_file",
        new_callable=AsyncMock,
        return_value=requirements_text
    ) as mock_fetch:

        with patch(
            "app.services.repository_service.scan_requirements",
            new_callable=AsyncMock,
            return_value=mock_scan_result
        ) as mock_scan:

            result = await scan_github_repository(
                repository_url
            )

    # Verify repository metadata
    assert result["repository"]["owner"] == "fastapi"
    assert result["repository"]["name"] == "fastapi"
    assert result["repository"]["url"] == repository_url
    assert result["repository"]["dependency_file"] == "requirements.txt"

    # Verify analysis results
    assert result["project_summary"] == mock_scan_result["project_summary"]
    assert result["health_summary"] == mock_scan_result["health_summary"]
    assert result["dependencies"] == []

    # Verify GitHub retrieval and scanning calls
    mock_fetch.assert_awaited_once_with(repository_url)
    mock_scan.assert_awaited_once_with(requirements_text)


@pytest.mark.asyncio
async def test_scan_github_repository_rejects_invalid_url():
    """Test rejection of an invalid repository URL."""

    with pytest.raises(ValueError, match="Only HTTPS"):
        await scan_github_repository(
            "http://github.com/fastapi/fastapi"
        )


@pytest.mark.asyncio
async def test_scan_github_repository_retrieval_failure():
    """Test handling of GitHub dependency retrieval failures."""

    repository_url = "https://github.com/fastapi/fastapi"

    with patch(
        "app.services.repository_service.fetch_requirements_file",
        new_callable=AsyncMock,
        side_effect=ValueError("requirements.txt is empty")
    ) as mock_fetch:

        with patch(
            "app.services.repository_service.scan_requirements",
            new_callable=AsyncMock
        ) as mock_scan:

            with pytest.raises(ValueError, match="empty"):
                await scan_github_repository(repository_url)

            mock_scan.assert_not_awaited()

    mock_fetch.assert_awaited_once_with(repository_url)


@pytest.mark.asyncio
async def test_scan_github_repository_analysis_failure():
    """Test handling of analysis pipeline failures."""

    repository_url = "https://github.com/fastapi/fastapi"

    requirements_text = "fastapi==0.115.0"

    with patch(
        "app.services.repository_service.fetch_requirements_file",
        new_callable=AsyncMock,
        return_value=requirements_text
    ):

        with patch(
            "app.services.repository_service.scan_requirements",
            new_callable=AsyncMock,
            side_effect=RuntimeError("Analysis failed")
        ) as mock_scan:

            with pytest.raises(RuntimeError, match="Analysis failed"):
                await scan_github_repository(repository_url)

            mock_scan.assert_awaited_once_with(requirements_text)

@pytest.mark.asyncio
async def test_scan_github_repository_rejects_non_string_requirements():
    """Reject an unexpected non-string GitHub response."""

    repository_url = "https://github.com/fastapi/fastapi"

    with patch(
        "app.services.repository_service.fetch_requirements_file",
        new_callable=AsyncMock,
        return_value=None,
    ):
        with pytest.raises(ValueError, match="invalid requirements.txt"):
            await scan_github_repository(repository_url)


@pytest.mark.asyncio
async def test_scan_github_repository_rejects_empty_requirements():
    """Reject empty or whitespace-only requirements content."""

    repository_url = "https://github.com/fastapi/fastapi"

    with patch(
        "app.services.repository_service.fetch_requirements_file",
        new_callable=AsyncMock,
        return_value="   \n   ",
    ):
        with pytest.raises(ValueError, match="empty"):
            await scan_github_repository(repository_url)


@pytest.mark.asyncio
async def test_scan_github_repository_rejects_invalid_analysis_response():
    """Reject an invalid response from the analysis pipeline."""

    repository_url = "https://github.com/fastapi/fastapi"

    with patch(
        "app.services.repository_service.fetch_requirements_file",
        new_callable=AsyncMock,
        return_value="fastapi==0.115.0",
    ):
        with patch(
            "app.services.repository_service.scan_requirements",
            new_callable=AsyncMock,
            return_value=[],
        ):
            with pytest.raises(
                RuntimeError,
                match="invalid response",
            ):
                await scan_github_repository(repository_url)
