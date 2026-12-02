import asyncio
import logging
import uuid
from io import BytesIO
from unittest.mock import AsyncMock, patch

import httpx
import pytest
from fastapi import HTTPException, UploadFile
from fastapi.testclient import TestClient
from starlette.datastructures import UploadFile as StarletteUploadFile
from starlette.middleware.body_limit import RequestBodyLimitMiddleware
from starlette.requests import Request
from starlette.responses import Response
from main import (
    MAX_UPLOAD_REQUEST_SIZE,
    app,
    limiter,
    upload_requirements,
    DependencyLimitExceededError,
    ScanCapacityExceededError,
)
# --------------------------------------------------
# Test client and shared fixtures
# --------------------------------------------------

client = TestClient(app)


@pytest.fixture(autouse=True)
def reset_rate_limits():
    """Reset rate-limit counters before and after every test."""

    limiter.reset()
    yield
    limiter.reset()


def create_test_request():
    """Create a minimal Starlette request for direct endpoint testing."""

    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/api/v1/scans/upload",
        "raw_path": b"/api/v1/scans/upload",
        "query_string": b"",
        "headers": [(b"host", b"testserver")],
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
    }

    return Request(scope)


# --------------------------------------------------
# Shared mock response for dependency scanning
# --------------------------------------------------

def sample_scan_result():
    """Return a sample dependency scan response."""

    return {
        "project_summary": {
            "total_dependencies": 1,
            "scanned_dependencies": 1,
            "skipped_dependencies": 0,
            "failed_scans": 0,
            "vulnerable_packages": 0,
            "total_vulnerabilities": 0,
            "project_risk_score": 0,
            "project_risk_level": "SAFE"
        },
        "health_summary": {
            "maintenance": {
                "active": 1,
                "moderate": 0,
                "low": 0,
                "stale": 0,
                "unknown": 0
            },
            "licenses": {
                "permissive": 1,
                "weak_copyleft": 0,
                "copyleft": 0,
                "public_domain": 0,
                "unknown": 0
            },
            "versions": {
                "up_to_date": 1,
                "outdated": 0,
                "ahead_of_pypi": 0,
                "skipped": 0,
                "unknown": 0,
                "failed": 0
            }
        },
        "dependencies": [
            {
                "name": "requests",
                "version": "2.19.1",
                "is_exact": True,
                "scan_status": "COMPLETED",
                "vulnerable": False,
                "vulnerability_count": 0,
                "vulnerabilities": [],
                "risk": {
                    "risk_score": 0,
                    "risk_level": "SAFE",
                    "reason": "No known vulnerabilities detected"
                },
                "maintenance": {
                    "maintenance_status": "ACTIVE"
                },
                "license": {
                    "category": "PERMISSIVE"
                },
                "version_health": {
                    "version_status": "UP_TO_DATE"
                }
            }
        ]
    }


def repository_scan_mock_result():
    """Return a sample GitHub repository scan response."""

    return {
        "repository": {
            "owner": "fastapi",
            "name": "fastapi",
            "url": "https://github.com/fastapi/fastapi",
            "dependency_file": "requirements.txt"
        },
        **sample_scan_result()
    }


# --------------------------------------------------
# Requirements upload API tests
# --------------------------------------------------

def test_valid_requirements_upload():
    """Test successful upload and complete frontend API response."""

    mock_result = sample_scan_result()

    with patch(
        "main.scan_requirements",
        new_callable=AsyncMock,
        return_value=mock_result
    ) as mock_scan:

        response = client.post(
            "/api/v1/scans/upload",
            files={
                "file": (
                    "requirements.txt",
                    b"requests==2.19.1",
                    "text/plain"
                )
            }
        )

    assert response.status_code == 200

    data = response.json()

    # Verify project summary
    assert data["project_summary"] == mock_result["project_summary"]

    # Verify health summary
    assert data["health_summary"] == mock_result["health_summary"]

    # Verify dependency details
    assert len(data["dependencies"]) == 1

    dependency = data["dependencies"][0]

    assert dependency["name"] == "requests"
    assert dependency["version"] == "2.19.1"
    assert dependency["is_exact"] is True
    assert dependency["scan_status"] == "COMPLETED"
    assert dependency["vulnerable"] is False
    assert dependency["vulnerability_count"] == 0

    # Verify nested analysis results
    assert dependency["risk"]["risk_level"] == "SAFE"
    assert dependency["maintenance"]["maintenance_status"] == "ACTIVE"
    assert dependency["license"]["category"] == "PERMISSIVE"
    assert dependency["version_health"]["version_status"] == "UP_TO_DATE"

    # Verify Pydantic-added default fields
    assert "operator" in dependency
    assert "version_constraint" in dependency

    # Verify scan service invocation
    mock_scan.assert_awaited_once_with("requests==2.19.1")


def test_rejects_incorrect_filename():
    """Test rejection of incorrect filenames."""

    response = client.post(
        "/api/v1/scans/upload",
        files={
            "file": (
                "packages.txt",
                b"requests==2.19.1",
                "text/plain"
            )
        }
    )

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "Please upload a file named requirements.txt"
    )


@pytest.mark.parametrize(
    "filename",
    [
        "../requirements.txt",
        "../../requirements.txt",
        "/tmp/requirements.txt",
        "requirements.txt.exe",
        "REQUIREMENTS.TXT",
    ],
)
def test_rejects_malicious_or_noncanonical_filenames(filename):
    """Reject path traversal and noncanonical uploaded filenames."""

    with patch(
        "main.scan_requirements",
        new_callable=AsyncMock,
    ) as mock_scan:

        response = client.post(
            "/api/v1/scans/upload",
            files={
                "file": (
                    filename,
                    b"requests==2.32.0",
                    "text/plain",
                )
            },
        )

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "Please upload a file named requirements.txt"
    )

    mock_scan.assert_not_awaited()


@pytest.mark.asyncio
async def test_upload_closes_file_when_filename_is_invalid():
    """Verify that uploaded files are closed after filename validation fails."""

    mock_file = AsyncMock()
    mock_file.filename = "packages.txt"
    request = create_test_request()

    with pytest.raises(HTTPException) as exc_info:
        await upload_requirements(
            request=request,
            response=Response(),
            file=mock_file
        )

    assert exc_info.value.status_code == 400
    mock_file.close.assert_awaited_once()


def test_rejects_empty_file():
    """Test rejection of empty files."""

    response = client.post(
        "/api/v1/scans/upload",
        files={
            "file": (
                "requirements.txt",
                b"",
                "text/plain"
            )
        }
    )

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "The uploaded requirements.txt file is empty"
    )


def test_rejects_invalid_utf8():
    """Test rejection of invalid UTF-8 content."""

    response = client.post(
        "/api/v1/scans/upload",
        files={
            "file": (
                "requirements.txt",
                b"\xff\xfe\xfa",
                "text/plain"
            )
        }
    )

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "File must contain valid UTF-8 text"
    )


def test_rejects_file_larger_than_one_mb():
    """Test rejection of files larger than 1 MB."""

    large_content = b"a" * (1024 * 1024 + 1)

    response = client.post(
        "/api/v1/scans/upload",
        files={
            "file": (
                "requirements.txt",
                large_content,
                "text/plain"
            )
        }
    )

    assert response.status_code == 413
    assert response.json()["detail"] == (
        "File size exceeds the 1 MB limit"
    )


def test_large_upload_reads_only_one_mb_plus_one_byte():
    """Verify that oversized uploads are rejected after a bounded read."""

    original_read = StarletteUploadFile.read
    read_sizes = []

    async def tracked_read(self, size=-1):
        read_sizes.append(size)
        return await original_read(self, size)

    with patch.object(StarletteUploadFile, "read", tracked_read):
        response = client.post(
            "/api/v1/scans/upload",
            files={
                "file": (
                    "requirements.txt",
                    b"a" * (1024 * 1024 + 100),
                    "text/plain"
                )
            }
        )

    assert response.status_code == 413
    assert response.json()["detail"] == (
        "File size exceeds the 1 MB limit"
    )

    assert read_sizes == [1024 * 1024 + 1]


def test_upload_rejects_missing_filename():
    """Test rejection when the uploaded filename is missing."""

    response = client.post(
        "/api/v1/scans/upload",
        files={
            "file": (
                None,
                b"requests==2.19.1",
                "text/plain"
            )
        }
    )

    assert response.status_code == 422


def test_upload_handles_analysis_failure():
    """Test handling of an unexpected analysis pipeline failure."""

    test_client = TestClient(
        app,
        raise_server_exceptions=False
    )

    with patch(
        "main.scan_requirements",
        new_callable=AsyncMock,
        side_effect=RuntimeError("Analysis failed")
    ):
        response = test_client.post(
            "/api/v1/scans/upload",
            files={
                "file": (
                    "requirements.txt",
                    b"requests==2.19.1",
                    "text/plain"
                )
            }
        )

    assert response.status_code == 500
    assert "Analysis failed" not in response.text


def test_upload_closes_file_when_analysis_fails():
    """Ensure uploaded files are closed when dependency analysis raises an error."""

    uploaded_file = UploadFile(
        file=BytesIO(b"requests==2.32.0"),
        filename="requirements.txt"
    )
    request = create_test_request()

    async def run_test():
        with patch(
            "main.scan_requirements",
            new_callable=AsyncMock,
            side_effect=RuntimeError("Analysis failed")
        ):
            with pytest.raises(RuntimeError, match="Analysis failed"):
                await upload_requirements(
                    request=request,
                    response=Response(),
                    file=uploaded_file
                )

    asyncio.run(run_test())

    assert uploaded_file.file.closed


# --------------------------------------------------
# GitHub repository scanning API tests
# --------------------------------------------------

def test_successful_github_repository_scan():
    """Test successful GitHub repository scanning."""

    mock_result = repository_scan_mock_result()

    with patch(
        "main.scan_github_repository",
        new_callable=AsyncMock,
        return_value=mock_result
    ) as mock_scan:

        response = client.post(
            "/api/v1/scans/github",
            json={
                "repository_url": "https://github.com/fastapi/fastapi"
            }
        )

    assert response.status_code == 200

    data = response.json()

    # Verify repository information
    assert data["repository"]["owner"] == "fastapi"
    assert data["repository"]["name"] == "fastapi"
    assert data["repository"]["url"] == (
        "https://github.com/fastapi/fastapi"
    )
    assert data["repository"]["dependency_file"] == "requirements.txt"

    # Verify project summary
    assert data["project_summary"]["total_dependencies"] == 1
    assert data["project_summary"]["project_risk_level"] == "SAFE"

    # Verify dependency details
    assert len(data["dependencies"]) == 1
    assert data["dependencies"][0]["name"] == "requests"

    # Verify service invocation
    mock_scan.assert_awaited_once()


def test_github_scan_rejects_non_github_url():
    """Test rejection of URLs that do not belong to GitHub."""

    with patch(
        "main.scan_github_repository",
        new_callable=AsyncMock,
        side_effect=ValueError(
            "Only github.com repository URLs are allowed"
        )
    ) as mock_scan:

        response = client.post(
            "/api/v1/scans/github",
            json={
                "repository_url": "https://example.com/fastapi/fastapi"
            }
        )

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "Only github.com repository URLs are allowed"
    )

    mock_scan.assert_awaited_once()


def test_github_scan_rejects_invalid_url_format():
    """Test rejection of malformed repository URLs."""

    with patch(
        "main.scan_github_repository",
        new_callable=AsyncMock
    ) as mock_scan:

        response = client.post(
            "/api/v1/scans/github",
            json={
                "repository_url": "not-a-valid-url"
            }
        )

    assert response.status_code == 422
    mock_scan.assert_not_awaited()


def test_github_scan_handles_missing_repository():
    """Test handling of a missing repository or requirements file."""

    request = httpx.Request(
        "GET",
        "https://api.github.com/repos/fastapi/fastapi/contents/requirements.txt"
    )

    error_response = httpx.Response(
        404,
        request=request
    )

    github_error = httpx.HTTPStatusError(
        "Not found",
        request=request,
        response=error_response
    )

    with patch(
        "main.scan_github_repository",
        new_callable=AsyncMock,
        side_effect=github_error
    ):

        response = client.post(
            "/api/v1/scans/github",
            json={
                "repository_url": "https://github.com/fastapi/fastapi"
            }
        )

    assert response.status_code == 404
    assert "not found" in response.json()["detail"].lower()


def test_github_scan_handles_connection_error():
    """Test handling of GitHub API connection failures."""

    request = httpx.Request(
        "GET",
        "https://api.github.com"
    )

    connection_error = httpx.ConnectError(
        "Connection failed",
        request=request
    )

    with patch(
        "main.scan_github_repository",
        new_callable=AsyncMock,
        side_effect=connection_error
    ):

        response = client.post(
            "/api/v1/scans/github",
            json={
                "repository_url": "https://github.com/fastapi/fastapi"
            }
        )

    assert response.status_code == 502
    assert response.json()["detail"] == (
        "Unable to connect to GitHub"
    )


def test_github_scan_hides_internal_errors():
    """Verify unexpected GitHub scanning errors are not exposed."""

    test_client = TestClient(
        app,
        raise_server_exceptions=False
    )

    with patch(
        "main.scan_github_repository",
        new_callable=AsyncMock,
        side_effect=RuntimeError("Internal GitHub secret")
    ):
        response = test_client.post(
            "/api/v1/scans/github",
            json={
                "repository_url": "https://github.com/fastapi/fastapi"
            }
        )

    assert response.status_code == 500
    assert "Internal GitHub secret" not in response.text


# --------------------------------------------------
# Stack Advisor recommendation API tests
# --------------------------------------------------

def test_recommendations_for_scan_without_issues():
    """Test recommendation endpoint when no recommendations are needed."""

    scan_result = sample_scan_result()

    response = client.post(
        "/api/v1/recommendations",
        json=scan_result
    )

    assert response.status_code == 200

    data = response.json()

    assert data["summary"]["total_recommendations"] == 0
    assert data["recommendations"] == []


def test_recommendations_for_critical_vulnerability():
    """Test that a critical vulnerability generates a critical recommendation."""

    scan_result = sample_scan_result()

    dependency = scan_result["dependencies"][0]

    dependency["vulnerable"] = True
    dependency["vulnerability_count"] = 1
    dependency["vulnerabilities"] = [
        {
            "id": "CVE-2026-12345",
            "summary": "Test vulnerability",
            "severity": "CRITICAL"
        }
    ]

    dependency["risk"] = {
        "risk_score": 95,
        "risk_level": "CRITICAL",
        "reason": "Critical vulnerability detected"
    }

    response = client.post(
        "/api/v1/recommendations",
        json=scan_result
    )

    assert response.status_code == 200

    data = response.json()

    assert data["summary"]["critical"] == 1
    assert data["summary"]["total_recommendations"] >= 1

    security_recommendations = [
        item for item in data["recommendations"]
        if item["category"] == "SECURITY"
    ]

    assert len(security_recommendations) == 1
    assert security_recommendations[0]["priority"] == "CRITICAL"
    assert security_recommendations[0]["package"] == "requests"


def test_recommendations_reject_invalid_scan_request():
    """Test validation of an incomplete scan request."""

    response = client.post(
        "/api/v1/recommendations",
        json={}
    )

    assert response.status_code == 422


def test_recommendation_endpoint_openapi_schema():
    """Verify recommendation endpoint is documented in OpenAPI."""

    openapi = app.openapi()

    assert "/api/v1/recommendations" in openapi["paths"]

    operation = openapi["paths"]["/api/v1/recommendations"]["post"]

    assert operation["responses"]["200"]["content"][
        "application/json"
    ]["schema"]["$ref"] == (
        "#/components/schemas/RecommendationResponse"
    )


def test_recommendation_endpoint_hides_internal_errors():
    """Verify recommendation errors do not expose internal details."""

    test_client = TestClient(
        app,
        raise_server_exceptions=False
    )

    with patch(
        "main.build_recommendations",
        side_effect=RuntimeError("Internal recommendation secret")
    ):
        response = test_client.post(
            "/api/v1/recommendations",
            json=sample_scan_result()
        )

    assert response.status_code == 500
    assert "Internal recommendation secret" not in response.text


# --------------------------------------------------
# Home and health endpoint tests
# --------------------------------------------------

def test_home_endpoint():
    """Test the home endpoint response."""

    response = client.get("/")

    assert response.status_code == 200
    assert response.json() == {
        "project": "StackGuard AI",
        "message": "Welcome to StackGuard AI",
        "status": "running"
    }


def test_health_check_endpoint():
    """Test the backend health endpoint response."""

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "healthy",
        "service": "StackGuard AI Backend"
    }


# --------------------------------------------------
# GitHub HTTP status error handling tests
# --------------------------------------------------

def test_github_scan_handles_rate_limit_error():
    """Test that GitHub API rate limiting returns HTTP 429."""

    request = httpx.Request(
        "GET",
        "https://api.github.com/repos/fastapi/fastapi"
    )

    error_response = httpx.Response(
        403,
        headers={"X-RateLimit-Remaining": "0"},
        request=request
    )

    github_error = httpx.HTTPStatusError(
        "Rate limit exceeded",
        request=request,
        response=error_response
    )

    with patch(
        "main.scan_github_repository",
        new_callable=AsyncMock,
        side_effect=github_error
    ):
        response = client.post(
            "/api/v1/scans/github",
            json={
                "repository_url": "https://github.com/fastapi/fastapi"
            }
        )

    assert response.status_code == 429
    assert response.json()["detail"] == (
        "GitHub API rate limit exceeded. Please try again later."
    )
def test_github_scan_handles_secondary_rate_limit_error():
    """Test that GitHub secondary rate limits return HTTP 429."""

    request = httpx.Request(
        "GET",
        "https://api.github.com/repos/fastapi/fastapi"
    )

    error_response = httpx.Response(
        403,
        headers={"Retry-After": "60"},
        json={
            "message": (
                "You have exceeded a secondary rate limit. "
                "Please wait a few minutes before trying again."
            )
        },
        request=request
    )

    github_error = httpx.HTTPStatusError(
        "Secondary rate limit exceeded",
        request=request,
        response=error_response
    )

    with patch(
        "main.scan_github_repository",
        new_callable=AsyncMock,
        side_effect=github_error
    ):
        response = client.post(
            "/api/v1/scans/github",
            json={
                "repository_url": "https://github.com/fastapi/fastapi"
            }
        )

    assert response.status_code == 429
    assert response.json()["detail"] == (
        "GitHub API rate limit exceeded. Please try again later."
    )
def test_github_scan_handles_403_with_invalid_json():
    """Test that malformed GitHub 403 responses are handled safely."""

    request = httpx.Request(
        "GET",
        "https://api.github.com/repos/fastapi/fastapi"
    )

    error_response = httpx.Response(
        403,
        content=b"Invalid JSON response",
        headers={"Content-Type": "application/json"},
        request=request
    )

    github_error = httpx.HTTPStatusError(
        "Forbidden",
        request=request,
        response=error_response
    )

    with patch(
        "main.scan_github_repository",
        new_callable=AsyncMock,
        side_effect=github_error
    ):
        response = client.post(
            "/api/v1/scans/github",
            json={
                "repository_url": "https://github.com/fastapi/fastapi"
            }
        )

    assert response.status_code == 502
    assert response.json()["detail"] == (
        "Unable to retrieve repository data from GitHub"
    )


def test_github_scan_handles_http_429_rate_limit():
    """Test that a direct GitHub HTTP 429 response returns HTTP 429."""

    request = httpx.Request(
        "GET",
        "https://api.github.com/repos/fastapi/fastapi"
    )

    error_response = httpx.Response(
        429,
        request=request
    )

    github_error = httpx.HTTPStatusError(
        "Too Many Requests",
        request=request,
        response=error_response
    )

    with patch(
        "main.scan_github_repository",
        new_callable=AsyncMock,
        side_effect=github_error
    ):
        response = client.post(
            "/api/v1/scans/github",
            json={
                "repository_url": "https://github.com/fastapi/fastapi"
            }
        )

    assert response.status_code == 429
    assert response.json()["detail"] == (
        "GitHub API rate limit exceeded. Please try again later."
    )


def test_github_scan_handles_other_http_status_errors():
    """Test that unexpected GitHub HTTP errors return HTTP 502."""

    request = httpx.Request(
        "GET",
        "https://api.github.com/repos/fastapi/fastapi"
    )

    error_response = httpx.Response(
        500,
        request=request
    )

    github_error = httpx.HTTPStatusError(
        "GitHub server error",
        request=request,
        response=error_response
    )

    with patch(
        "main.scan_github_repository",
        new_callable=AsyncMock,
        side_effect=github_error
    ):
        response = client.post(
            "/api/v1/scans/github",
            json={
                "repository_url": "https://github.com/fastapi/fastapi"
            }
        )

    assert response.status_code == 502
    assert response.json()["detail"] == (
        "Unable to retrieve repository data from GitHub"
    )


# --------------------------------------------------
# Real dependency scanning integration tests
# --------------------------------------------------

def test_upload_runs_real_dependency_scanning_pipeline():
    """Test requirements upload through the real scanning pipeline."""

    osv_result = {
        "package": "requests",
        "version": "2.31.0",
        "vulnerable": True,
        "vulnerability_count": 1,
        "vulnerabilities": [
            {
                "id": "GHSA-INTEGRATION-TEST",
                "severity": "9.0"
            }
        ]
    }

    with (
        patch(
            "app.services.scan_service.scan_package",
            new_callable=AsyncMock,
            return_value=osv_result
        ) as mock_osv,
        patch(
            "app.services.scan_service.analyze_maintenance",
            new_callable=AsyncMock,
            return_value={"maintenance_status": "ACTIVE"}
        ) as mock_maintenance,
        patch(
            "app.services.scan_service.analyze_license",
            new_callable=AsyncMock,
            return_value={"category": "PERMISSIVE"}
        ) as mock_license,
        patch(
            "app.services.scan_service.analyze_version",
            new_callable=AsyncMock,
            return_value={"version_status": "UP_TO_DATE"}
        ) as mock_version
    ):

        response = client.post(
            "/api/v1/scans/upload",
            files={
                "file": (
                    "requirements.txt",
                    b"requests==2.31.0",
                    "text/plain"
                )
            }
        )

    assert response.status_code == 200

    data = response.json()

    # Verify project-level scanning results.
    summary = data["project_summary"]

    assert summary["total_dependencies"] == 1
    assert summary["scanned_dependencies"] == 1
    assert summary["vulnerable_packages"] == 1
    assert summary["total_vulnerabilities"] == 1
    assert summary["project_risk_score"] == 90
    assert summary["project_risk_level"] == "CRITICAL"

    # Verify the actual dependency result.
    assert len(data["dependencies"]) == 1

    dependency = data["dependencies"][0]

    assert dependency["name"] == "requests"
    assert dependency["version"] == "2.31.0"
    assert dependency["scan_status"] == "COMPLETED"
    assert dependency["vulnerable"] is True

    # Verify nested analyzer results.
    assert dependency["risk"]["risk_level"] == "CRITICAL"
    assert dependency["maintenance"]["maintenance_status"] == "ACTIVE"
    assert dependency["license"]["category"] == "PERMISSIVE"
    assert dependency["version_health"]["version_status"] == "UP_TO_DATE"

    # Verify external analyzer boundaries were called.
    mock_osv.assert_awaited_once_with("requests", "2.31.0")
    mock_maintenance.assert_awaited_once_with("requests")
    mock_license.assert_awaited_once_with("requests")
    mock_version.assert_awaited_once_with("requests", "2.31.0")


def test_upload_runs_multiple_dependency_integration_pipeline():
    """Test the real scanning pipeline with multiple dependencies."""

    osv_results = [
        {
            "package": "requests",
            "version": "2.31.0",
            "vulnerable": True,
            "vulnerability_count": 1,
            "vulnerabilities": [
                {
                    "id": "GHSA-TEST-1234",
                    "severity": "9.0"
                }
            ]
        },
        {
            "package": "numpy",
            "version": "1.26.4",
            "vulnerable": False,
            "vulnerability_count": 0,
            "vulnerabilities": []
        }
    ]

    with (
        patch(
            "app.services.scan_service.scan_package",
            new_callable=AsyncMock,
            side_effect=osv_results
        ) as mock_osv,
        patch(
            "app.services.scan_service.analyze_maintenance",
            new_callable=AsyncMock,
            return_value={"maintenance_status": "ACTIVE"}
        ) as mock_maintenance,
        patch(
            "app.services.scan_service.analyze_license",
            new_callable=AsyncMock,
            return_value={"category": "PERMISSIVE"}
        ) as mock_license,
        patch(
            "app.services.scan_service.analyze_version",
            new_callable=AsyncMock,
            return_value={"version_status": "UP_TO_DATE"}
        ) as mock_version
    ):

        response = client.post(
            "/api/v1/scans/upload",
            files={
                "file": (
                    "requirements.txt",
                    b"requests==2.31.0\nnumpy==1.26.4\nflask>=2.0",
                    "text/plain"
                )
            }
        )

    assert response.status_code == 200

    data = response.json()

    # Verify project summary.
    summary = data["project_summary"]

    assert summary["total_dependencies"] == 3
    assert summary["scanned_dependencies"] == 2
    assert summary["skipped_dependencies"] == 1
    assert summary["failed_scans"] == 0
    assert summary["vulnerable_packages"] == 1
    assert summary["total_vulnerabilities"] == 1
    assert summary["project_risk_score"] == 90
    assert summary["project_risk_level"] == "CRITICAL"

    # Verify all three dependencies.
    dependencies = {
        dependency["name"]: dependency
        for dependency in data["dependencies"]
    }

    assert set(dependencies) == {"requests", "numpy", "flask"}

    # Vulnerable exact dependency.
    assert dependencies["requests"]["vulnerable"] is True
    assert dependencies["requests"]["risk"]["risk_level"] == "CRITICAL"

    # Safe exact dependency.
    assert dependencies["numpy"]["vulnerable"] is False
    assert dependencies["numpy"]["risk"]["risk_level"] == "SAFE"

    # Unpinned dependency.
    assert dependencies["flask"]["scan_status"] == (
        "SKIPPED_VERSION_NOT_EXACT"
    )
    assert dependencies["flask"]["risk"]["risk_level"] == "UNKNOWN"

    # Verify health summaries.
    health = data["health_summary"]

    assert health["maintenance"]["active"] == 3
    assert health["licenses"]["permissive"] == 3
    assert health["versions"]["up_to_date"] == 2
    assert health["versions"]["skipped"] == 1

    # Two exact dependencies should reach OSV and version analysis.
    assert mock_osv.await_count == 2
    assert mock_version.await_count == 2

    # All three dependencies should receive maintenance and license analysis.
    assert mock_maintenance.await_count == 3
    assert mock_license.await_count == 3


def test_upload_continues_when_osv_fails_for_one_dependency():
    """Test that one OSV failure does not interrupt other dependency scans."""

    osv_results = [
        {
            "package": "requests",
            "version": "2.31.0",
            "vulnerable": True,
            "vulnerability_count": 1,
            "vulnerabilities": [
                {
                    "id": "GHSA-TEST-1234",
                    "severity": "9.0"
                }
            ]
        },
        RuntimeError("OSV API temporarily unavailable")
    ]

    with (
        patch(
            "app.services.scan_service.scan_package",
            new_callable=AsyncMock,
            side_effect=osv_results
        ) as mock_osv,
        patch(
            "app.services.scan_service.analyze_maintenance",
            new_callable=AsyncMock,
            return_value={"maintenance_status": "ACTIVE"}
        ),
        patch(
            "app.services.scan_service.analyze_license",
            new_callable=AsyncMock,
            return_value={"category": "PERMISSIVE"}
        ),
        patch(
            "app.services.scan_service.analyze_version",
            new_callable=AsyncMock,
            return_value={"version_status": "UP_TO_DATE"}
        )
    ):
        response = client.post(
            "/api/v1/scans/upload",
            files={
                "file": (
                    "requirements.txt",
                    b"requests==2.31.0\nnumpy==1.26.4\nflask>=2.0",
                    "text/plain"
                )
            }
        )

    assert response.status_code == 200

    data = response.json()

    summary = data["project_summary"]

    assert summary["total_dependencies"] == 3
    assert summary["scanned_dependencies"] == 1
    assert summary["skipped_dependencies"] == 1
    assert summary["failed_scans"] == 1
    assert summary["vulnerable_packages"] == 1
    assert summary["total_vulnerabilities"] == 1
    assert summary["project_risk_score"] == 90
    assert summary["project_risk_level"] == "CRITICAL"

    dependencies = {
        dependency["name"]: dependency
        for dependency in data["dependencies"]
    }

    # requests: successfully scanned and vulnerable.
    assert dependencies["requests"]["scan_status"] == "COMPLETED"
    assert dependencies["requests"]["vulnerable"] is True
    assert dependencies["requests"]["risk"]["risk_level"] == "CRITICAL"

    # numpy: OSV failed, but the API continued processing.
    assert dependencies["numpy"]["scan_status"] == "FAILED"
    assert dependencies["numpy"]["vulnerable"] is None
    assert dependencies["numpy"]["risk"]["risk_level"] == "UNKNOWN"

    # flask: version is not exact, so vulnerability scanning was skipped.
    assert dependencies["flask"]["scan_status"] == (
        "SKIPPED_VERSION_NOT_EXACT"
    )

    assert mock_osv.await_count == 2


# --------------------------------------------------
# Request tracking and logging tests
# --------------------------------------------------

def test_request_returns_unique_request_ids():
    """Verify every request receives a unique valid UUID."""

    first_response = client.get("/health")
    second_response = client.get("/health")

    first_request_id = first_response.headers.get("X-Request-ID")
    second_request_id = second_response.headers.get("X-Request-ID")

    assert first_response.status_code == 200
    assert second_response.status_code == 200

    assert first_request_id is not None
    assert second_request_id is not None

    # Verify both values are valid UUIDs.
    uuid.UUID(first_request_id)
    uuid.UUID(second_request_id)

    # Each request must receive a different ID.
    assert first_request_id != second_request_id


def test_request_id_is_returned_for_error_responses():
    """Verify request IDs are also returned for HTTP error responses."""

    response = client.get("/route-that-does-not-exist")

    assert response.status_code == 404
    assert response.headers.get("X-Request-ID") is not None

    # Verify the request ID is a valid UUID.
    uuid.UUID(response.headers["X-Request-ID"])


def test_request_logs_contain_tracking_information(caplog):
    """Verify request logs contain required structured information."""

    with caplog.at_level(
        logging.INFO,
        logger="stackguard.api"
    ):
        response = client.get("/health")

    assert response.status_code == 200

    request_id = response.headers["X-Request-ID"]

    request_logs = [
        record for record in caplog.records
        if record.name == "stackguard.api"
        and record.message == "Request completed"
    ]

    assert len(request_logs) >= 1

    log_record = request_logs[-1]

    assert log_record.request_id == request_id
    assert log_record.method == "GET"
    assert log_record.path == "/health"
    assert log_record.status_code == 200
    assert log_record.duration_ms >= 0
    assert log_record.event == "request_completed"
# ============================================================
# Rate Limiting Tests
# ============================================================


def test_upload_endpoint_rate_limit():
    """Verify upload endpoint blocks requests after 10 per minute."""

    with patch(
        "main.scan_requirements",
        new_callable=AsyncMock,
        return_value=sample_scan_result()
    ):
        responses = [
            client.post(
                "/api/v1/scans/upload",
                files={
                    "file": (
                        "requirements.txt",
                        b"fastapi==0.115.0\n",
                        "text/plain"
                    )
                }
            )
            for _ in range(11)
        ]

    assert all(response.status_code == 200 for response in responses[:10])
    assert responses[10].status_code == 429


def test_github_endpoint_rate_limit():
    """Verify GitHub scan endpoint blocks requests after 10 per minute."""

    with patch(
        "main.scan_github_repository",
        new_callable=AsyncMock,
        return_value=repository_scan_mock_result()
    ):
        responses = [
            client.post(
                "/api/v1/scans/github",
                json={
                    "repository_url": "https://github.com/fastapi/fastapi"
                }
            )
            for _ in range(11)
        ]

    assert all(response.status_code == 200 for response in responses[:10])
    assert responses[10].status_code == 429


def test_recommendation_endpoint_rate_limit():
    """Verify recommendation endpoint blocks requests after 30 per minute."""

    responses = [
        client.post(
            "/api/v1/recommendations",
            json=sample_scan_result()
        )
        for _ in range(31)
    ]

    assert all(response.status_code == 200 for response in responses[:30])
    assert responses[30].status_code == 429

def test_upload_rejects_request_exceeding_total_body_limit():
    """Verify that the total multipart request size is limited."""

    oversized_content = b"a" * (MAX_UPLOAD_REQUEST_SIZE + 1)

    response = client.post(
        "/api/v1/scans/upload",
        files={
            "file": (
                "requirements.txt",
                oversized_content,
                "text/plain"
            )
        }
    )

    assert response.status_code == 413
    assert response.text == "Content Too Large"
@pytest.mark.asyncio
async def test_request_body_limit_rejects_chunked_body_without_content_length():
    """Verify that chunked request bodies are limited without Content-Length."""

    chunks = [b"abc", b"def"]
    index = 0

    async def receive():
        nonlocal index

        body = chunks[index]
        more_body = index < len(chunks) - 1
        index += 1

        return {
            "type": "http.request",
            "body": body,
            "more_body": more_body,
        }

    async def test_app(scope, receive, send):
        while True:
            message = await receive()

            if not message.get("more_body", False):
                break

        await send({
            "type": "http.response.start",
            "status": 200,
            "headers": [],
        })

        await send({
            "type": "http.response.body",
            "body": b"OK",
        })

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/",
        "raw_path": b"/",
        "query_string": b"",
        "headers": [],
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
    }

    messages = []

    async def send(message):
        messages.append(message)

    middleware = RequestBodyLimitMiddleware(
        test_app,
        max_body_size=5,
    )

    await middleware(scope, receive, send)

    assert messages[0]["status"] == 413
def test_upload_rejects_excessive_dependency_count():
    """Upload endpoint should return 422 when dependency limit is exceeded."""

    with patch(
        "main.scan_requirements",
        new_callable=AsyncMock,
        side_effect=DependencyLimitExceededError(
            "Project contains 101 dependencies. "
            "The maximum allowed is 100."
        )
    ):
        response = client.post(
            "/api/v1/scans/upload",
            files={
                "file": (
                    "requirements.txt",
                    b"package-list",
                    "text/plain"
                )
            }
        )

    assert response.status_code == 422
    assert "maximum allowed is 100" in response.json()["detail"]


def test_github_scan_rejects_excessive_dependency_count():
    """GitHub endpoint should return 422 when dependency limit is exceeded."""

    with patch(
        "main.scan_github_repository",
        new_callable=AsyncMock,
        side_effect=DependencyLimitExceededError(
            "Project contains 101 dependencies. "
            "The maximum allowed is 100."
        )
    ):
        response = client.post(
            "/api/v1/scans/github",
            json={
                "repository_url": "https://github.com/example/project"
            }
        )

    assert response.status_code == 422
    assert "maximum allowed is 100" in response.json()["detail"]
def test_upload_returns_503_when_scan_capacity_is_exceeded():
    """Return 503 when the scan service has no available capacity."""

    test_client = TestClient(
        app,
        raise_server_exceptions=False
    )

    with patch(
        "main.scan_requirements",
        new_callable=AsyncMock,
        side_effect=ScanCapacityExceededError(
            "The server is currently handling too many scans."
        )
    ):
        response = test_client.post(
            "/api/v1/scans/upload",
            files={
                "file": (
                    "requirements.txt",
                    b"requests==2.31.0",
                    "text/plain"
                )
            }
        )

    assert response.status_code == 503
    assert "too many scans" in response.json()["detail"]
def test_github_scan_returns_503_when_scan_capacity_is_exceeded():
    """Return 503 when GitHub scan capacity is exceeded."""

    test_client = TestClient(
        app,
        raise_server_exceptions=False
    )

    with patch(
        "main.scan_github_repository",
        new_callable=AsyncMock,
        side_effect=ScanCapacityExceededError(
            "The server is currently handling too many scans."
        )
    ):
        response = test_client.post(
            "/api/v1/scans/github",
            json={
                "repository_url": "https://github.com/fastapi/fastapi"
            }
        )

    assert response.status_code == 503
    assert "too many scans" in response.json()["detail"]

# --------------------------------------------------
# CORS tests
# --------------------------------------------------

def test_cors_allows_configured_frontend_origin():
    """Verify that the configured frontend origin is allowed."""

    response = client.get(
        "/health",
        headers={"Origin": "http://localhost:5173"}
    )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == (
        "http://localhost:5173"
    )
    assert response.headers["access-control-expose-headers"] == (
        "X-Request-ID"
    )


def test_cors_blocks_unconfigured_frontend_origin():
    """Verify that an unconfigured frontend origin is not allowed."""

    response = client.get(
        "/health",
        headers={"Origin": "https://untrusted.example"}
    )

    assert response.status_code == 200
    assert "access-control-allow-origin" not in response.headers


def test_cors_preflight_allows_post_with_content_type():
    """Verify that browser preflight requests are accepted."""

    response = client.options(
        "/api/v1/scans/upload",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        }
    )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == (
        "http://localhost:5173"
    )
    assert "POST" in response.headers["access-control-allow-methods"]
    assert "content-type" in response.headers[
        "access-control-allow-headers"
    ].lower()


# --------------------------------------------------
# Security headers tests
# --------------------------------------------------

def test_security_headers_are_present_on_health_response():
    """Verify security headers on normal API responses."""

    response = client.get("/health")

    assert response.status_code == 200

    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"

    assert response.headers["referrer-policy"] == (
        "strict-origin-when-cross-origin"
    )

    assert response.headers["content-security-policy"] == (
        "frame-ancestors 'none'"
    )


def test_security_headers_are_present_on_home_response():
    """Verify security headers on the home endpoint."""

    response = client.get("/")

    assert response.status_code == 200
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"


def test_security_headers_are_present_on_error_response():
    """Verify security headers on HTTP error responses."""

    response = client.get("/non-existent-endpoint")

    assert response.status_code == 404

    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"


def test_security_headers_are_present_on_cors_preflight():
    """Verify security headers on CORS preflight responses."""

    response = client.options(
        "/api/v1/scans/upload",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        }
    )

    assert response.status_code == 200

    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == (
        "strict-origin-when-cross-origin"
    )
