
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from main import app


client = TestClient(app)


def test_valid_requirements_upload():
    """A valid requirements.txt file should be scanned successfully."""

    mock_result = {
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
        "dependencies": []
    }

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
    assert response.json() == mock_result

    mock_scan.assert_awaited_once_with("requests==2.19.1")


def test_rejects_incorrect_filename():
    """Files with a different filename should be rejected."""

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


def test_rejects_empty_file():
    """An empty requirements file should be rejected."""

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
    """Files containing invalid UTF-8 should be rejected."""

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
    """Files larger than the 1 MB limit should be rejected."""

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
