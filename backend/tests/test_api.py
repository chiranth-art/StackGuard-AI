
from unittest.mock import AsyncMock, patch

from starlette.datastructures import UploadFile
from fastapi.testclient import TestClient

from main import app


# Create FastAPI test client
client = TestClient(app)


def test_valid_requirements_upload():
    """Test successful requirements.txt upload."""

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

    original_read = UploadFile.read
    read_sizes = []

    async def tracked_read(self, size=-1):
        read_sizes.append(size)
        return await original_read(self, size)

    with patch.object(UploadFile, "read", tracked_read):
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
    assert read_sizes == [1024 * 1024 + 1]
