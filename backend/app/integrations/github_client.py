
import base64
import binascii
import re
from urllib.parse import urlparse

import httpx

from app.core.http_config import (
    create_http_timeout,
    GITHUB_READ_TIMEOUT,
)
from app.core.http_retry import request_with_retry


GITHUB_API_URL = "https://api.github.com"

MAX_REQUIREMENTS_SIZE = 1024 * 1024

VALID_NAME = re.compile(r"^[A-Za-z0-9_.-]+$")


def parse_github_repository_url(repository_url: str) -> tuple[str, str]:
    """
    Validate a GitHub repository URL and extract owner and repository.
    """

    if not isinstance(repository_url, str):
        raise ValueError("Repository URL must be a string")

    repository_url = repository_url.strip()

    if not repository_url:
        raise ValueError("Repository URL cannot be empty")

    try:
        parsed_url = urlparse(repository_url)
        hostname = parsed_url.hostname
        port = parsed_url.port

    except ValueError as exc:
        raise ValueError("Invalid GitHub repository URL") from exc

    if parsed_url.scheme != "https":
        raise ValueError("Only HTTPS GitHub URLs are allowed")

    # Check credentials before validating the hostname.
    if parsed_url.username or parsed_url.password:
        raise ValueError("Credentials are not allowed in repository URLs")

    # Reject custom ports.
    if port is not None:
        raise ValueError("Custom ports are not allowed")

    # Require the exact GitHub hostname.
    if hostname != "github.com" or parsed_url.netloc != "github.com":
        raise ValueError("Only github.com repository URLs are allowed")

    if parsed_url.query or parsed_url.fragment:
        raise ValueError("Query parameters and fragments are not allowed")

    path = parsed_url.path

    if "\\" in path:
        raise ValueError("Invalid URL path")

    if "%" in path:
        raise ValueError("Invalid GitHub repository name")

    path_parts = path.strip("/").split("/")

    if len(path_parts) != 2:
        raise ValueError(
            "Please provide a URL in the format "
            "https://github.com/owner/repository"
        )

    owner, repository = path_parts
    if repository.endswith(".git"):
        repository = repository[:-4]

    if (
        not VALID_NAME.fullmatch(owner)
        or owner in (".", "..")
        or owner.endswith(".")
    ):
        raise ValueError("Invalid GitHub repository owner")

    if (
        not VALID_NAME.fullmatch(repository)
        or repository in (".", "..")
        or repository.endswith(".")
    ):
        raise ValueError("Invalid GitHub repository name")

    return owner, repository


async def fetch_requirements_file(repository_url: str) -> str:
    """
    Retrieve requirements.txt from a public GitHub repository.

    This function only downloads dependency metadata.
    It never executes repository code.
    """

    owner, repository = parse_github_repository_url(repository_url)

    api_url = (
        f"{GITHUB_API_URL}/repos/"
        f"{owner}/{repository}/contents/requirements.txt"
    )

    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "StackGuard-AI",
    }

    async with httpx.AsyncClient(
        timeout=create_http_timeout(GITHUB_READ_TIMEOUT),
        follow_redirects=False,
    ) as client:

        response = await request_with_retry(
            client.get,
            api_url,
            headers=headers,
        )

        response.raise_for_status()

        file_data = response.json()

    if not isinstance(file_data, dict):
        raise ValueError("Unexpected GitHub API response")

    if file_data.get("type") != "file":
        raise ValueError("requirements.txt is not a regular file")

    file_size = file_data.get("size")

    if (
        isinstance(file_size, bool)
        or not isinstance(file_size, int)
        or file_size < 0
    ):
        raise ValueError("Invalid requirements.txt file size")

    if file_size > MAX_REQUIREMENTS_SIZE:
        raise ValueError("requirements.txt exceeds the 1 MB limit")

    if file_data.get("encoding") != "base64":
        raise ValueError("Unsupported GitHub file encoding")

    encoded_content = file_data.get("content")

    if not isinstance(encoded_content, str):
        raise ValueError("GitHub returned invalid file content")

    # Base64 expands data by approximately one-third.
    max_encoded_size = 4 * ((MAX_REQUIREMENTS_SIZE + 2) // 3)

    if len(encoded_content) > max_encoded_size + 1024:
        raise ValueError("Encoded requirements.txt exceeds the size limit")

    try:
        decoded_content = base64.b64decode(
            "".join(encoded_content.split()),
            validate=True,
        )

    except (ValueError, binascii.Error) as exc:
        raise ValueError(
            "GitHub returned invalid Base64 content"
        ) from exc

    if len(decoded_content) > MAX_REQUIREMENTS_SIZE:
        raise ValueError("requirements.txt exceeds the 1 MB limit")

    if len(decoded_content) != file_size:
        raise ValueError(
            "GitHub file size does not match its content"
        )

    try:
        requirements_text = decoded_content.decode("utf-8")

    except UnicodeDecodeError as exc:
        raise ValueError(
            "Could not decode requirements.txt as valid UTF-8"
        ) from exc

    if not requirements_text.strip():
        raise ValueError("requirements.txt is empty")

    return requirements_text
