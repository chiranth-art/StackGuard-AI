
import base64
import re
from urllib.parse import urlparse

import httpx


GITHUB_API_URL = "https://api.github.com"

MAX_REQUIREMENTS_SIZE = 1024 * 1024

REQUEST_TIMEOUT = 15.0


def parse_github_repository_url(repository_url: str) -> tuple[str, str]:
    """
    Validate a GitHub repository URL and extract its owner and name.

    Accepted format:
    https://github.com/owner/repository
    """

    if not isinstance(repository_url, str):
        raise ValueError("Repository URL must be a string")

    parsed_url = urlparse(repository_url.strip())

    if parsed_url.scheme != "https":
        raise ValueError("Only HTTPS GitHub URLs are allowed")

    if parsed_url.hostname != "github.com":
        raise ValueError("Only github.com repository URLs are allowed")

    if parsed_url.username or parsed_url.password:
        raise ValueError("Credentials are not allowed in repository URLs")

    if parsed_url.port is not None:
        raise ValueError("Custom ports are not allowed")

    if parsed_url.query or parsed_url.fragment:
        raise ValueError("Query parameters and fragments are not allowed")

    path_parts = parsed_url.path.strip("/").split("/")

    if len(path_parts) != 2:
        raise ValueError(
            "Please provide a URL in the format "
            "https://github.com/owner/repository"
        )

    owner, repository = path_parts

    if repository.endswith(".git"):
        repository = repository[:-4]

    valid_name = re.compile(r"^[A-Za-z0-9_.-]+$")

    if not valid_name.fullmatch(owner):
        raise ValueError("Invalid GitHub repository owner")

    if not valid_name.fullmatch(repository):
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
        "User-Agent": "StackGuard-AI"
    }

    async with httpx.AsyncClient(
        timeout=REQUEST_TIMEOUT,
        follow_redirects=False
    ) as client:

        response = await client.get(
            api_url,
            headers=headers
        )

        response.raise_for_status()

        file_data = response.json()

    if not isinstance(file_data, dict):
        raise ValueError("Unexpected GitHub API response")

    if file_data.get("type") != "file":
        raise ValueError("requirements.txt is not a regular file")

    file_size = file_data.get("size")

    if not isinstance(file_size, int) or file_size < 0:
        raise ValueError("Invalid requirements.txt file size")

    if file_size > MAX_REQUIREMENTS_SIZE:
        raise ValueError("requirements.txt exceeds the 1 MB limit")

    if file_data.get("encoding") != "base64":
        raise ValueError("Unsupported GitHub file encoding")

    encoded_content = file_data.get("content")

    if not isinstance(encoded_content, str):
        raise ValueError("GitHub returned invalid file content")

    try:
        decoded_content = base64.b64decode(
            "".join(encoded_content.split()),
            validate=True
        )

        if len(decoded_content) > MAX_REQUIREMENTS_SIZE:
            raise ValueError("requirements.txt exceeds the 1 MB limit")

        requirements_text = decoded_content.decode("utf-8")

    except (ValueError, UnicodeDecodeError) as exc:
        raise ValueError(
            "Could not decode requirements.txt as valid UTF-8"
        ) from exc

    if not requirements_text.strip():
        raise ValueError("requirements.txt is empty")

    return requirements_text

