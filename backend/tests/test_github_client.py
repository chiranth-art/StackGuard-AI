
import httpx
import base64
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.integrations.github_client import (
    parse_github_repository_url,
    fetch_requirements_file,
)

from app.core.http_config import (
    create_http_timeout,
    GITHUB_READ_TIMEOUT,
    MAX_RETRY_ATTEMPTS,
)


# --------------------------------------------------
# GitHub repository URL validation tests
# --------------------------------------------------

def test_valid_github_repository_url():
    """Test parsing a valid GitHub repository URL."""

    owner, repository = parse_github_repository_url(
        "https://github.com/fastapi/fastapi"
    )

    assert owner == "fastapi"
    assert repository == "fastapi"


def test_valid_github_url_with_git_extension():
    """Test GitHub URLs ending with .git."""

    owner, repository = parse_github_repository_url(
        "https://github.com/fastapi/fastapi.git"
    )

    assert owner == "fastapi"
    assert repository == "fastapi"


def test_rejects_non_https_url():
    """Reject HTTP URLs."""

    with pytest.raises(ValueError, match="Only HTTPS"):
        parse_github_repository_url(
            "http://github.com/fastapi/fastapi"
        )


def test_rejects_non_github_domain():
    """Reject domains other than github.com."""

    with pytest.raises(ValueError, match="Only github.com"):
        parse_github_repository_url(
            "https://example.com/fastapi/fastapi"
        )


def test_rejects_extra_path_segments():
    """Reject URLs with additional path segments."""

    with pytest.raises(ValueError, match="format"):
        parse_github_repository_url(
            "https://github.com/fastapi/fastapi/tree/main"
        )


def test_rejects_missing_repository_name():
    """Reject URLs without a repository name."""

    with pytest.raises(ValueError):
        parse_github_repository_url(
            "https://github.com/fastapi"
        )


def test_rejects_credentials_in_url():
    """Reject URLs containing credentials."""

    with pytest.raises(ValueError, match="Credentials"):
        parse_github_repository_url(
            "https://user:password@github.com/fastapi/fastapi"
        )


def test_rejects_custom_port():
    """Reject URLs using a custom port."""

    with pytest.raises(ValueError, match="Custom ports"):
        parse_github_repository_url(
            "https://github.com:8080/fastapi/fastapi"
        )


def test_rejects_query_parameters():
    """Reject URLs containing query parameters."""

    with pytest.raises(ValueError, match="Query parameters"):
        parse_github_repository_url(
            "https://github.com/fastapi/fastapi?tab=readme"
        )


def test_rejects_invalid_repository_characters():
    """Reject malformed repository names."""

    with pytest.raises(ValueError, match="Invalid GitHub repository"):
        parse_github_repository_url(
            "https://github.com/fastapi/repo%2Fmalicious"
        )


# --------------------------------------------------
# GitHub requirements.txt retrieval tests
# --------------------------------------------------

@pytest.mark.asyncio
async def test_fetch_requirements_file_success():
    """Test successful retrieval and decoding of requirements.txt."""

    content = "fastapi==0.115.0\nrequests==2.32.0"

    encoded_content = base64.b64encode(
        content.encode("utf-8")
    ).decode("utf-8")

    mock_response = MagicMock()

    mock_response.json.return_value = {
        "type": "file",
        "size": len(content.encode("utf-8")),
        "encoding": "base64",
        "content": encoded_content,
    }

    mock_response.raise_for_status = MagicMock()

    mock_client = AsyncMock()
    mock_client.get.return_value = mock_response

    with patch(
        "app.integrations.github_client.httpx.AsyncClient"
    ) as mock_async_client:

        mock_async_client.return_value.__aenter__.return_value = mock_client

        result = await fetch_requirements_file(
            "https://github.com/fastapi/fastapi"
        )

    assert result == content

    mock_client.get.assert_awaited_once()

    mock_async_client.assert_called_once_with(
        timeout=create_http_timeout(GITHUB_READ_TIMEOUT),
        follow_redirects=False,
    )

    mock_client.get.assert_awaited_once_with(
        "https://api.github.com/repos/fastapi/fastapi/contents/requirements.txt",
        headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "StackGuard-AI",
        },
    )


@pytest.mark.asyncio
async def test_fetch_requirements_file_rejects_oversized_file():
    """Reject requirements files larger than 1 MB."""

    mock_response = MagicMock()

    mock_response.json.return_value = {
        "type": "file",
        "size": 1024 * 1024 + 1,
        "encoding": "base64",
        "content": "",
    }

    mock_response.raise_for_status = MagicMock()

    mock_client = AsyncMock()
    mock_client.get.return_value = mock_response

    with patch(
        "app.integrations.github_client.httpx.AsyncClient"
    ) as mock_async_client:

        mock_async_client.return_value.__aenter__.return_value = mock_client

        with pytest.raises(ValueError, match="1 MB"):
            await fetch_requirements_file(
                "https://github.com/fastapi/fastapi"
            )


@pytest.mark.asyncio
async def test_fetch_requirements_file_rejects_redirect():
    """Reject redirects instead of following external destinations."""

    api_url = (
        "https://api.github.com/repos/"
        "fastapi/fastapi/contents/requirements.txt"
    )

    redirect_url = "https://evil.example/malicious"

    mock_response = MagicMock()
    mock_response.status_code = 302
    mock_response.headers = {
        "Location": redirect_url,
    }

    mock_response.raise_for_status.side_effect = (
        httpx.HTTPStatusError(
            "Redirect response",
            request=httpx.Request("GET", api_url),
            response=httpx.Response(
                302,
                headers={"Location": redirect_url},
                request=httpx.Request("GET", api_url),
            ),
        )
    )

    mock_client = AsyncMock()
    mock_client.get.return_value = mock_response

    with patch(
        "app.integrations.github_client.httpx.AsyncClient"
    ) as mock_async_client:

        mock_async_client.return_value.__aenter__.return_value = (
            mock_client
        )

        with pytest.raises(httpx.HTTPStatusError):
            await fetch_requirements_file(
                "https://github.com/fastapi/fastapi"
            )

    mock_async_client.assert_called_once_with(
        timeout=create_http_timeout(GITHUB_READ_TIMEOUT),
        follow_redirects=False,
    )

    mock_client.get.assert_awaited_once_with(
        api_url,
        headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "StackGuard-AI",
        },
    )


@pytest.mark.asyncio
async def test_fetch_requirements_file_rejects_empty_file():
    """Reject empty requirements files."""

    mock_response = MagicMock()

    mock_response.json.return_value = {
        "type": "file",
        "size": 0,
        "encoding": "base64",
        "content": "",
    }

    mock_response.raise_for_status = MagicMock()

    mock_client = AsyncMock()
    mock_client.get.return_value = mock_response

    with patch(
        "app.integrations.github_client.httpx.AsyncClient"
    ) as mock_async_client:

        mock_async_client.return_value.__aenter__.return_value = mock_client

        with pytest.raises(ValueError, match="empty"):
            await fetch_requirements_file(
                "https://github.com/fastapi/fastapi"
            )


@pytest.mark.asyncio
async def test_fetch_requirements_file_rejects_invalid_utf8():
    """Reject files that are not valid UTF-8."""

    encoded_content = base64.b64encode(
        b"\xff\xfe\xfa"
    ).decode("utf-8")

    mock_response = MagicMock()

    mock_response.json.return_value = {
        "type": "file",
        "size": 3,
        "encoding": "base64",
        "content": encoded_content,
    }

    mock_response.raise_for_status = MagicMock()

    mock_client = AsyncMock()
    mock_client.get.return_value = mock_response

    with patch(
        "app.integrations.github_client.httpx.AsyncClient"
    ) as mock_async_client:

        mock_async_client.return_value.__aenter__.return_value = mock_client

        with pytest.raises(ValueError, match="UTF-8"):
            await fetch_requirements_file(
                "https://github.com/fastapi/fastapi"
            )


@pytest.mark.asyncio
async def test_fetch_requirements_file_rejects_non_file():
    """Reject GitHub responses that are not regular files."""

    mock_response = MagicMock()

    mock_response.json.return_value = {
        "type": "dir",
        "size": 0,
        "encoding": "none",
        "content": "",
    }

    mock_response.raise_for_status = MagicMock()

    mock_client = AsyncMock()
    mock_client.get.return_value = mock_response

    with patch(
        "app.integrations.github_client.httpx.AsyncClient"
    ) as mock_async_client:

        mock_async_client.return_value.__aenter__.return_value = mock_client

        with pytest.raises(ValueError, match="regular file"):
            await fetch_requirements_file(
                "https://github.com/fastapi/fastapi"
            )


# --------------------------------------------------
# Additional GitHub URL security tests
# --------------------------------------------------

@pytest.mark.parametrize(
    "repository_url",
    [
        "https://github.com.evil.com/fastapi/fastapi",
        "https://github.com/fastapi/repo%2Fmalicious",
        "https://github.com/fastapi\\malicious/fastapi",
        "https://github.com/../fastapi",
        "",
    ],
)
def test_rejects_malformed_or_suspicious_github_urls(repository_url):
    """Reject malformed URLs and suspicious repository paths."""

    with pytest.raises(ValueError):
        parse_github_repository_url(repository_url)


def test_rejects_non_string_repository_url():
    """Reject repository URLs that are not strings."""

    with pytest.raises(ValueError, match="must be a string"):
        parse_github_repository_url(None)  # type: ignore[arg-type]


# --------------------------------------------------
# GitHub API response security tests
# --------------------------------------------------

@pytest.mark.asyncio
async def test_fetch_requirements_file_rejects_boolean_file_size():
    """Reject Boolean values supplied as file sizes."""

    mock_response = MagicMock()

    mock_response.json.return_value = {
        "type": "file",
        "size": True,
        "encoding": "base64",
        "content": "",
    }

    mock_response.raise_for_status = MagicMock()

    mock_client = AsyncMock()
    mock_client.get.return_value = mock_response

    with patch(
        "app.integrations.github_client.httpx.AsyncClient"
    ) as mock_async_client:

        mock_async_client.return_value.__aenter__.return_value = mock_client

        with pytest.raises(ValueError, match="Invalid requirements.txt file size"):
            await fetch_requirements_file(
                "https://github.com/fastapi/fastapi"
            )


@pytest.mark.asyncio
async def test_fetch_requirements_file_rejects_size_mismatch():
    """Reject content whose decoded size differs from GitHub's reported size."""

    content = "fastapi==0.115.0"

    encoded_content = base64.b64encode(
        content.encode("utf-8")
    ).decode("utf-8")

    mock_response = MagicMock()

    mock_response.json.return_value = {
        "type": "file",
        "size": 1,
        "encoding": "base64",
        "content": encoded_content,
    }

    mock_response.raise_for_status = MagicMock()

    mock_client = AsyncMock()
    mock_client.get.return_value = mock_response

    with patch(
        "app.integrations.github_client.httpx.AsyncClient"
    ) as mock_async_client:

        mock_async_client.return_value.__aenter__.return_value = mock_client

        with pytest.raises(ValueError, match="does not match"):
            await fetch_requirements_file(
                "https://github.com/fastapi/fastapi"
            )


@pytest.mark.asyncio
async def test_fetch_requirements_file_rejects_invalid_base64():
    """Reject malformed Base64 content from GitHub."""

    mock_response = MagicMock()

    mock_response.json.return_value = {
        "type": "file",
        "size": 3,
        "encoding": "base64",
        "content": "%%%",
    }

    mock_response.raise_for_status = MagicMock()

    mock_client = AsyncMock()
    mock_client.get.return_value = mock_response

    with patch(
        "app.integrations.github_client.httpx.AsyncClient"
    ) as mock_async_client:

        mock_async_client.return_value.__aenter__.return_value = mock_client

        with pytest.raises(ValueError, match="Base64"):
            await fetch_requirements_file(
                "https://github.com/fastapi/fastapi"
            )


# --------------------------------------------------
# Additional GitHub client coverage tests
# --------------------------------------------------

def test_rejects_invalid_port_format():
    """Reject URLs containing an invalid port."""

    with pytest.raises(ValueError, match="Invalid GitHub repository URL"):
        parse_github_repository_url(
            "https://github.com:invalid/fastapi/fastapi"
        )


def test_rejects_repository_name_ending_with_dot():
    """Reject repository names ending with a dot."""

    with pytest.raises(ValueError, match="Invalid GitHub repository name"):
        parse_github_repository_url(
            "https://github.com/fastapi/repository."
        )


@pytest.mark.asyncio
async def test_fetch_requirements_file_rejects_non_dict_response():
    """Reject unexpected non-dictionary GitHub API responses."""

    mock_response = MagicMock()
    mock_response.json.return_value = ["unexpected", "response"]
    mock_response.raise_for_status = MagicMock()

    mock_client = AsyncMock()
    mock_client.get.return_value = mock_response

    with patch(
        "app.integrations.github_client.httpx.AsyncClient"
    ) as mock_async_client:

        mock_async_client.return_value.__aenter__.return_value = mock_client

        with pytest.raises(ValueError, match="Unexpected GitHub API response"):
            await fetch_requirements_file(
                "https://github.com/fastapi/fastapi"
            )


@pytest.mark.asyncio
async def test_fetch_requirements_file_rejects_unsupported_encoding():
    """Reject GitHub responses using an unsupported encoding."""

    mock_response = MagicMock()
    mock_response.json.return_value = {
        "type": "file",
        "size": 3,
        "encoding": "utf-8",
        "content": "abc",
    }
    mock_response.raise_for_status = MagicMock()

    mock_client = AsyncMock()
    mock_client.get.return_value = mock_response

    with patch(
        "app.integrations.github_client.httpx.AsyncClient"
    ) as mock_async_client:

        mock_async_client.return_value.__aenter__.return_value = mock_client

        with pytest.raises(ValueError, match="Unsupported GitHub file encoding"):
            await fetch_requirements_file(
                "https://github.com/fastapi/fastapi"
            )


@pytest.mark.asyncio
async def test_fetch_requirements_file_rejects_non_string_content():
    """Reject content that is not a string."""

    mock_response = MagicMock()
    mock_response.json.return_value = {
        "type": "file",
        "size": 3,
        "encoding": "base64",
        "content": None,
    }
    mock_response.raise_for_status = MagicMock()

    mock_client = AsyncMock()
    mock_client.get.return_value = mock_response

    with patch(
        "app.integrations.github_client.httpx.AsyncClient"
    ) as mock_async_client:

        mock_async_client.return_value.__aenter__.return_value = mock_client

        with pytest.raises(ValueError, match="invalid file content"):
            await fetch_requirements_file(
                "https://github.com/fastapi/fastapi"
            )


@pytest.mark.asyncio
async def test_fetch_requirements_file_rejects_oversized_encoded_content():
    """Reject excessively large encoded content before decoding."""

    mock_response = MagicMock()
    mock_response.json.return_value = {
        "type": "file",
        "size": 0,
        "encoding": "base64",
        "content": "A" * 1400000,
    }
    mock_response.raise_for_status = MagicMock()

    mock_client = AsyncMock()
    mock_client.get.return_value = mock_response

    with patch(
        "app.integrations.github_client.httpx.AsyncClient"
    ) as mock_async_client:

        mock_async_client.return_value.__aenter__.return_value = mock_client

        with pytest.raises(ValueError, match="Encoded requirements.txt"):
            await fetch_requirements_file(
                "https://github.com/fastapi/fastapi"
            )


@pytest.mark.asyncio
async def test_fetch_requirements_file_rejects_oversized_decoded_content():
    """Reject decoded content larger than the allowed file size."""

    content = b"A" * (1024 * 1024 + 1)
    encoded_content = base64.b64encode(content).decode("ascii")

    mock_response = MagicMock()
    mock_response.json.return_value = {
        "type": "file",
        "size": 0,
        "encoding": "base64",
        "content": encoded_content,
    }
    mock_response.raise_for_status = MagicMock()

    mock_client = AsyncMock()
    mock_client.get.return_value = mock_response

    with patch(
        "app.integrations.github_client.httpx.AsyncClient"
    ) as mock_async_client:

        mock_async_client.return_value.__aenter__.return_value = mock_client

        with pytest.raises(ValueError, match="1 MB"):
            await fetch_requirements_file(
                "https://github.com/fastapi/fastapi"
            )


# --------------------------------------------------
# SSRF and untrusted host protection tests
# --------------------------------------------------

@pytest.mark.parametrize(
    "repository_url",
    [
        "https://localhost/fastapi/fastapi",
        "https://127.0.0.1/fastapi/fastapi",
        "https://192.168.1.1/fastapi/fastapi",
        "https://10.0.0.1/fastapi/fastapi",
        "https://169.254.169.254/latest/meta-data",
        "https://[::1]/fastapi/fastapi",
        "https://api.github.com/fastapi/fastapi",
        "https://github.com./fastapi/fastapi",
        "https://github.com:443/fastapi/fastapi",
        "https://github.com@127.0.0.1/fastapi/fastapi",
    ],
)
def test_rejects_local_private_and_untrusted_hosts(repository_url):
    """Reject local, private, and non-canonical GitHub hosts."""

    with pytest.raises(ValueError):
        parse_github_repository_url(repository_url)


# --------------------------------------------------
# Retry and timeout tests
# --------------------------------------------------

@pytest.mark.asyncio
async def test_fetch_requirements_file_read_timeout():
    """Test that GitHub read timeouts exhaust the configured retries."""

    mock_client = AsyncMock()
    mock_client.get.side_effect = httpx.ReadTimeout(
        "Read timed out"
    )

    with patch(
        "app.integrations.github_client.httpx.AsyncClient"
    ) as mock_async_client, patch(
        "app.core.http_retry.asyncio.sleep",
        new_callable=AsyncMock,
    ):

        mock_async_client.return_value.__aenter__.return_value = mock_client

        with pytest.raises(
            httpx.ReadTimeout,
            match="Read timed out",
        ):
            await fetch_requirements_file(
                "https://github.com/fastapi/fastapi"
            )

    assert mock_client.get.await_count == MAX_RETRY_ATTEMPTS
