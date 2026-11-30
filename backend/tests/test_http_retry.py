
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from app.core.http_config import MAX_RETRY_ATTEMPTS
from app.core.http_retry import request_with_retry


def create_response(status_code):
    response = MagicMock()
    response.status_code = status_code
    response.headers = {}

    if status_code >= 400:
        response.raise_for_status.side_effect = (
            httpx.HTTPStatusError(
                f"HTTP {status_code}",
                request=MagicMock(),
                response=MagicMock(),
            )
        )
    else:
        response.raise_for_status.return_value = None

    return response


@pytest.mark.asyncio
async def test_request_succeeds_without_retry():
    response = create_response(200)
    request = AsyncMock(return_value=response)

    result = await request_with_retry(request)

    assert result is response
    assert request.call_count == 1


@pytest.mark.asyncio
async def test_retries_after_server_error():
    failed_response = create_response(503)
    successful_response = create_response(200)

    request = AsyncMock(
        side_effect=[
            failed_response,
            successful_response,
        ]
    )

    with patch(
        "app.core.http_retry.asyncio.sleep",
        new_callable=AsyncMock,
    ):
        result = await request_with_retry(request)

    assert result is successful_response
    assert request.call_count == 2


@pytest.mark.asyncio
async def test_does_not_retry_client_error():
    response = create_response(404)
    request = AsyncMock(return_value=response)

    with pytest.raises(httpx.HTTPStatusError):
        await request_with_retry(request)

    assert request.call_count == 1


@pytest.mark.asyncio
async def test_returns_allowed_404_without_raising():
    response = create_response(404)
    request = AsyncMock(return_value=response)

    result = await request_with_retry(
        request,
        allowed_status_codes={404},
    )

    assert result is response
    assert request.call_count == 1
    response.raise_for_status.assert_not_called()


@pytest.mark.asyncio
async def test_does_not_allow_unlisted_status_codes():
    response = create_response(403)
    request = AsyncMock(return_value=response)

    with pytest.raises(httpx.HTTPStatusError):
        await request_with_retry(
            request,
            allowed_status_codes={404},
        )

    assert request.call_count == 1


@pytest.mark.asyncio
async def test_retries_connection_error():
    successful_response = create_response(200)

    request = AsyncMock(
        side_effect=[
            httpx.ConnectError("Connection failed"),
            successful_response,
        ]
    )

    with patch(
        "app.core.http_retry.asyncio.sleep",
        new_callable=AsyncMock,
    ):
        result = await request_with_retry(request)

    assert result is successful_response
    assert request.call_count == 2


@pytest.mark.asyncio
async def test_stops_after_maximum_attempts():
    request = AsyncMock(
        side_effect=httpx.ConnectError("Connection failed")
    )

    with patch(
        "app.core.http_retry.asyncio.sleep",
        new_callable=AsyncMock,
    ):
        with pytest.raises(httpx.ConnectError):
            await request_with_retry(request)

    assert request.call_count == MAX_RETRY_ATTEMPTS


@pytest.mark.asyncio
async def test_retries_after_rate_limit():
    failed_response = create_response(429)
    successful_response = create_response(200)

    request = AsyncMock(
        side_effect=[
            failed_response,
            successful_response,
        ]
    )

    with patch(
        "app.core.http_retry.asyncio.sleep",
        new_callable=AsyncMock,
    ):
        result = await request_with_retry(request)

    assert result is successful_response
    assert request.call_count == 2


@pytest.mark.asyncio
async def test_stops_after_maximum_server_error_attempts():
    response = create_response(503)
    request = AsyncMock(return_value=response)

    with patch(
        "app.core.http_retry.asyncio.sleep",
        new_callable=AsyncMock,
    ):
        with pytest.raises(httpx.HTTPStatusError):
            await request_with_retry(request)

    assert request.call_count == MAX_RETRY_ATTEMPTS
