
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from app.core.http_retry import (
    get_retry_delay,
    request_with_retry,
)


def test_retry_after_seconds():
    response = httpx.Response(
        429,
        headers={"Retry-After": "5"},
    )

    delay = get_retry_delay(response, 0.5)

    assert delay == 5.0
def test_retry_after_respects_maximum_delay():
    response = httpx.Response(
        503,
        headers={"Retry-After": "120"},
    )

    delay = get_retry_delay(response, 0.5)

    assert delay == 30.0
def test_retry_after_invalid_header_uses_fallback():
    response = httpx.Response(
        503,
        headers={"Retry-After": "invalid"},
    )

    delay = get_retry_delay(response, 2.0)

    assert delay == 2.0
def test_retry_after_negative_value_uses_fallback():
    response = httpx.Response(
        429,
        headers={"Retry-After": "-5"},
    )

    delay = get_retry_delay(response, 2.0)

    assert delay == 2.0
def test_retry_after_http_date():
    future_date = (
        datetime.now(timezone.utc)
        + timedelta(seconds=10)
    )

    response = httpx.Response(
        429,
        headers={
            "Retry-After": format_datetime(
                future_date,
                usegmt=True,
            )
        },
    )

    delay = get_retry_delay(response, 0.5)

    assert 0 < delay <= 10
def test_retry_after_naive_http_date_uses_utc():
    naive_date = (
        datetime.now(timezone.utc)
        + timedelta(seconds=10)
    ).replace(tzinfo=None)

    response = httpx.Response(
        429,
        headers={
            "Retry-After": "Tue, 02 Dec 2026 13:00:00"
        },
    )

    with patch(
        "app.core.http_retry.parsedate_to_datetime",
        return_value=naive_date,
    ):
        delay = get_retry_delay(response, 0.5)

    assert 0 <= delay <= 10
@pytest.mark.asyncio
async def test_request_with_retry_uses_retry_after():
    retry_response = MagicMock()
    retry_response.status_code = 429
    retry_response.headers = {"Retry-After": "7"}

    success_response = MagicMock()
    success_response.status_code = 200

    request_function = AsyncMock(
        side_effect=[
            retry_response,
            success_response,
        ]
    )

    with patch(
        "app.core.http_retry.asyncio.sleep",
        new_callable=AsyncMock,
    ) as mock_sleep:

        result = await request_with_retry(request_function)

    assert result == success_response
    assert request_function.call_count == 2
    mock_sleep.assert_awaited_once_with(7.0)
