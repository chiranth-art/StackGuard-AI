
import asyncio
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

import httpx

from app.core.http_config import (
    MAX_RETRY_ATTEMPTS,
    INITIAL_RETRY_DELAY,
    RETRY_BACKOFF_MULTIPLIER,
    RETRYABLE_STATUS_CODES,
    MAX_RETRY_DELAY,
)


def get_retry_delay(response, fallback_delay: float) -> float:
    """
    Determine retry delay using Retry-After when available.

    Supports seconds and HTTP-date formats.
    Falls back to exponential backoff for missing or invalid headers.
    """

    retry_after = response.headers.get("Retry-After")

    if retry_after:
        try:
            delay = float(retry_after)

        except ValueError:
            try:
                retry_date = parsedate_to_datetime(retry_after)

                if retry_date.tzinfo is None:
                    retry_date = retry_date.replace(
                        tzinfo=timezone.utc
                    )

                delay = (
                    retry_date - datetime.now(timezone.utc)
                ).total_seconds()

            except (
                TypeError,
                ValueError,
                OverflowError,
            ):
                delay = fallback_delay

        if delay >= 0:
            return min(delay, MAX_RETRY_DELAY)

    return min(fallback_delay, MAX_RETRY_DELAY)


async def request_with_retry(
    request_function,
    *args,
    allowed_status_codes=None,
    **kwargs,
):
    """
    Execute an asynchronous HTTP request with bounded retries.

    Retries temporary network failures and selected HTTP status codes.
    Respects Retry-After headers and does not retry permanent HTTP errors.

    Allowed status codes are returned to the caller without raising.
    """

    if allowed_status_codes is None:
        allowed_status_codes = set()

    delay = INITIAL_RETRY_DELAY

    for attempt in range(1, MAX_RETRY_ATTEMPTS + 1):

        try:
            response = await request_function(*args, **kwargs)

            # Retry temporary server errors and rate limits.
            if response.status_code in RETRYABLE_STATUS_CODES:

                if attempt == MAX_RETRY_ATTEMPTS:
                    response.raise_for_status()

                retry_delay = get_retry_delay(
                    response,
                    delay,
                )

                await asyncio.sleep(retry_delay)

                delay *= RETRY_BACKOFF_MULTIPLIER

                continue

            # Return explicitly allowed status codes.
            if response.status_code in allowed_status_codes:
                return response

            # Raise other HTTP errors normally.
            response.raise_for_status()

            return response

        except httpx.TransportError:

            if attempt == MAX_RETRY_ATTEMPTS:
                raise

            await asyncio.sleep(
                min(delay, MAX_RETRY_DELAY)
            )

            delay *= RETRY_BACKOFF_MULTIPLIER

    raise RuntimeError("HTTP retry attempts exhausted")
