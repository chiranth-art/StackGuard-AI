
import httpx


# Shared HTTP connection settings
CONNECT_TIMEOUT = 5.0
WRITE_TIMEOUT = 10.0
POOL_TIMEOUT = 5.0


# Service-specific read timeouts
PYPI_READ_TIMEOUT = 15.0
OSV_READ_TIMEOUT = 20.0
GITHUB_READ_TIMEOUT = 15.0


def create_http_timeout(
    read_timeout: float,
) -> httpx.Timeout:
    """
    Create a consistent HTTP timeout configuration.

    Args:
        read_timeout: Maximum time allowed to receive response data.

    Returns:
        Configured httpx.Timeout instance.
    """

    return httpx.Timeout(
        connect=CONNECT_TIMEOUT,
        read=read_timeout,
        write=WRITE_TIMEOUT,
        pool=POOL_TIMEOUT,
    )
# Shared HTTP retry settings
MAX_RETRY_ATTEMPTS = 3
INITIAL_RETRY_DELAY = 0.5
RETRY_BACKOFF_MULTIPLIER = 2

RETRYABLE_STATUS_CODES = {
    429,
    500,
    502,
    503,
    504,
}
# Maximum delay between retry attempts (seconds)
MAX_RETRY_DELAY = 30.0