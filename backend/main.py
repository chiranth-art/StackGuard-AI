
import logging
import os
import time
import uuid
from typing import Callable, Awaitable, cast

import httpx

from fastapi import (
    FastAPI,
    UploadFile,
    File,
    HTTPException,
    Request
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from starlette.responses import Response
from starlette.types import (
    ASGIApp,
    ExceptionHandler,
    Message,
    Receive,
    Scope,
    Send
)

from app.core.logging_config import (
    configure_logging,
    request_id_var
)

from app.services.scan_service import (
    scan_requirements,
    DependencyLimitExceededError,
    ScanCapacityExceededError
)

from app.services.repository_service import scan_github_repository

from app.services.recommendation_service import (
    generate_recommendations as build_recommendations
)

from app.schemas.scan_schema import ScanResponse

from app.schemas.repository_schema import (
    RepositoryScanRequest,
    RepositoryScanResponse
)

from app.schemas.recommendation_schema import RecommendationResponse

from dotenv import load_dotenv


# Load local environment variables without overriding
# environment variables supplied by the deployment platform.
load_dotenv(override=False)


# --------------------------------------------------
# CORS configuration
# --------------------------------------------------

CORS_ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv(
        "CORS_ALLOWED_ORIGINS",
        "http://localhost:5173"
    ).split(",")
    if origin.strip()
]


# --------------------------------------------------
# Security headers middleware
# --------------------------------------------------

class SecurityHeadersMiddleware:
    """
    Add security headers to every HTTP response.
    """

    def __init__(self, app: ASGIApp):
        self.app = app

        self.security_headers = [
            (b"x-content-type-options", b"nosniff"),
            (b"x-frame-options", b"DENY"),
            (
                b"referrer-policy",
                b"strict-origin-when-cross-origin"
            ),
            (
                b"content-security-policy",
                b"frame-ancestors 'none'"
            )
        ]

    async def __call__(
        self,
        scope: Scope,
        receive: Receive,
        send: Send
    ):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_security_headers(message: Message):

            if message["type"] == "http.response.start":

                headers = list(message.get("headers", []))

                existing_headers = {
                    name.lower()
                    for name, _ in headers
                }

                for name, value in self.security_headers:

                    if name not in existing_headers:
                        headers.append((name, value))

                message = {
                    **message,
                    "headers": headers
                }

            await send(message)

        await self.app(
            scope,
            receive,
            send_with_security_headers
        )


# --------------------------------------------------
# Logging configuration
# --------------------------------------------------

configure_logging()

logger = logging.getLogger("stackguard.api")


# --------------------------------------------------
# FastAPI application
# --------------------------------------------------

app = FastAPI(
    title="StackGuard AI",
    description=(
        "Smart Software Dependency Risk Analyzer "
        "and Technology Stack Recommendation System"
    ),
    version="1.0.0"
)


# --------------------------------------------------
# API rate limiting configuration
# --------------------------------------------------

UPLOAD_SCAN_RATE_LIMIT = "10/minute"
GITHUB_SCAN_RATE_LIMIT = "10/minute"
RECOMMENDATION_RATE_LIMIT = "30/minute"

limiter = Limiter(
    key_func=get_remote_address,
    storage_uri="memory://",
    headers_enabled=True
)

app.state.limiter = limiter

app.add_exception_handler(
    RateLimitExceeded,
    cast(ExceptionHandler, _rate_limit_exceeded_handler)
)


# --------------------------------------------------
# Upload size configuration
# --------------------------------------------------

MAX_UPLOAD_FILE_SIZE = 1024 * 1024

MAX_UPLOAD_REQUEST_SIZE = (
    MAX_UPLOAD_FILE_SIZE + (64 * 1024)
)


# --------------------------------------------------
# Request tracking middleware
# --------------------------------------------------

@app.middleware("http")
async def request_tracking_middleware(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]]
):
    """
    Track incoming API requests.

    Features:
    - Generate a unique request ID.
    - Measure request processing duration.
    - Log HTTP request information.
    - Return request ID in response headers.
    - Hide unexpected internal errors.
    """

    request_id = str(uuid.uuid4())

    token = request_id_var.set(request_id)

    start_time = time.perf_counter()

    try:
        response = await call_next(request)

        duration_ms = round(
            (time.perf_counter() - start_time) * 1000,
            2
        )

        response.headers["X-Request-ID"] = request_id

        logger.info(
            "Request completed",
            extra={
                "request_id": request_id,
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "duration_ms": duration_ms,
                "event": "request_completed"
            }
        )

        return response

    except Exception:
        duration_ms = round(
            (time.perf_counter() - start_time) * 1000,
            2
        )

        logger.exception(
            "Unhandled request exception",
            extra={
                "request_id": request_id,
                "method": request.method,
                "path": request.url.path,
                "status_code": 500,
                "duration_ms": duration_ms,
                "event": "request_failed"
            }
        )

        return JSONResponse(
            status_code=500,
            content={
                "detail": "Internal Server Error"
            },
            headers={
                "X-Request-ID": request_id
            }
        )

    finally:
        request_id_var.reset(token)


# --------------------------------------------------
# CORS middleware registration
# --------------------------------------------------

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
    expose_headers=["X-Request-ID"],
    max_age=600
)


# --------------------------------------------------
# Security headers middleware registration
# --------------------------------------------------

app.add_middleware(SecurityHeadersMiddleware)


# --------------------------------------------------
# Home endpoint
# --------------------------------------------------

@app.get("/")
def home():
    return {
        "project": "StackGuard AI",
        "message": "Welcome to StackGuard AI",
        "status": "running"
    }


# --------------------------------------------------
# Health check endpoint
# --------------------------------------------------

@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "StackGuard AI Backend"
    }


# --------------------------------------------------
# Requirements.txt upload scanning endpoint
# --------------------------------------------------

@app.post(
    "/api/v1/scans/upload",
    response_model=ScanResponse,
    summary="Scan Python dependencies",
    description=(
        "Analyze a requirements.txt file for vulnerabilities, "
        "maintenance, license, and version health."
    ),
    max_body_size=MAX_UPLOAD_REQUEST_SIZE,
    form_limits={
        "max_files": 1,
        "max_fields": 1
    }
)
@limiter.limit(UPLOAD_SCAN_RATE_LIMIT)
async def upload_requirements(
    request: Request,
    response: Response,
    file: UploadFile = File(...)
):
    """
    Upload and scan a Python requirements.txt file.

    Rate limit: 10 requests per minute per client IP.
    """

    try:
        if file.filename != "requirements.txt":
            raise HTTPException(
                status_code=400,
                detail="Please upload a file named requirements.txt"
            )

        max_file_size = MAX_UPLOAD_FILE_SIZE

        file_content = await file.read(max_file_size + 1)

        if len(file_content) > max_file_size:
            raise HTTPException(
                status_code=413,
                detail="File size exceeds the 1 MB limit"
            )

        if not file_content.strip():
            raise HTTPException(
                status_code=400,
                detail="The uploaded requirements.txt file is empty"
            )

        try:
            requirements_text = file_content.decode("utf-8")

        except UnicodeDecodeError:
            raise HTTPException(
                status_code=400,
                detail="File must contain valid UTF-8 text"
            )

        try:
            result = await scan_requirements(requirements_text)

        except DependencyLimitExceededError as exc:
            raise HTTPException(
                status_code=422,
                detail=str(exc)
            ) from exc

        except ScanCapacityExceededError as exc:
            raise HTTPException(
                status_code=503,
                detail=str(exc)
            ) from exc

        return result

    finally:
        await file.close()


# --------------------------------------------------
# GitHub repository scanning endpoint
# --------------------------------------------------

@app.post(
    "/api/v1/scans/github",
    response_model=RepositoryScanResponse,
    summary="Scan a GitHub repository",
    description=(
        "Analyze a public GitHub repository using its "
        "requirements.txt file. Repository code is never executed."
    )
)
@limiter.limit(GITHUB_SCAN_RATE_LIMIT)
async def scan_github_repository_endpoint(
    request: Request,
    response: Response,
    repository_request: RepositoryScanRequest
):
    """
    Scan a public GitHub repository.

    Rate limit: 10 requests per minute per client IP.
    """

    try:
        result = await scan_github_repository(
            str(repository_request.repository_url)
        )

        return result

    except DependencyLimitExceededError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc)
        ) from exc

    except ScanCapacityExceededError as exc:
        raise HTTPException(
            status_code=503,
            detail=str(exc)
        ) from exc

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc)
        ) from exc

    except httpx.HTTPStatusError as exc:

        status_code = exc.response.status_code

        # GitHub primary rate limit:
        # HTTP 403 with X-RateLimit-Remaining: 0.
        is_rate_limited = (
            status_code == 403
            and exc.response.headers.get(
                "X-RateLimit-Remaining"
            ) == "0"
        )

        # GitHub secondary rate limit:
        # HTTP 403 with Retry-After or an explicit
        # secondary rate-limit message.
        if status_code == 403 and not is_rate_limited:

            retry_after = exc.response.headers.get(
                "Retry-After"
            )

            try:
                error_data = exc.response.json()

            except (ValueError, TypeError):
                error_data = {}

            error_message = (
                error_data.get("message", "")
                if isinstance(error_data, dict)
                else ""
            )

            is_secondary_rate_limit = (
                isinstance(error_message, str)
                and "secondary rate limit" in error_message.lower()
            )

            is_rate_limited = (
                bool(retry_after)
                or is_secondary_rate_limit
            )

        # GitHub may also return HTTP 429 for rate limiting.
        if status_code == 429:
            is_rate_limited = True

        if is_rate_limited:
            raise HTTPException(
                status_code=429,
                detail=(
                    "GitHub API rate limit exceeded. "
                    "Please try again later."
                )
            ) from exc

        if status_code == 404:
            raise HTTPException(
                status_code=404,
                detail=(
                    "Repository or requirements.txt file was not found. "
                    "Check that the repository is public and contains "
                    "requirements.txt."
                )
            ) from exc

        raise HTTPException(
            status_code=502,
            detail="Unable to retrieve repository data from GitHub"
        ) from exc

    except httpx.RequestError as exc:
        raise HTTPException(
            status_code=502,
            detail="Unable to connect to GitHub"
        ) from exc


# --------------------------------------------------
# Stack Advisor recommendation endpoint
# --------------------------------------------------

@app.post(
    "/api/v1/recommendations",
    response_model=RecommendationResponse,
    summary="Generate technology recommendations",
    description=(
        "Generate prioritized, evidence-based recommendations "
        "from an existing StackGuard AI dependency scan result."
    )
)
@limiter.limit(RECOMMENDATION_RATE_LIMIT)
async def recommend_from_scan(
    request: Request,
    response: Response,
    scan_result: ScanResponse
):
    """
    Generate technology recommendations from a scan result.

    Rate limit: 30 requests per minute per client IP.
    """

    result = build_recommendations(
        scan_result.model_dump()
    )

    return result
