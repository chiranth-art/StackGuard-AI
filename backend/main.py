
import httpx

from fastapi import FastAPI, UploadFile, File, HTTPException

from app.services.scan_service import scan_requirements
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


app = FastAPI(
    title="StackGuard AI",
    description=(
        "Smart Software Dependency Risk Analyzer "
        "and Technology Stack Recommendation System"
    ),
    version="1.0.0"
)
MAX_UPLOAD_FILE_SIZE = 1024 * 1024
MAX_UPLOAD_REQUEST_SIZE = MAX_UPLOAD_FILE_SIZE + (64 * 1024)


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
async def upload_requirements(file: UploadFile = File(...)):

    try:
        # Validate uploaded filename.
        if file.filename != "requirements.txt":
            raise HTTPException(
                status_code=400,
                detail="Please upload a file named requirements.txt"
            )

        # Set maximum upload size to 1 MB.
        max_file_size = MAX_UPLOAD_FILE_SIZE

        # Read at most 1 MB + 1 byte.
        file_content = await file.read(max_file_size + 1)

        # Validate file size.
        if len(file_content) > max_file_size:
            raise HTTPException(
                status_code=413,
                detail="File size exceeds the 1 MB limit"
            )

        # Reject empty files.
        if not file_content.strip():
            raise HTTPException(
                status_code=400,
                detail="The uploaded requirements.txt file is empty"
            )

        # Decode UTF-8 content.
        try:
            requirements_text = file_content.decode("utf-8")

        except UnicodeDecodeError:
            raise HTTPException(
                status_code=400,
                detail="File must contain valid UTF-8 text"
            )

        # Run dependency analysis.
        result = await scan_requirements(requirements_text)

        return result

    finally:
        # Always close the uploaded file.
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
async def scan_github_repository_endpoint(
    request: RepositoryScanRequest
):

    try:
        result = await scan_github_repository(
            str(request.repository_url)
        )

        return result

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc)
        ) from exc

    except httpx.HTTPStatusError as exc:

        status_code = exc.response.status_code

        if status_code == 404:
            raise HTTPException(
                status_code=404,
                detail=(
                    "Repository or requirements.txt file was not found. "
                    "Check that the repository is public and contains "
                    "requirements.txt."
                )
            ) from exc

        if (
            status_code == 403
            and exc.response.headers.get("X-RateLimit-Remaining") == "0"
        ):
            raise HTTPException(
                status_code=429,
                detail=(
                    "GitHub API rate limit exceeded. "
                    "Please try again later."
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
async def recommend_from_scan(scan_result: ScanResponse):

    result = build_recommendations(
        scan_result.model_dump()
    )

    return result
