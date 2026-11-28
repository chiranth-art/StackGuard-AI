
from fastapi import FastAPI, UploadFile, File, HTTPException

from app.services.scan_service import scan_requirements
from app.schemas.scan_schema import ScanResponse


app = FastAPI(
    title="StackGuard AI",
    description="Smart Software Dependency Risk Analyzer and Technology Stack Recommendation System",
    version="1.0.0"
)


@app.get("/")
def home():
    return {
        "project": "StackGuard AI",
        "message": "Welcome to StackGuard AI",
        "status": "running"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "StackGuard AI Backend"
    }


@app.post(
    "/api/v1/scans/upload",
    response_model=ScanResponse,
    summary="Scan Python dependencies",
    description="Analyze a requirements.txt file for vulnerabilities, maintenance, license, and version health."
)
async def upload_requirements(file: UploadFile = File(...)):

    # Validate filename
    if file.filename != "requirements.txt":
        raise HTTPException(
            status_code=400,
            detail="Please upload a file named requirements.txt"
        )

    try:
        # Maximum file size: 1 MB
        max_file_size = 1024 * 1024

        # Read at most 1 MB + 1 byte
        file_content = await file.read(max_file_size + 1)

        # Reject files larger than 1 MB
        if len(file_content) > max_file_size:
            raise HTTPException(
                status_code=413,
                detail="File size exceeds the 1 MB limit"
            )

        # Reject empty files
        if not file_content.strip():
            raise HTTPException(
                status_code=400,
                detail="The uploaded requirements.txt file is empty"
            )

        # Decode file using UTF-8
        try:
            requirements_text = file_content.decode("utf-8")

        except UnicodeDecodeError:
            raise HTTPException(
                status_code=400,
                detail="File must contain valid UTF-8 text"
            )

        # Scan dependencies
        result = await scan_requirements(requirements_text)

        return result

    finally:
        # Always close the uploaded file
        await file.close()
