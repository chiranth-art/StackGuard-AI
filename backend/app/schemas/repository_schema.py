
from pydantic import BaseModel, Field, HttpUrl

from app.schemas.scan_schema import ScanResponse


class RepositoryScanRequest(BaseModel):
    repository_url: HttpUrl = Field(
        ...,
        description="HTTPS URL of a public GitHub repository",
        examples=["https://github.com/fastapi/fastapi"]
    )


class RepositoryInfo(BaseModel):
    owner: str
    name: str
    url: str
    dependency_file: str


class RepositoryScanResponse(ScanResponse):
    repository: RepositoryInfo
