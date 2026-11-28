
from app.integrations.github_client import (
    parse_github_repository_url,
    fetch_requirements_file,
)

from app.services.scan_service import scan_requirements


async def scan_github_repository(repository_url: str) -> dict:
    """
    Scan a public GitHub repository using its requirements.txt file.

    Repository code is never executed.
    """

    # Validate the repository URL.
    owner, repository = parse_github_repository_url(
        repository_url
    )

    # Retrieve requirements.txt.
    requirements_text = await fetch_requirements_file(
        repository_url
    )

    # Validate the integration response.
    if not isinstance(requirements_text, str):
        raise ValueError(
            "GitHub returned an invalid requirements.txt response"
        )

    if not requirements_text.strip():
        raise ValueError(
            "requirements.txt is empty"
        )

    # Run the existing dependency analysis pipeline.
    scan_result = await scan_requirements(
        requirements_text
    )

    # Validate the analysis response.
    if not isinstance(scan_result, dict):
        raise RuntimeError(
            "Dependency analysis returned an invalid response"
        )

    # Construct repository metadata.
    result = {
        "repository": {
            "owner": owner,
            "name": repository,
            "url": f"https://github.com/{owner}/{repository}",
            "dependency_file": "requirements.txt",
        },
        **scan_result,
    }

    return result
