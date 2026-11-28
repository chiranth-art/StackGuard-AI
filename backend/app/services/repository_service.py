
from app.integrations.github_client import (
    parse_github_repository_url,
    fetch_requirements_file
)

from app.services.scan_service import scan_requirements


async def scan_github_repository(repository_url: str) -> dict:
    """
    Scan a public GitHub repository using its requirements.txt file.

    Workflow:
    1. Validate the GitHub repository URL.
    2. Extract repository owner and name.
    3. Retrieve requirements.txt from GitHub.
    4. Run the existing StackGuard AI analysis pipeline.
    5. Return repository information and scan results.

    Repository code is never executed.
    """

    # Validate repository URL and extract details
    owner, repository = parse_github_repository_url(
        repository_url
    )

    # Retrieve requirements.txt from GitHub
    requirements_text = await fetch_requirements_file(
        repository_url
    )

    # Reuse the existing five-analyzer pipeline
    scan_result = await scan_requirements(
        requirements_text
    )

    # Build the complete repository scan response
    result = {
        "repository": {
            "owner": owner,
            "name": repository,
            "url": f"https://github.com/{owner}/{repository}",
            "dependency_file": "requirements.txt"
        },
        **scan_result
    }

    return result
