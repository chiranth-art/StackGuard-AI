
import re


# Supported version operators
VERSION_PATTERN = re.compile(
    r"^(===|==|~=|!=|>=|<=|>|<)\s*(.+)$"
)

# Package name with optional extras and version constraint
PACKAGE_PATTERN = re.compile(
    r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$"
)


def parse_requirements(content: str) -> list[dict]:
    """
    Parse dependencies from a requirements.txt file.

    Extracts:
    - Package name
    - Version operator
    - Version
    - Original version constraint
    - Whether the version is exact

    Unsupported entries such as URLs, Git dependencies,
    pip options, and invalid package entries are skipped.
    """

    dependencies = []

    for line in content.splitlines():

        line = line.strip()

        # Skip empty lines and comments
        if not line or line.startswith("#"):
            continue

        # Skip unsupported entries
        if line.startswith(("-", "http://", "https://", "git+")):
            continue

                # Remove inline comments
        line = line.split("#", 1)[0].strip()

        # Remove environment markers
        if ";" in line:
            line = line.split(";", 1)[0].strip()

        if not line:
            continue

        # Extract package name and optional extras
        match = PACKAGE_PATTERN.match(line)

        if not match:
            continue

        package_name = match.group(1).lower()
        version_constraint = match.group(2).strip()

        operator = None
        version = None
        is_exact = False

        # Extract version operator and version number
        version_match = VERSION_PATTERN.match(version_constraint)

        if version_match:
            operator = version_match.group(1)
            version = version_match.group(2).strip()

            # Only == with a specific version is considered exact
            if operator == "==" and not any(
                symbol in version for symbol in ["*", ","]
            ):
                is_exact = True

        dependencies.append({
            "name": package_name,
            "operator": operator,
            "version": version,
            "version_constraint": version_constraint or "unspecified",
            "is_exact": is_exact
        })

    return dependencies
