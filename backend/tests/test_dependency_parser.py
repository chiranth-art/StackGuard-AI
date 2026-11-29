
from app.analyzers.dependency_parser import parse_requirements


def test_parse_exact_version():
    content = "requests==2.31.0"

    result = parse_requirements(content)

    assert len(result) == 1
    assert result[0]["name"] == "requests"
    assert result[0]["version"] == "2.31.0"
    assert result[0]["is_exact"] is True


def test_parse_multiple_dependencies():
    content = """
requests==2.31.0
flask==2.0.1
numpy==1.26.4
"""

    result = parse_requirements(content)

    assert len(result) == 3
    assert result[0]["name"] == "requests"
    assert result[1]["name"] == "flask"
    assert result[2]["name"] == "numpy"


def test_skip_comments_and_empty_lines():
    content = """
# This is a comment

requests==2.31.0

# Another comment
flask==2.0.1
"""

    result = parse_requirements(content)

    assert len(result) == 2


def test_parse_version_range():
    content = "flask>=2.0"

    result = parse_requirements(content)

    assert result[0]["name"] == "flask"
    assert result[0]["operator"] == ">="
    assert result[0]["version"] == "2.0"
    assert result[0]["is_exact"] is False


def test_parse_package_without_version():
    content = "numpy"

    result = parse_requirements(content)

    assert len(result) == 1
    assert result[0]["name"] == "numpy"
    assert result[0]["version"] is None
    assert result[0]["is_exact"] is False


def test_skip_unsupported_entries():
    content = """
requests==2.31.0
-r other-requirements.txt
https://example.com/package.whl
git+https://github.com/example/project.git
"""

    result = parse_requirements(content)

    assert len(result) == 1
    assert result[0]["name"] == "requests"


def test_parse_package_extras():
    content = "requests[security]==2.31.0"

    result = parse_requirements(content)

    assert len(result) == 1
    assert result[0]["name"] == "requests"
    assert result[0]["version"] == "2.31.0"


def test_remove_inline_comments():
    content = "requests==2.31.0 # HTTP library"

    result = parse_requirements(content)

    assert len(result) == 1
    assert result[0]["name"] == "requests"
    assert result[0]["version"] == "2.31.0"
def test_parse_environment_marker():
    """Test removing environment markers."""

    result = parse_requirements(
        "requests>=2.0; python_version >= '3.10'"
    )

    assert len(result) == 1
    assert result[0]["name"] == "requests"
    assert result[0]["operator"] == ">="
    assert result[0]["version"] == "2.0"


def test_skip_empty_environment_marker():
    """Test skipping entries containing only an environment marker."""

    result = parse_requirements(
        "; python_version >= '3.10'"
    )

    assert result == []


def test_skip_invalid_package_entry():
    """Test skipping invalid package entries."""

    result = parse_requirements(
        "!!!invalid-package-entry"
    )

    assert result == []