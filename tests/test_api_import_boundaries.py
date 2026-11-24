"""Architecture tests for production API import boundaries."""

import ast
from pathlib import Path

API_DIRECTORY = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "identity_threat_intelligence"
    / "api"
)


def test_production_api_does_not_import_test_modules():
    """Production API modules must not depend on the tests package."""

    violations = []

    for file_path in sorted(API_DIRECTORY.rglob("*.py")):
        source = file_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(file_path))

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules = [
                    alias.name
                    for alias in node.names
                ]

            elif isinstance(node, ast.ImportFrom):
                if node.level != 0:
                    continue

                modules = [node.module or ""]

            else:
                continue

            for module in modules:
                if module == "tests" or module.startswith("tests."):
                    violations.append(
                        f"{file_path.relative_to(API_DIRECTORY)}:"
                        f"{node.lineno}: {module}"
                    )

    assert not violations, (
        "Production API must not import test modules:\n"
        + "\n".join(violations)
    )
