import json

from supplyshield.analyzers.dependency.package_json_analyzer import (
    PackageJsonAnalyzer,
)


def test_package_json_analyzer_parses_dependencies(tmp_path):
    path = tmp_path / "package.json"
    path.write_text(
        json.dumps(
            {
                "dependencies": {"express": "^4.17.1"},
                "devDependencies": {"pytest-like": "~1.2.3"},
            }
        ),
        encoding="utf-8",
    )

    dependencies = PackageJsonAnalyzer().analyze(path)

    assert [(item.name, item.version) for item in dependencies] == [
        ("express", "4.17.1"),
        ("pytest-like", "1.2.3"),
    ]

