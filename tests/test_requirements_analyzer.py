from supplyshield.analyzers.dependency.requirements_txt_analyzer import (
    RequirementsTxtAnalyzer,
)


def test_requirements_analyzer_ignores_comments_and_supports_unpinned(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text(
        "# comment\ndjango==2.2.0\nflask>=1.0.0\nrequests\n",
        encoding="utf-8",
    )

    dependencies = RequirementsTxtAnalyzer().analyze(path)

    assert [(item.name, item.version) for item in dependencies] == [
        ("django", "2.2.0"),
        ("flask", "1.0.0"),
        ("requests", ""),
    ]

