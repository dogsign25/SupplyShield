from supplyshield.analyzers.docker.docker_security_checker import (
    DockerSecurityChecker,
)


def test_docker_checker_detects_mvp_rules(tmp_path):
    path = tmp_path / "Dockerfile"
    path.write_text(
        "FROM python:latest\nENV API_KEY=fake_value_12345\nADD . /app\n",
        encoding="utf-8",
    )

    findings = DockerSecurityChecker().analyze(path, tmp_path)
    rule_ids = {finding.rule_id for finding in findings}

    assert {
        "DOCKER_LATEST_TAG",
        "DOCKER_SECRET_ENV",
        "DOCKER_ADD_USAGE",
        "DOCKER_MISSING_USER",
        "DOCKER_MISSING_HEALTHCHECK",
    } <= rule_ids

