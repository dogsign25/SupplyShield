from supplyshield.analyzers.docker.docker_model import DockerFinding
from supplyshield.analyzers.secret.secret_model import SecretFinding
from supplyshield.core.result import ScanResult
from supplyshield.core.risk_engine import RiskEngine


def test_risk_engine_calculates_score_and_level():
    result = ScanResult(
        target=".",
        scanned_path=".",
        lockfile_found=False,
        secrets=[
            SecretFinding(
                type="API_KEY",
                file_path=".env",
                line_number=1,
                severity="HIGH",
                masked_value="fake****alue",
            )
        ],
        docker_findings=[
            DockerFinding(
                rule_id="RULE",
                message="message",
                severity="HIGH",
                file_path="Dockerfile",
                line_number=1,
            )
        ],
    )

    risk = RiskEngine().calculate(result)

    assert risk.score == 50
    assert risk.level == "MEDIUM"

