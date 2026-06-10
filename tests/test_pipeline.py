import json

from supplyshield.analyzers.vulnerability.vuln_analyzer import (
    VulnerabilityAnalyzer,
)
from supplyshield.core.pipeline import ScanPipeline


class FakeOsvClient:
    def query(self, name, ecosystem, version):
        if name == "demo":
            return [
                {
                    "id": "OSV-TEST-1",
                    "summary": "Test vulnerability",
                    "database_specific": {"severity": "HIGH"},
                    "references": [{"url": "https://example.invalid/advisory"}],
                }
            ]
        return []


def test_pipeline_writes_all_outputs_without_network(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "package.json").write_text(
        '{"dependencies": {"demo": "1.0.0"}}',
        encoding="utf-8",
    )
    pipeline = ScanPipeline(
        vulnerability_analyzer=VulnerabilityAnalyzer(FakeOsvClient())
    )

    result = pipeline.run("project", project, tmp_path)

    assert result.risk is not None
    assert (tmp_path / "outputs/reports/report.json").exists()
    assert (tmp_path / "outputs/reports/report.md").exists()
    assert (tmp_path / "outputs/sbom/sbom.json").exists()
    report = json.loads(
        (tmp_path / "outputs/reports/report.json").read_text(encoding="utf-8")
    )
    assert report["vulnerabilities"][0]["vulnerability_id"] == "OSV-TEST-1"

