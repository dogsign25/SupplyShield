from supplyshield.analyzers.dependency.dependency_model import Dependency
from supplyshield.sbom.sbom_generator import SbomGenerator


def test_sbom_generator_creates_cyclonedx_like_component():
    dependency = Dependency(
        name="express",
        version="4.17.1",
        ecosystem="npm",
        source_file="package.json",
    )

    sbom = SbomGenerator().generate([dependency])
    payload = sbom.model_dump(by_alias=True)

    assert payload["bomFormat"] == "CycloneDX"
    assert payload["metadata"]["component_count"] == 1
    assert payload["components"][0]["purl"] == "pkg:npm/express@4.17.1"

