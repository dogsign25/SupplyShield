from __future__ import annotations

from pathlib import Path

from supplyshield.analyzers.dependency.dependency_model import Dependency
from supplyshield.analyzers.dependency.package_json_analyzer import (
    PackageJsonAnalyzer,
)
from supplyshield.analyzers.dependency.requirements_txt_analyzer import (
    RequirementsTxtAnalyzer,
)
from supplyshield.analyzers.docker.docker_model import DockerFinding
from supplyshield.analyzers.docker.docker_security_checker import (
    DockerSecurityChecker,
)
from supplyshield.analyzers.secret.secret_model import SecretFinding
from supplyshield.analyzers.secret.secret_scanner import (
    SCANNABLE_SUFFIXES,
    SecretScanner,
)
from supplyshield.github.file_collector import collect_files

LOCKFILES = {
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "Pipfile.lock",
    "uv.lock",
}


class ProjectScanner:
    def scan(
        self, root: Path
    ) -> tuple[
        list[Dependency],
        list[SecretFinding],
        list[DockerFinding],
        list[str],
        bool,
    ]:
        dependencies: list[Dependency] = []
        secrets: list[SecretFinding] = []
        docker_findings: list[DockerFinding] = []
        warnings: list[str] = []
        files = collect_files(root)

        package_analyzer = PackageJsonAnalyzer()
        requirements_analyzer = RequirementsTxtAnalyzer()
        secret_scanner = SecretScanner()
        docker_checker = DockerSecurityChecker()

        for path in files:
            relative_path = path.relative_to(root)
            try:
                if path.name == "package.json":
                    parsed = package_analyzer.analyze(path)
                    dependencies.extend(
                        item.model_copy(
                            update={"source_file": str(relative_path)}
                        )
                        for item in parsed
                    )
                elif path.name == "requirements.txt":
                    parsed = requirements_analyzer.analyze(path)
                    dependencies.extend(
                        item.model_copy(
                            update={"source_file": str(relative_path)}
                        )
                        for item in parsed
                    )
            except Exception as exc:
                warnings.append(
                    f"Dependency analysis failed for {relative_path}: "
                    f"{type(exc).__name__}"
                )

            if path.name == "Dockerfile":
                try:
                    docker_findings.extend(docker_checker.analyze(path, root))
                except Exception as exc:
                    warnings.append(
                        f"Docker analysis failed for {relative_path}: "
                        f"{type(exc).__name__}"
                    )

            if (
                path.name == "Dockerfile"
                or path.name == ".env"
                or path.suffix.lower() in SCANNABLE_SUFFIXES
            ):
                try:
                    secrets.extend(secret_scanner.scan_file(path, root))
                except Exception as exc:
                    warnings.append(
                        f"Secret analysis failed for {relative_path}: "
                        f"{type(exc).__name__}"
                    )

        lockfile_found = any(path.name in LOCKFILES for path in files)
        return dependencies, secrets, docker_findings, warnings, lockfile_found

