from __future__ import annotations

import subprocess
from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from supplyshield.core.pipeline import ScanPipeline
from supplyshield.github.repo_cloner import cloned_repository, is_github_url

app = typer.Typer(
    help="SupplyShield defensive software supply chain security scanner.",
    no_args_is_help=True,
)
console = Console()


@app.callback()
def main() -> None:
    """Run SupplyShield commands."""


def _run_scan(target: str, scan_path: Path) -> None:
    result = ScanPipeline().run(target, scan_path)
    risk = result.risk
    table = Table(show_header=False, box=None)
    table.add_row("Risk Score", str(risk.score if risk else "N/A"))
    table.add_row("Risk Level", risk.level if risk else "N/A")
    table.add_row("Dependencies", str(len(result.dependencies)))
    table.add_row("Vulnerabilities", str(len(result.vulnerabilities)))
    table.add_row("Secrets", str(len(result.secrets)))
    table.add_row("Docker Findings", str(len(result.docker_findings)))
    console.print(Panel(table, title="SupplyShield Scan Complete"))
    console.print("JSON Report: outputs/reports/report.json")
    console.print("Markdown Report: outputs/reports/report.md")
    console.print("SBOM: outputs/sbom/sbom.json")
    if result.warnings:
        console.print(f"[yellow]Warnings: {len(result.warnings)}[/yellow]")


@app.command()
def scan(
    target: str = typer.Argument(
        ...,
        help="Local project directory or public GitHub repository URL.",
    ),
) -> None:
    """Scan a local directory or public GitHub repository."""
    try:
        if is_github_url(target):
            console.print("[cyan]Cloning public GitHub repository...[/cyan]")
            with cloned_repository(target) as repository:
                _run_scan(target, repository)
            return

        path = Path(target).expanduser().resolve()
        if not path.is_dir():
            raise typer.BadParameter(
                "Target must be an existing directory or a public GitHub URL."
            )
        _run_scan(target, path)
    except subprocess.TimeoutExpired:
        console.print("[red]Git clone timed out.[/red]")
        raise typer.Exit(code=2)
    except subprocess.CalledProcessError as exc:
        message = (exc.stderr or "Git clone failed.").strip()
        console.print(f"[red]{message}[/red]")
        raise typer.Exit(code=2)
    except (OSError, ValueError) as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=2)


if __name__ == "__main__":
    app()
