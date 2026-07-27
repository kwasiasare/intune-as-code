"""`iac` CLI entry point (see pyproject.toml [project.scripts])."""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console

from iac_cli.auth import AuthConfigError
from iac_cli.commands.diff_cmd import run_diff
from iac_cli.commands.drift_cmd import run_drift
from iac_cli.commands.export_cmd import run_export
from iac_cli.commands.import_cmd import run_import
from iac_cli.commands.validate_cmd import run_validate
from iac_cli.config import CATEGORIES
from iac_cli.graph_client import GraphError
from iac_cli.schema_validate import SchemaNotFoundError

app = typer.Typer(
    name="iac",
    help="Intune-as-Code: export/validate/diff/import/drift for Microsoft Intune policies.",
    no_args_is_help=True,
)
console = Console()


def _category_option(value: list[str] | None) -> list[str] | None:
    if not value:
        return None
    for v in value:
        if v not in CATEGORIES:
            raise typer.BadParameter(f"{v!r} is not one of {CATEGORIES}")
    return value


CategoryOption = typer.Option(
    None,
    "--category",
    "-c",
    help="Limit to one or more categories (profiles, compliance, asr). Default: all.",
)
RepoRootOption = typer.Option(
    Path("."), "--repo-root", help="Path to the repo root (containing policies/).", exists=True
)


@app.command()
def export(
    category: list[str] = CategoryOption,
    repo_root: Path = RepoRootOption,
) -> None:
    """Export live tenant policies to policies/{category}/*.json."""
    code = run_export(repo_root, _category_option(category), console)
    raise typer.Exit(code)


@app.command()
def validate(
    category: str | None = typer.Option(None, "--category", "-c"),
    repo_root: Path = RepoRootOption,
) -> None:
    """Validate every policies/**/*.json against the normalized-policy schema."""
    code = run_validate(repo_root, category, console)
    raise typer.Exit(code)


@app.command()
def diff(
    category: list[str] = CategoryOption,
    repo_root: Path = RepoRootOption,
    check: bool = typer.Option(
        False, "--check", help="Exit non-zero if any differences are found."
    ),
) -> None:
    """Show a readable diff between repo policies and the live tenant."""
    code = run_diff(repo_root, _category_option(category), console, check=check)
    raise typer.Exit(code)


@app.command(name="import")
def import_(
    category: list[str] = CategoryOption,
    repo_root: Path = RepoRootOption,
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help=(
            "Shows planned actions without writing to Graph (it still reads "
            "the tenant via Graph to compute the plan)."
        ),
    ),
) -> None:
    """Idempotently create or update tenant policies from policies/**/*.json."""
    code = run_import(repo_root, _category_option(category), console, dry_run=dry_run)
    raise typer.Exit(code)


@app.command()
def drift(
    category: list[str] = CategoryOption,
    repo_root: Path = RepoRootOption,
    report: Path = typer.Option(
        Path("drift-report.md"), "--report", help="Where to write the markdown drift report."
    ),
) -> None:
    """Diff repo vs tenant, write a markdown report, and exit non-zero on drift."""
    code = run_drift(repo_root, _category_option(category), console, report)
    raise typer.Exit(code)


def main() -> None:
    """Console-script entry point (see pyproject.toml [project.scripts]).
    Wraps `app()` so expected failure modes (missing auth config, a Graph
    HTTP error, a missing schema file) print a short message instead of a
    raw traceback -- unexpected exceptions still surface in full.

    Exit code 2 is reserved for these command-level errors (couldn't even
    complete the operation) so it's never confused with exit code 1, which
    every command instead uses for "the operation completed but reported a
    problem" (drift detected, `diff --check` found differences, `validate`
    found an invalid policy, `import` had a per-policy failure). This
    distinction is what lets drift.yml tell "the tenant actually drifted"
    apart from "the drift check itself couldn't run" (e.g. an expired
    federated credential) instead of opening a false drift issue for the
    latter."""
    try:
        app()
    except (AuthConfigError, GraphError, SchemaNotFoundError) as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        raise SystemExit(2) from None


if __name__ == "__main__":
    main()
