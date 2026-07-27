from __future__ import annotations

from pathlib import Path

from rich.console import Console
from rich.table import Table

from iac_cli.policy_store import iter_policy_files
from iac_cli.schema_validate import validate_file


def run_validate(repo_root: Path, category: str | None, console: Console) -> int:
    files = list(iter_policy_files(repo_root, category))
    if not files:
        console.print("[yellow]No policy files found.[/yellow]")
        return 0

    table = Table(title="iac validate")
    table.add_column("Status")
    table.add_column("File")
    table.add_column("Errors")

    any_failed = False
    for path in files:
        result = validate_file(path)
        rel = str(path.relative_to(repo_root))
        if result.ok:
            table.add_row("[green]ok[/green]", rel, "")
        else:
            any_failed = True
            table.add_row("[red]FAIL[/red]", rel, "\n".join(result.errors))

    console.print(table)

    dup_error = _duplicate_name_errors(repo_root, category)
    for msg in dup_error:
        console.print(f"[red]FAIL[/red] {msg}")
        any_failed = True

    if any_failed:
        console.print("[bold red]Validation failed.[/bold red]")
        return 1

    console.print(f"[bold green]{len(files)} polic{'y' if len(files) == 1 else 'ies'} valid.[/bold green]")
    return 0


def _duplicate_name_errors(repo_root: Path, category: str | None) -> list[str]:
    """Policy `name` must be unique within a category -- it's the import
    idempotency key. load_all() de-dupes by (category, name), so compare
    counts against a flat listing to catch collisions."""
    from iac_cli.policy_store import load_policy

    seen: dict[tuple[str, str], list[str]] = {}
    for path in iter_policy_files(repo_root, category):
        doc = load_policy(path)
        key = (doc.get("category"), doc.get("name"))
        seen.setdefault(key, []).append(str(path))

    errors = []
    for (cat, name), paths in seen.items():
        if len(paths) > 1:
            errors.append(f"duplicate name {name!r} in category {cat!r}: {', '.join(paths)}")
    return errors
