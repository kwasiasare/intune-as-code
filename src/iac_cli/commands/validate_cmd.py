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

    for msg in _slug_collision_errors(repo_root, category):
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


def _slug_collision_errors(repo_root: Path, category: str | None) -> list[str]:
    """Two *distinct* policy names can still slugify to the same value
    (`slugify` strips case/punctuation -- "ASR: Office!" and "asr office"
    both become "asr-office"). `save_policy`/`iac export` disambiguates
    this automatically with a hash suffix, but a hand-authored repo file
    can't rely on that -- flag it here so the ambiguity is caught in
    review rather than surfacing later as one export silently overwriting
    another."""
    from iac_cli.policy_store import load_policy, slugify

    seen: dict[tuple[str, str], set[str]] = {}
    paths_by_key: dict[tuple[str, str], list[str]] = {}
    for path in iter_policy_files(repo_root, category):
        doc = load_policy(path)
        cat, name = doc.get("category"), doc.get("name")
        if not cat or not name:
            continue
        key = (cat, slugify(name))
        seen.setdefault(key, set()).add(name)
        paths_by_key.setdefault(key, []).append(str(path))

    errors = []
    for (cat, slug), names in seen.items():
        if len(names) > 1:
            errors.append(
                f"slug collision '{slug}' in category {cat!r} for distinct names "
                f"{sorted(names)}: {', '.join(paths_by_key[(cat, slug)])}"
            )
    return errors
