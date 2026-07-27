from __future__ import annotations

from pathlib import Path

from rich.console import Console
from rich.table import Table

from iac_cli.auth import get_credential
from iac_cli.graph_client import GraphClient
from iac_cli.policy_store import save_policy
from iac_cli.tenant_sync import fetch_tenant_policies


def run_export(repo_root: Path, categories: list[str] | None, console: Console) -> int:
    credential = get_credential()
    client = GraphClient(credential)
    snapshot = fetch_tenant_policies(client, categories)

    table = Table(title="iac export")
    table.add_column("Category")
    table.add_column("Name")
    table.add_column("File")

    for (category, name), tenant_policy in sorted(snapshot.items()):
        path = save_policy(repo_root, tenant_policy.doc)
        table.add_row(category, name, str(path.relative_to(repo_root)))

    console.print(table)
    plural = "y" if len(snapshot) == 1 else "ies"
    console.print(f"[bold green]Exported {len(snapshot)} polic{plural}.[/bold green]")
    return 0
