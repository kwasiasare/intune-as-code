from __future__ import annotations

from pathlib import Path

from rich.console import Console
from rich.table import Table

from iac_cli.auth import get_credential
from iac_cli.config import CATEGORY_TO_GRAPH_PATH
from iac_cli.graph_client import GraphClient
from iac_cli.normalize import graph_assign_body, graph_create_body, graph_update_body
from iac_cli.policy_store import load_all
from iac_cli.tenant_sync import ImportPlan, fetch_tenant_policies, plan_import

_ACTION_STYLE = {
    "create": "green",
    "update": "yellow",
    "noop": "dim",
    "assign": "cyan",
}


def build_plans(repo_root: Path, categories: list[str] | None, client: GraphClient) -> list[ImportPlan]:
    repo_docs = load_all(repo_root)
    if categories:
        repo_docs = {k: v for k, v in repo_docs.items() if k[0] in categories}

    tenant_snapshot = fetch_tenant_policies(client, categories)

    plans = []
    for key, repo_doc in sorted(repo_docs.items()):
        plans.append(plan_import(repo_doc, tenant_snapshot.get(key)))
    return plans, repo_docs


def apply_plan(client: GraphClient, plan: ImportPlan, repo_doc: dict) -> str:
    """Execute one plan against Graph. Returns the tenant id (new or
    existing) for logging."""
    base_path = CATEGORY_TO_GRAPH_PATH[plan.category]

    tenant_id = plan.tenant_id
    if plan.properties_action == "create":
        created = client.post(base_path, graph_create_body(repo_doc))
        tenant_id = created["id"]
    elif plan.properties_action == "update":
        client.patch(f"{base_path}/{tenant_id}", graph_update_body(repo_doc))

    if plan.assignments_action == "assign":
        client.post(f"{base_path}/{tenant_id}/assign", graph_assign_body(repo_doc))

    return tenant_id


def run_import(
    repo_root: Path,
    categories: list[str] | None,
    console: Console,
    *,
    dry_run: bool = False,
) -> int:
    credential = get_credential()
    client = GraphClient(credential)

    plans, repo_docs = build_plans(repo_root, categories, client)

    table = Table(title=f"iac import{' (dry run)' if dry_run else ''}")
    table.add_column("Category")
    table.add_column("Name")
    table.add_column("Properties")
    table.add_column("Assignments")

    for plan in plans:
        table.add_row(
            plan.category,
            plan.name,
            f"[{_ACTION_STYLE[plan.properties_action]}]{plan.properties_action}[/{_ACTION_STYLE[plan.properties_action]}]",
            f"[{_ACTION_STYLE[plan.assignments_action]}]{plan.assignments_action}[/{_ACTION_STYLE[plan.assignments_action]}]",
        )
        if not dry_run and not plan.is_noop:
            repo_doc = repo_docs[(plan.category, plan.name)]
            apply_plan(client, plan, repo_doc)

    console.print(table)

    changed = sum(1 for p in plans if not p.is_noop)
    if dry_run:
        console.print(f"[bold]{changed}[/bold] of {len(plans)} would change (dry run, nothing applied).")
    else:
        console.print(f"[bold green]{changed}[/bold green] of {len(plans)} policies changed.")
    return 0
