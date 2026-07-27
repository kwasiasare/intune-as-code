from __future__ import annotations

from pathlib import Path

from rich.console import Console
from rich.table import Table

from iac_cli.auth import get_credential
from iac_cli.config import (
    CATEGORY_COMPLIANCE,
    CATEGORY_TO_GRAPH_PATH,
    RESOURCE_TYPE_SETTINGS_CATALOG,
)
from iac_cli.graph_client import GraphClient
from iac_cli.normalize import (
    graph_assign_body,
    graph_create_body,
    graph_schedule_actions_body,
    graph_update_body,
)
from iac_cli.policy_store import load_all
from iac_cli.tenant_sync import ImportPlan, fetch_tenant_policies, plan_import

_ACTION_STYLE = {
    "create": "green",
    "update": "yellow",
    "noop": "dim",
    "assign": "cyan",
}


def build_plans(
    repo_root: Path, categories: list[str] | None, client: GraphClient
) -> tuple[list[ImportPlan], dict]:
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
    existing) for logging. Raises on any Graph/HTTP failure -- callers
    (`run_import`) are responsible for isolating one policy's failure from
    the rest of the batch."""
    base_path = CATEGORY_TO_GRAPH_PATH[plan.category]
    graph_resource_type = repo_doc["graphResourceType"]

    tenant_id = plan.tenant_id
    if plan.properties_action == "create":
        created = client.post(base_path, graph_create_body(repo_doc))
        # A 204/empty body here would mean Graph accepted the create but
        # gave us nothing to key off of -- fail loudly rather than crash
        # with a raw KeyError/TypeError on `created["id"]`.
        if not created or "id" not in created:
            raise RuntimeError(
                f"Graph POST {base_path} returned no body (or no 'id') creating "
                f"{plan.category}/{plan.name!r} -- cannot determine the new tenant id"
            )
        tenant_id = created["id"]
    elif plan.properties_action == "update":
        if graph_resource_type == RESOURCE_TYPE_SETTINGS_CATALOG:
            # PATCH /configurationPolicies/{id} does not update `settings`
            # (it's a navigation property, silently ignored by a partial
            # PATCH) -- a full-body PUT is required, matching the approach
            # IntuneCD/IntuneManagement use for Settings Catalog policies.
            client.put(f"{base_path}/{tenant_id}", graph_update_body(repo_doc))
        else:
            client.patch(f"{base_path}/{tenant_id}", graph_update_body(repo_doc))

    if plan.category == CATEGORY_COMPLIANCE and plan.properties_action in ("create", "update"):
        # scheduledActionsForRule is also a navigation property -- it can
        # only be set/updated via the dedicated scheduleActionsForRules
        # action endpoint, never via PATCH/PUT on the policy resource
        # itself.
        scheduled_actions = repo_doc.get("properties", {}).get("scheduledActionsForRule")
        if scheduled_actions:
            client.post(
                f"{base_path}/{tenant_id}/scheduleActionsForRules",
                graph_schedule_actions_body(repo_doc),
            )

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
    table.add_column("Status")

    any_failed = False
    # One bad policy must not abort the whole batch, and the table must
    # always be printed (even on an unexpected error) so a partially-applied
    # run is still visible -- hence try/finally rather than a plain loop.
    try:
        for plan in plans:
            status = "[dim]dry run[/dim]" if dry_run else "[dim]noop[/dim]"
            if not dry_run and not plan.is_noop:
                repo_doc = repo_docs[(plan.category, plan.name)]
                try:
                    apply_plan(client, plan, repo_doc)
                    status = "[green]ok[/green]"
                except Exception as exc:
                    any_failed = True
                    status = f"[bold red]FAILED[/bold red]: {exc}"

            table.add_row(
                plan.category,
                plan.name,
                f"[{_ACTION_STYLE[plan.properties_action]}]{plan.properties_action}[/{_ACTION_STYLE[plan.properties_action]}]",
                f"[{_ACTION_STYLE[plan.assignments_action]}]{plan.assignments_action}[/{_ACTION_STYLE[plan.assignments_action]}]",
                status,
            )
    finally:
        console.print(table)

    changed = sum(1 for p in plans if not p.is_noop)
    if dry_run:
        console.print(f"[bold]{changed}[/bold] of {len(plans)} would change (dry run, nothing applied).")
        return 0

    if any_failed:
        console.print(
            "[bold red]One or more policies failed to import -- see the Status column above.[/bold red]"
        )
        return 1

    console.print(f"[bold green]{changed}[/bold green] of {len(plans)} policies changed.")
    return 0
