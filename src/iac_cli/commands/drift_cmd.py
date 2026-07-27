from __future__ import annotations

from pathlib import Path

from rich.console import Console

from iac_cli.auth import get_credential
from iac_cli.diffing import compute_diff, render_console, render_markdown
from iac_cli.graph_client import GraphClient
from iac_cli.policy_store import load_all
from iac_cli.tenant_sync import fetch_tenant_policies


def run_drift(
    repo_root: Path,
    categories: list[str] | None,
    console: Console,
    report_path: Path,
) -> int:
    """`diff --check` plus a markdown report on disk.

    Returns 1 when drift is detected, 0 when the repo matches the tenant.
    Any failure to *complete* the check at all (auth error, Graph HTTP
    error, missing schema) is raised as an exception instead of returned
    here -- `cli.main()` catches it and exits 2. drift.yml relies on this
    split: exit 1 means "open/refresh the drift issue", exit 2 means "the
    job itself is broken, do not treat it as drift"."""
    repo_docs = load_all(repo_root)
    if categories:
        repo_docs = {k: v for k, v in repo_docs.items() if k[0] in categories}

    credential = get_credential()
    client = GraphClient(credential)
    tenant_snapshot = fetch_tenant_policies(client, categories)
    tenant_docs = {key: tp.doc for key, tp in tenant_snapshot.items()}

    report = compute_diff(repo_docs, tenant_docs)
    render_console(report, console)

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(render_markdown(report), encoding="utf-8")
    console.print(f"Drift report written to {report_path}")

    return 1 if report.has_changes else 0
