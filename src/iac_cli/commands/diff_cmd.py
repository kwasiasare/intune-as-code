from __future__ import annotations

from pathlib import Path

from rich.console import Console

from iac_cli.auth import get_credential
from iac_cli.diffing import compute_diff, render_console
from iac_cli.graph_client import GraphClient
from iac_cli.policy_store import load_all
from iac_cli.tenant_sync import fetch_tenant_policies


def run_diff(
    repo_root: Path,
    categories: list[str] | None,
    console: Console,
    *,
    check: bool = False,
) -> int:
    repo_docs = load_all(repo_root)
    if categories:
        repo_docs = {k: v for k, v in repo_docs.items() if k[0] in categories}

    credential = get_credential()
    client = GraphClient(credential)
    tenant_snapshot = fetch_tenant_policies(client, categories)
    tenant_docs = {key: tp.doc for key, tp in tenant_snapshot.items()}

    report = compute_diff(repo_docs, tenant_docs)
    render_console(report, console)

    if check and report.has_changes:
        return 1
    return 0
