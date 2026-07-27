"""Diff repo policy documents against tenant (live Graph) policy documents.

Both sides must already be normalized `dict`s in the format produced by
`normalize.build_policy_document` (repo docs come from `policy_store`,
tenant docs from `commands.export_cmd`'s in-memory export path). Diff
direction is repo (desired state) vs tenant (actual state):

  * ``added``   -- exists in repo, not in tenant: `iac import` would create it.
  * ``removed`` -- exists in tenant, not in repo: out-of-band tenant change
                   (or a deleted repo file) -- this is drift.
  * ``changed`` -- exists in both but content differs -- also drift.
"""

from __future__ import annotations

import difflib
from dataclasses import dataclass, field
from datetime import UTC, datetime

from iac_cli.normalize import canonical_json

PolicyKey = tuple[str, str]  # (category, name)


@dataclass
class PolicyDiff:
    category: str
    name: str
    status: str  # "added" | "removed" | "changed"
    text: str  # unified-diff body (empty diff header lines included)


@dataclass
class DiffReport:
    diffs: list[PolicyDiff] = field(default_factory=list)

    @property
    def has_changes(self) -> bool:
        return bool(self.diffs)

    def by_status(self, status: str) -> list[PolicyDiff]:
        return [d for d in self.diffs if d.status == status]


def _unified(tenant_doc: dict | None, repo_doc: dict | None, *, key: PolicyKey) -> str:
    tenant_text = canonical_json(tenant_doc).splitlines() if tenant_doc else []
    repo_text = canonical_json(repo_doc).splitlines() if repo_doc else []
    label = f"{key[0]}/{key[1]}"
    diff_lines = difflib.unified_diff(
        tenant_text,
        repo_text,
        fromfile=f"tenant:{label}",
        tofile=f"repo:{label}",
        lineterm="",
    )
    return "\n".join(diff_lines)


def compute_diff(
    repo_docs: dict[PolicyKey, dict], tenant_docs: dict[PolicyKey, dict]
) -> DiffReport:
    keys = sorted(set(repo_docs) | set(tenant_docs))
    diffs: list[PolicyDiff] = []
    for key in keys:
        repo_doc = repo_docs.get(key)
        tenant_doc = tenant_docs.get(key)
        if repo_doc and not tenant_doc:
            diffs.append(
                PolicyDiff(key[0], key[1], "added", _unified(None, repo_doc, key=key))
            )
        elif tenant_doc and not repo_doc:
            diffs.append(
                PolicyDiff(key[0], key[1], "removed", _unified(tenant_doc, None, key=key))
            )
        else:
            if canonical_json(repo_doc) != canonical_json(tenant_doc):
                diffs.append(
                    PolicyDiff(
                        key[0], key[1], "changed", _unified(tenant_doc, repo_doc, key=key)
                    )
                )
    return DiffReport(diffs=diffs)


_STATUS_STYLE = {
    "added": "green",
    "removed": "red",
    "changed": "yellow",
}

_STATUS_LABEL = {
    "added": "would create (in repo, not in tenant)",
    "removed": "tenant drift (in tenant, not in repo)",
    "changed": "tenant drift (content differs)",
}


def render_console(report: DiffReport, console) -> None:  # console: rich.console.Console
    from rich.syntax import Syntax

    if not report.has_changes:
        console.print("[bold green]No differences -- repo matches tenant.[/bold green]")
        return

    for d in report.diffs:
        style = _STATUS_STYLE.get(d.status, "white")
        console.rule(f"[{style}]{d.status.upper()}[/{style}] {d.category}/{d.name}")
        console.print(f"[dim]{_STATUS_LABEL.get(d.status, '')}[/dim]")
        if d.text:
            console.print(Syntax(d.text, "diff", theme="ansi_dark", word_wrap=True))


def render_markdown(report: DiffReport, *, generated_at: datetime | None = None) -> str:
    generated_at = generated_at or datetime.now(UTC)
    lines = [
        "# Intune drift report",
        "",
        f"Generated: {generated_at.strftime('%Y-%m-%d %H:%M UTC')}",
        "",
    ]
    if not report.has_changes:
        lines.append("No drift detected -- tenant matches the repo.")
        return "\n".join(lines) + "\n"

    added = report.by_status("added")
    removed = report.by_status("removed")
    changed = report.by_status("changed")

    lines.append(
        f"**{len(removed) + len(changed)} drifted policy(ies)**, "
        f"{len(added)} pending import (in repo, not yet imported)."
    )
    lines.append("")

    for title, items in (
        ("Out-of-band tenant changes (in tenant, not in repo)", removed),
        ("Modified in tenant (content differs from repo)", changed),
        ("Pending import (in repo, not yet in tenant)", added),
    ):
        if not items:
            continue
        lines.append(f"## {title}")
        lines.append("")
        for d in items:
            lines.append(f"### `{d.category}/{d.name}`")
            lines.append("")
            if d.text:
                lines.append("```diff")
                lines.append(d.text)
                lines.append("```")
            lines.append("")

    return "\n".join(lines) + "\n"
