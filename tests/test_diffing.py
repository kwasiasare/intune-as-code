from __future__ import annotations

from iac_cli.diffing import compute_diff, render_markdown

DOC_A = {
    "schemaVersion": 1,
    "category": "profiles",
    "name": "Policy A",
    "graphResourceType": "settingsCatalogPolicy",
    "properties": {"name": "Policy A", "platforms": "windows10", "technologies": "mdm", "settings": []},
    "assignments": [],
}

DOC_A_CHANGED = {
    **DOC_A,
    "properties": {"name": "Policy A", "platforms": "windows10", "technologies": "mdm,microsoftSense", "settings": []},
}

DOC_B = {
    "schemaVersion": 1,
    "category": "profiles",
    "name": "Policy B",
    "graphResourceType": "settingsCatalogPolicy",
    "properties": {"name": "Policy B", "platforms": "windows10", "technologies": "mdm", "settings": []},
    "assignments": [],
}


def test_compute_diff_no_changes_when_identical():
    repo = {("profiles", "Policy A"): DOC_A}
    tenant = {("profiles", "Policy A"): dict(DOC_A)}
    report = compute_diff(repo, tenant)
    assert not report.has_changes
    assert report.diffs == []


def test_compute_diff_detects_added_in_repo_only():
    repo = {("profiles", "Policy A"): DOC_A}
    tenant: dict = {}
    report = compute_diff(repo, tenant)
    assert report.has_changes
    assert len(report.diffs) == 1
    assert report.diffs[0].status == "added"
    assert report.diffs[0].category == "profiles"
    assert report.diffs[0].name == "Policy A"


def test_compute_diff_detects_removed_in_tenant_only():
    repo: dict = {}
    tenant = {("profiles", "Policy A"): DOC_A}
    report = compute_diff(repo, tenant)
    assert report.has_changes
    assert report.diffs[0].status == "removed"


def test_compute_diff_detects_changed_content():
    repo = {("profiles", "Policy A"): DOC_A_CHANGED}
    tenant = {("profiles", "Policy A"): DOC_A}
    report = compute_diff(repo, tenant)
    assert report.has_changes
    assert report.diffs[0].status == "changed"
    assert "microsoftSense" in report.diffs[0].text


def test_compute_diff_multiple_policies_mixed_statuses():
    repo = {
        ("profiles", "Policy A"): DOC_A_CHANGED,
        ("profiles", "Policy B"): DOC_B,
    }
    tenant = {
        ("profiles", "Policy A"): DOC_A,
    }
    report = compute_diff(repo, tenant)
    statuses = {(d.category, d.name): d.status for d in report.diffs}
    assert statuses[("profiles", "Policy A")] == "changed"
    assert statuses[("profiles", "Policy B")] == "added"


def test_render_markdown_no_drift():
    report = compute_diff({("profiles", "Policy A"): DOC_A}, {("profiles", "Policy A"): dict(DOC_A)})
    md = render_markdown(report)
    assert "No drift detected" in md


def test_render_markdown_with_drift_sections():
    repo = {("profiles", "Policy A"): DOC_A_CHANGED, ("profiles", "Policy B"): DOC_B}
    tenant = {("profiles", "Policy A"): DOC_A}
    report = compute_diff(repo, tenant)
    md = render_markdown(report)
    assert "# Intune drift report" in md
    assert "Modified in tenant" in md
    assert "Pending import" in md
    assert "profiles/Policy A" in md
    assert "profiles/Policy B" in md
