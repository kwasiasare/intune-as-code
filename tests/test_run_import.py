"""`run_import()` end-to-end: per-row failure isolation, the table always
being printed, and the process exit code reflecting whether *any* row
failed. `apply_plan()` itself is covered in detail in
`test_import_apply.py` -- these tests exercise the orchestration around it
with a mocked Graph transport (`responses`), no real credentials."""

from __future__ import annotations

import json

import responses
from rich.console import Console

from iac_cli.commands.import_cmd import run_import
from iac_cli.config import GRAPH_BASE_URL


class _NoAuth:
    def get_token(self, *_a, **_kw):
        class _Tok:
            token = "test-token"

        return _Tok()


def _profile_doc(name: str) -> dict:
    return {
        "schemaVersion": 1,
        "category": "profiles",
        "name": name,
        "graphResourceType": "settingsCatalogPolicy",
        "properties": {"name": name, "platforms": "windows10", "technologies": "mdm", "settings": []},
        "assignments": [],
    }


def _write_repo(tmp_path, *names: str):
    for name in names:
        path = tmp_path / "policies" / "profiles" / f"{name.lower().replace(' ', '-')}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(_profile_doc(name)), encoding="utf-8")


def _mock_empty_tenant():
    """No existing tenant policies -- every repo policy plans as `create`."""
    responses.add(
        responses.GET,
        f"{GRAPH_BASE_URL}/deviceManagement/configurationPolicies",
        json={"value": []},
        status=200,
    )
    responses.add(
        responses.GET,
        f"{GRAPH_BASE_URL}/deviceManagement/deviceCompliancePolicies",
        json={"value": []},
        status=200,
    )


@responses.activate
def test_run_import_isolates_one_failure_and_still_applies_the_rest(tmp_path, monkeypatch):
    monkeypatch.setattr("iac_cli.commands.import_cmd.get_credential", lambda: _NoAuth())
    _write_repo(tmp_path, "Policy A", "Policy B")
    _mock_empty_tenant()

    base = f"{GRAPH_BASE_URL}/deviceManagement/configurationPolicies"
    # Sorted plan order is alphabetical by name -> Policy A first, Policy B
    # second; `responses` serves repeated registrations for the same URL
    # in the order they were added.
    responses.add(responses.POST, base, json={"id": "policy-a-id"}, status=201)
    responses.add(responses.POST, f"{base}/policy-a-id/assign", status=204)
    responses.add(responses.POST, base, status=400, json={"error": {"message": "boom"}})

    console = Console(record=True)
    code = run_import(tmp_path, None, console)

    assert code == 1
    output = console.export_text()
    assert "Policy A" in output
    assert "Policy B" in output
    assert "FAILED" in output
    # Policy A must not be rolled back / hidden just because Policy B failed.
    create_calls = [c for c in responses.calls if c.request.method == "POST" and c.request.url == base]
    assert len(create_calls) == 2


@responses.activate
def test_run_import_dry_run_makes_no_write_calls_and_exits_zero(tmp_path, monkeypatch):
    monkeypatch.setattr("iac_cli.commands.import_cmd.get_credential", lambda: _NoAuth())
    _write_repo(tmp_path, "Policy A")
    _mock_empty_tenant()

    console = Console(record=True)
    code = run_import(tmp_path, None, console, dry_run=True)

    assert code == 0
    assert not any(c.request.method in ("POST", "PATCH", "PUT") for c in responses.calls)
    output = console.export_text()
    assert "dry run" in output


@responses.activate
def test_run_import_all_succeed_exits_zero(tmp_path, monkeypatch):
    monkeypatch.setattr("iac_cli.commands.import_cmd.get_credential", lambda: _NoAuth())
    _write_repo(tmp_path, "Policy A")
    _mock_empty_tenant()

    base = f"{GRAPH_BASE_URL}/deviceManagement/configurationPolicies"
    responses.add(responses.POST, base, json={"id": "policy-a-id"}, status=201)

    console = Console(record=True)
    code = run_import(tmp_path, None, console)

    assert code == 0
    assert "FAILED" not in console.export_text()
