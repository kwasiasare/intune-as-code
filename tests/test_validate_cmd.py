from __future__ import annotations

import json

from rich.console import Console

from iac_cli.commands.validate_cmd import run_validate


def _write(path, doc):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc), encoding="utf-8")


def _valid_doc(name: str) -> dict:
    return {
        "schemaVersion": 1,
        "category": "profiles",
        "name": name,
        "graphResourceType": "settingsCatalogPolicy",
        "properties": {
            "name": name,
            "platforms": "windows10",
            "technologies": "mdm",
            "settings": [{"settingInstance": {"@odata.type": "x", "settingDefinitionId": "y"}}],
        },
        "assignments": [],
    }


def test_run_validate_passes_on_valid_repo(tmp_path):
    _write(tmp_path / "policies" / "profiles" / "policy-a.json", _valid_doc("Policy A"))
    console = Console(record=True)
    assert run_validate(tmp_path, None, console) == 0


def test_run_validate_fails_on_schema_violation(tmp_path):
    bad = _valid_doc("Policy A")
    del bad["graphResourceType"]
    _write(tmp_path / "policies" / "profiles" / "policy-a.json", bad)
    console = Console(record=True)
    assert run_validate(tmp_path, None, console) == 1


def test_run_validate_fails_on_duplicate_name(tmp_path):
    """Two different files claiming the same (category, name) would make
    `iac import`'s idempotency key ambiguous -- validate must reject it."""
    _write(tmp_path / "policies" / "profiles" / "policy-a.json", _valid_doc("Policy A"))
    _write(tmp_path / "policies" / "profiles" / "policy-a-dup.json", _valid_doc("Policy A"))
    console = Console(record=True)
    assert run_validate(tmp_path, None, console) == 1


def test_run_validate_empty_repo_is_ok(tmp_path):
    console = Console(record=True)
    assert run_validate(tmp_path, None, console) == 0


def test_run_validate_fails_on_slug_collision(tmp_path):
    """Two distinct names ('Policy A' and 'Policy A!') that slugify to the
    same value are a latent collision even though their filenames happen
    to differ today -- `iac validate` must flag it."""
    doc_a = _valid_doc("Policy A")
    doc_b = _valid_doc("Policy A!")
    _write(tmp_path / "policies" / "profiles" / "policy-a.json", doc_a)
    _write(tmp_path / "policies" / "profiles" / "policy-a-abc123.json", doc_b)
    console = Console(record=True)
    assert run_validate(tmp_path, None, console) == 1
