from __future__ import annotations

import json

from iac_cli.policy_store import iter_policy_files
from iac_cli.schema_validate import validate_document, validate_file


def test_all_sample_policies_are_valid(repo_root):
    files = list(iter_policy_files(repo_root))
    assert len(files) >= 9, "expected at least 3 sample policies per category"
    for path in files:
        result = validate_file(path)
        assert result.ok, f"{path}: {result.errors}"


def test_sample_policy_counts_per_category(repo_root):
    for category in ("profiles", "compliance", "asr"):
        files = list(iter_policy_files(repo_root, category))
        assert 3 <= len(files) <= 5, f"{category} has {len(files)} sample policies"


def test_missing_required_field_fails():
    doc = {
        "schemaVersion": 1,
        "category": "profiles",
        "name": "Broken",
        # graphResourceType intentionally omitted
        "properties": {"name": "Broken", "platforms": "windows10", "technologies": "mdm", "settings": []},
        "assignments": [],
    }
    errors = validate_document(doc)
    assert errors
    assert any("graphResourceType" in e for e in errors)


def test_unknown_category_fails():
    doc = {
        "schemaVersion": 1,
        "category": "not-a-real-category",
        "name": "Broken",
        "graphResourceType": "settingsCatalogPolicy",
        "properties": {"name": "Broken", "platforms": "windows10", "technologies": "mdm", "settings": []},
        "assignments": [],
    }
    errors = validate_document(doc)
    assert any("category" in e for e in errors)


def test_settings_catalog_requires_settings_array():
    doc = {
        "schemaVersion": 1,
        "category": "profiles",
        "name": "No settings",
        "graphResourceType": "settingsCatalogPolicy",
        "properties": {"name": "No settings", "platforms": "windows10", "technologies": "mdm"},
        "assignments": [],
    }
    errors = validate_document(doc)
    assert any("settings" in e for e in errors)


def test_category_directory_mismatch_is_a_validation_failure(tmp_path):
    doc = {
        "schemaVersion": 1,
        "category": "compliance",
        "name": "Mismatch",
        "graphResourceType": "deviceCompliancePolicy",
        "properties": {"@odata.type": "#microsoft.graph.windows10CompliancePolicy", "displayName": "Mismatch"},
        "assignments": [],
    }
    profiles_dir = tmp_path / "policies" / "profiles"
    profiles_dir.mkdir(parents=True)
    path = profiles_dir / "mismatch.json"
    path.write_text(json.dumps(doc), encoding="utf-8")

    result = validate_file(path)
    assert not result.ok
    assert any("does not match directory" in e for e in result.errors)


def test_filename_slug_mismatch_is_a_validation_failure(tmp_path):
    doc = {
        "schemaVersion": 1,
        "category": "profiles",
        "name": "My Profile",
        "graphResourceType": "settingsCatalogPolicy",
        "properties": {
            "name": "My Profile",
            "platforms": "windows10",
            "technologies": "mdm",
            "settings": [{"settingInstance": {"@odata.type": "x", "settingDefinitionId": "y"}}],
        },
        "assignments": [],
    }
    profiles_dir = tmp_path / "policies" / "profiles"
    profiles_dir.mkdir(parents=True)
    path = profiles_dir / "wrong-filename.json"
    path.write_text(json.dumps(doc), encoding="utf-8")

    result = validate_file(path)
    assert not result.ok
    assert any("does not match slugified name" in e for e in result.errors)


def test_hash_disambiguated_filename_passes_slug_consistency_check(tmp_path):
    """`policy_store.save_policy` appends a short hash suffix
    ('<slug>-<6 hex chars>.json') to disambiguate two distinct policy
    names that collide on the same slug -- that filename shape must still
    pass the filename/slug consistency check, not just the bare slug."""
    doc = {
        "schemaVersion": 1,
        "category": "profiles",
        "name": "My Profile",
        "graphResourceType": "settingsCatalogPolicy",
        "properties": {
            "name": "My Profile",
            "platforms": "windows10",
            "technologies": "mdm",
            "settings": [{"settingInstance": {"@odata.type": "x", "settingDefinitionId": "y"}}],
        },
        "assignments": [],
    }
    profiles_dir = tmp_path / "policies" / "profiles"
    profiles_dir.mkdir(parents=True)
    path = profiles_dir / "my-profile-a1b2c3.json"
    path.write_text(json.dumps(doc), encoding="utf-8")

    result = validate_file(path)
    assert result.ok, result.errors


def test_invalid_json_reports_error(tmp_path):
    path = tmp_path / "broken.json"
    path.write_text("{not valid json", encoding="utf-8")
    result = validate_file(path)
    assert not result.ok
    assert "invalid JSON" in result.errors[0]
