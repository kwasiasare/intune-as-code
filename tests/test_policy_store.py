from __future__ import annotations

from iac_cli.policy_store import (
    iter_policy_files,
    load_all,
    load_policy,
    policy_file_path,
    save_policy,
    slugify,
)


def test_slugify_basic():
    assert slugify("Windows - BitLocker Baseline") == "windows-bitlocker-baseline"


def test_slugify_collapses_punctuation_and_case():
    assert slugify("ASR:  Office / Application Rules!!") == "asr-office-application-rules"


def test_slugify_empty_falls_back():
    assert slugify("   ") == "policy"


def test_policy_file_path(tmp_path):
    path = policy_file_path(tmp_path, "profiles", "My Profile")
    assert path == tmp_path / "policies" / "profiles" / "my-profile.json"


def test_save_and_load_round_trip(tmp_path):
    doc = {
        "schemaVersion": 1,
        "category": "profiles",
        "name": "My Profile",
        "graphResourceType": "settingsCatalogPolicy",
        "properties": {"name": "My Profile", "platforms": "windows10", "technologies": "mdm", "settings": []},
        "assignments": [],
    }
    path = save_policy(tmp_path, doc)
    assert path.exists()
    loaded = load_policy(path)
    assert loaded == doc


def test_save_policy_is_canonically_formatted(tmp_path):
    doc = {
        "assignments": [],
        "category": "profiles",
        "graphResourceType": "settingsCatalogPolicy",
        "name": "Z Profile",
        "properties": {"name": "Z Profile", "platforms": "windows10", "settings": [], "technologies": "mdm"},
        "schemaVersion": 1,
    }
    path = save_policy(tmp_path, doc)
    text = path.read_text(encoding="utf-8")
    assert text.startswith('{\n  "assignments"')  # alphabetically-first key first
    assert text.endswith("}\n")


def test_iter_policy_files_filters_by_category(repo_root):
    profiles_only = list(iter_policy_files(repo_root, "profiles"))
    assert profiles_only
    assert all(p.parent.name == "profiles" for p in profiles_only)


def test_load_all_keys_by_category_and_name(repo_root):
    all_docs = load_all(repo_root)
    assert ("profiles", "Windows - BitLocker Baseline") in all_docs
    assert ("compliance", "Windows - Corporate Baseline") in all_docs
    assert ("asr", "ASR - Office Application Rules") in all_docs
