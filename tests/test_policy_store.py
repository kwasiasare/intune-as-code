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


def _doc(name: str) -> dict:
    return {
        "schemaVersion": 1,
        "category": "profiles",
        "name": name,
        "graphResourceType": "settingsCatalogPolicy",
        "properties": {"name": name, "platforms": "windows10", "technologies": "mdm", "settings": []},
        "assignments": [],
    }


def test_save_policy_without_existing_slugs_uses_plain_slug(tmp_path):
    """Back-compat: callers that don't opt into collision tracking (e.g.
    existing tests, or a one-off save_policy call) get the old, simple
    behavior."""
    path = save_policy(tmp_path, _doc("Policy A"))
    assert path.name == "policy-a.json"


def test_save_policy_disambiguates_slug_collision_with_a_hash_suffix(tmp_path):
    """'Policy A' and 'Policy A!' both slugify to 'policy-a' -- the second
    save in the same batch must not silently overwrite the first."""
    existing: dict[str, str] = {}
    path_a = save_policy(tmp_path, _doc("Policy A"), existing_slugs=existing)
    path_b = save_policy(tmp_path, _doc("Policy A!"), existing_slugs=existing)

    assert path_a.name == "policy-a.json"
    assert path_a != path_b
    assert path_b.stem.startswith("policy-a-")
    assert path_b.stem != "policy-a"
    assert path_a.exists() and path_b.exists()
    assert load_policy(path_a)["name"] == "Policy A"
    assert load_policy(path_b)["name"] == "Policy A!"


def test_save_policy_resaving_same_name_is_not_a_collision(tmp_path):
    """Re-exporting the same (unchanged) policy twice in one run must keep
    its original slug -- only a *different* name colliding on the same
    slug should trigger the hash suffix."""
    existing: dict[str, str] = {}
    path_1 = save_policy(tmp_path, _doc("Policy A"), existing_slugs=existing)
    path_2 = save_policy(tmp_path, _doc("Policy A"), existing_slugs=existing)
    assert path_1 == path_2
    assert path_1.name == "policy-a.json"
