from __future__ import annotations

import copy

from iac_cli.normalize import (
    build_policy_document,
    canonical_json,
    graph_assign_body,
    graph_create_body,
    graph_update_body,
    normalize_graph_object,
)


def test_strip_volatile_removes_fields_at_every_depth():
    raw = {
        "id": "abc",
        "name": "Keep me",
        "createdDateTime": "2026-01-01T00:00:00Z",
        "nested": {
            "id": "nested-id",
            "version": 4,
            "keep": "value",
        },
        "settings": [{"id": "0", "settingInstance": {"settingDefinitionId": "x"}}],
    }
    normalized = normalize_graph_object(raw)

    assert "id" not in normalized
    assert "createdDateTime" not in normalized
    assert normalized["name"] == "Keep me"
    assert "id" not in normalized["nested"]
    assert "version" not in normalized["nested"]
    assert normalized["nested"]["keep"] == "value"
    assert "id" not in normalized["settings"][0]
    assert normalized["settings"][0]["settingInstance"]["settingDefinitionId"] == "x"


def test_odata_type_is_preserved():
    raw = {"@odata.type": "#microsoft.graph.windows10CompliancePolicy", "id": "abc"}
    normalized = normalize_graph_object(raw)
    assert normalized["@odata.type"] == "#microsoft.graph.windows10CompliancePolicy"


def test_build_policy_document_shape(raw_settings_catalog_item, raw_assignments):
    doc = build_policy_document(
        category="profiles",
        raw_resource=raw_settings_catalog_item,
        raw_assignments=raw_assignments,
    )
    assert doc["schemaVersion"] == 1
    assert doc["category"] == "profiles"
    assert doc["name"] == "Test Profile"
    assert doc["graphResourceType"] == "settingsCatalogPolicy"
    assert "id" not in doc["properties"]
    assert doc["assignments"][0]["target"]["groupId"] == "22222222-2222-2222-2222-222222222222"
    assert "id" not in doc["assignments"][0]


def test_normalization_round_trip_is_order_independent(raw_settings_catalog_item, raw_assignments):
    """Exporting the same tenant policy twice, where Graph returns the
    `settings` array in a different order the second time, must produce
    byte-identical normalized JSON."""
    doc_a = build_policy_document(
        category="profiles",
        raw_resource=raw_settings_catalog_item,
        raw_assignments=raw_assignments,
    )

    reordered = copy.deepcopy(raw_settings_catalog_item)
    reordered["settings"] = list(reversed(reordered["settings"]))
    doc_b = build_policy_document(
        category="profiles", raw_resource=reordered, raw_assignments=raw_assignments
    )

    assert canonical_json(doc_a) == canonical_json(doc_b)


def test_normalization_round_trip_ignores_id_churn(raw_settings_catalog_item, raw_assignments):
    """A policy re-fetched after Graph reassigns internal per-setting `id`
    ordinals (but with unchanged content) must normalize identically."""
    mutated = copy.deepcopy(raw_settings_catalog_item)
    mutated["id"] = "99999999-9999-9999-9999-999999999999"
    mutated["version"] = 99
    mutated["lastModifiedDateTime"] = "2027-01-01T00:00:00Z"
    for setting in mutated["settings"]:
        setting["id"] = "different"

    doc_original = build_policy_document(
        category="profiles",
        raw_resource=raw_settings_catalog_item,
        raw_assignments=raw_assignments,
    )
    doc_mutated = build_policy_document(
        category="profiles", raw_resource=mutated, raw_assignments=raw_assignments
    )

    assert canonical_json(doc_original) == canonical_json(doc_mutated)


def test_graph_create_body_uses_name_for_settings_catalog(raw_settings_catalog_item, raw_assignments):
    doc = build_policy_document(
        category="profiles",
        raw_resource=raw_settings_catalog_item,
        raw_assignments=raw_assignments,
    )
    body = graph_create_body(doc)
    assert body["name"] == "Test Profile"
    assert "id" not in body


def test_graph_create_body_uses_display_name_for_compliance():
    doc = {
        "schemaVersion": 1,
        "category": "compliance",
        "name": "Windows Baseline",
        "graphResourceType": "deviceCompliancePolicy",
        "properties": {
            "@odata.type": "#microsoft.graph.windows10CompliancePolicy",
            "displayName": "Windows Baseline",
        },
        "assignments": [],
    }
    body = graph_create_body(doc)
    assert body["displayName"] == "Windows Baseline"

    update_body = graph_update_body(doc)
    assert update_body == body


def test_graph_assign_body():
    doc = {
        "assignments": [
            {"target": {"@odata.type": "#microsoft.graph.allDevicesAssignmentTarget"}}
        ]
    }
    body = graph_assign_body(doc)
    assert body == {
        "assignments": [
            {"target": {"@odata.type": "#microsoft.graph.allDevicesAssignmentTarget"}}
        ]
    }


def test_canonical_json_is_sorted_and_stable():
    doc_a = {"b": 1, "a": 2}
    doc_b = {"a": 2, "b": 1}
    assert canonical_json(doc_a) == canonical_json(doc_b)
    assert canonical_json(doc_a).startswith("{\n  \"a\": 2")
