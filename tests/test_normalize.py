from __future__ import annotations

import copy

from iac_cli.normalize import (
    build_policy_document,
    canonical_json,
    graph_assign_body,
    graph_create_body,
    graph_schedule_actions_body,
    graph_update_body,
    is_desired_subset,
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


# --- Convergence: creationSource/priorityMetaData/source + null-valued
# keys stripped, and repo-is-a-subset-of-tenant comparison. These are
# "golden fixture" style: raw_settings_catalog_item-shaped payloads with
# the extra server-side fields a real tenant actually returns, so the
# convergence fix is exercised end to end rather than just unit-tested on
# an isolated helper. ---------------------------------------------------


def test_new_volatile_fields_are_stripped(raw_settings_catalog_item):
    raw = {
        **raw_settings_catalog_item,
        "creationSource": "admin",
        "priorityMetaData": {"priority": 1, "isPriorityEditable": True},
        "source": "direct",
    }
    normalized = normalize_graph_object(raw)
    assert "creationSource" not in normalized
    assert "priorityMetaData" not in normalized
    assert "source" not in normalized


def test_null_valued_keys_are_dropped_at_every_depth():
    raw = {
        "name": "Keep me",
        "description": None,
        "templateReference": {
            "templateId": "11111111-1111-1111-1111-111111111111_1",
            "templateFamily": "endpointSecurityAttackSurfaceReduction",
            "templateDisplayName": None,
        },
        "settings": [
            {
                "settingInstance": {
                    "@odata.type": "x",
                    "settingDefinitionId": "y",
                    "settingValueTemplateReference": None,
                }
            }
        ],
    }
    normalized = normalize_graph_object(raw)
    assert "description" not in normalized
    assert "templateDisplayName" not in normalized["templateReference"]
    assert normalized["templateReference"]["templateFamily"] == "endpointSecurityAttackSurfaceReduction"
    assert "settingValueTemplateReference" not in normalized["settings"][0]["settingInstance"]


def test_normalize_graph_object_handles_null_template_reference():
    """Graph returns `templateReference: null` altogether for a
    settings-catalog policy created without a template. Must normalize
    cleanly rather than raising."""
    raw = {"name": "Untemplated Profile", "templateReference": None, "settings": []}
    normalized = normalize_graph_object(raw)
    assert "templateReference" not in normalized


def test_is_desired_subset_true_when_repo_is_missing_only_extra_tenant_fields():
    desired = {"name": "Policy A", "technologies": "mdm"}
    actual = {
        "name": "Policy A",
        "technologies": "mdm",
        "creationSource": "admin",  # already stripped upstream in practice, but is_desired_subset
        "priority": 1,              # itself must also tolerate arbitrary extra tenant-only keys
    }
    assert is_desired_subset(desired, actual)


def test_is_desired_subset_false_when_a_shared_key_differs():
    desired = {"name": "Policy A", "technologies": "mdm"}
    actual = {"name": "Policy A", "technologies": "mdm,microsoftSense"}
    assert not is_desired_subset(desired, actual)


def test_is_desired_subset_false_when_repo_has_a_key_tenant_lacks():
    desired = {"name": "Policy A", "newField": "value"}
    actual = {"name": "Policy A"}
    assert not is_desired_subset(desired, actual)


def test_is_desired_subset_recurses_into_nested_dicts_and_lists():
    desired = {
        "templateReference": {"templateFamily": "endpointSecurityAttackSurfaceReduction"},
        "settings": [{"settingDefinitionId": "a", "value": "1"}],
    }
    actual = {
        "templateReference": {
            "templateFamily": "endpointSecurityAttackSurfaceReduction",
            "templateId": "some-tenant-only-guid",
        },
        "settings": [{"settingDefinitionId": "a", "value": "1"}],
    }
    assert is_desired_subset(desired, actual)


def test_is_desired_subset_false_when_list_lengths_differ():
    desired = {"settings": [{"settingDefinitionId": "a"}]}
    actual = {"settings": [{"settingDefinitionId": "a"}, {"settingDefinitionId": "b"}]}
    assert not is_desired_subset(desired, actual)


def test_graph_update_body_excludes_scheduled_actions_for_compliance():
    doc = {
        "schemaVersion": 1,
        "category": "compliance",
        "name": "Windows Baseline",
        "graphResourceType": "deviceCompliancePolicy",
        "properties": {
            "@odata.type": "#microsoft.graph.windows10CompliancePolicy",
            "displayName": "Windows Baseline",
            "scheduledActionsForRule": [
                {"ruleName": "PasswordRequired", "scheduledActionConfigurations": []}
            ],
        },
        "assignments": [],
    }
    create_body = graph_create_body(doc)
    assert "scheduledActionsForRule" in create_body

    update_body = graph_update_body(doc)
    assert "scheduledActionsForRule" not in update_body
    assert update_body["displayName"] == "Windows Baseline"


def test_graph_schedule_actions_body():
    doc = {
        "properties": {
            "scheduledActionsForRule": [
                {"ruleName": "PasswordRequired", "scheduledActionConfigurations": [{"actionType": "block"}]}
            ]
        }
    }
    body = graph_schedule_actions_body(doc)
    assert body == {
        "deviceComplianceScheduledActionForRules": [
            {"ruleName": "PasswordRequired", "scheduledActionConfigurations": [{"actionType": "block"}]}
        ]
    }
