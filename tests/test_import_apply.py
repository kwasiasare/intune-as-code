"""apply_plan() executes the create/update/assign HTTP calls decided by
plan_import(). Verified here against a mocked Graph HTTP layer (no real
network, no credentials) using the `responses` library."""

from __future__ import annotations

import json

import pytest
import responses

from iac_cli.commands.import_cmd import apply_plan
from iac_cli.config import GRAPH_BASE_URL
from iac_cli.tenant_sync import ImportPlan

REPO_DOC = {
    "schemaVersion": 1,
    "category": "profiles",
    "name": "Policy A",
    "graphResourceType": "settingsCatalogPolicy",
    "properties": {"name": "Policy A", "platforms": "windows10", "technologies": "mdm", "settings": []},
    "assignments": [
        {"target": {"@odata.type": "#microsoft.graph.allDevicesAssignmentTarget"}}
    ],
}

COMPLIANCE_REPO_DOC = {
    "schemaVersion": 1,
    "category": "compliance",
    "name": "Windows Baseline",
    "graphResourceType": "deviceCompliancePolicy",
    "properties": {
        "@odata.type": "#microsoft.graph.windows10CompliancePolicy",
        "displayName": "Windows Baseline",
        "passwordRequired": True,
        "scheduledActionsForRule": [
            {
                "ruleName": "PasswordRequired",
                "scheduledActionConfigurations": [
                    {"actionType": "block", "gracePeriodHours": 0}
                ],
            }
        ],
    },
    "assignments": [],
}


class _NoAuth:
    def get_token(self, *_a, **_kw):
        class _Tok:
            token = "test-token"

        return _Tok()


def _client():
    from iac_cli.graph_client import GraphClient

    return GraphClient(_NoAuth())


@responses.activate
def test_apply_plan_create_posts_then_assigns():
    base = f"{GRAPH_BASE_URL}/deviceManagement/configurationPolicies"
    responses.add(responses.POST, base, json={"id": "new-id-123"}, status=201)
    responses.add(responses.POST, f"{base}/new-id-123/assign", status=204)

    plan = ImportPlan("profiles", "Policy A", None, "create", "assign")
    tenant_id = apply_plan(_client(), plan, REPO_DOC)

    assert tenant_id == "new-id-123"
    assert len(responses.calls) == 2
    create_call, assign_call = responses.calls
    assert create_call.request.url == base
    body = json.loads(create_call.request.body)
    assert body["name"] == "Policy A"
    assert assign_call.request.url == f"{base}/new-id-123/assign"


@responses.activate
def test_apply_plan_update_puts_settings_catalog_full_body_without_assign_when_noop():
    """PATCH on /configurationPolicies/{id} doesn't update `settings` (a
    Graph navigation property) -- settings-catalog updates must go through
    a full-body PUT instead."""
    base = f"{GRAPH_BASE_URL}/deviceManagement/configurationPolicies"
    responses.add(responses.PUT, f"{base}/existing-id", status=204)

    plan = ImportPlan("profiles", "Policy A", "existing-id", "update", "noop")
    tenant_id = apply_plan(_client(), plan, REPO_DOC)

    assert tenant_id == "existing-id"
    assert len(responses.calls) == 1
    assert responses.calls[0].request.method == "PUT"
    body = json.loads(responses.calls[0].request.body)
    assert body["settings"] == []


@responses.activate
def test_apply_plan_update_patches_compliance_policy():
    """Compliance policies are still updated via PATCH (only settings-catalog
    policies need the full-body PUT)."""
    base = f"{GRAPH_BASE_URL}/deviceManagement/deviceCompliancePolicies"
    responses.add(responses.PATCH, f"{base}/existing-id", status=204)
    responses.add(responses.POST, f"{base}/existing-id/scheduleActionsForRules", status=204)

    plan = ImportPlan("compliance", "Windows Baseline", "existing-id", "update", "noop")
    tenant_id = apply_plan(_client(), plan, COMPLIANCE_REPO_DOC)

    assert tenant_id == "existing-id"
    assert len(responses.calls) == 2
    patch_call, schedule_call = responses.calls
    assert patch_call.request.method == "PATCH"
    patch_body = json.loads(patch_call.request.body)
    assert "scheduledActionsForRule" not in patch_body
    assert schedule_call.request.method == "POST"
    assert schedule_call.request.url == f"{base}/existing-id/scheduleActionsForRules"
    schedule_body = json.loads(schedule_call.request.body)
    assert schedule_body["deviceComplianceScheduledActionForRules"][0]["ruleName"] == "PasswordRequired"


@responses.activate
def test_apply_plan_create_compliance_includes_scheduled_actions_in_create_body_only():
    """On create, scheduledActionsForRule is included in the POST body
    (Graph accepts/requires it at creation time) -- no separate
    scheduleActionsForRules call should be made for a brand-new policy."""
    base = f"{GRAPH_BASE_URL}/deviceManagement/deviceCompliancePolicies"
    responses.add(responses.POST, base, json={"id": "new-compliance-id"}, status=201)
    responses.add(responses.POST, f"{base}/new-compliance-id/scheduleActionsForRules", status=204)

    plan = ImportPlan("compliance", "Windows Baseline", None, "create", "noop")
    tenant_id = apply_plan(_client(), plan, COMPLIANCE_REPO_DOC)

    assert tenant_id == "new-compliance-id"
    create_call = responses.calls[0]
    create_body = json.loads(create_call.request.body)
    assert create_body["scheduledActionsForRule"][0]["ruleName"] == "PasswordRequired"


@responses.activate
def test_apply_plan_create_raises_when_graph_returns_no_body():
    """Guard against GraphClient.post returning None (204/empty body) on a
    create call -- subscripting `created["id"]` directly would raise an
    opaque TypeError instead of a clear error."""
    base = f"{GRAPH_BASE_URL}/deviceManagement/configurationPolicies"
    responses.add(responses.POST, base, status=204)

    plan = ImportPlan("profiles", "Policy A", None, "create", "noop")
    with pytest.raises(RuntimeError, match="no body"):
        apply_plan(_client(), plan, REPO_DOC)


@responses.activate
def test_apply_plan_noop_makes_no_calls():
    plan = ImportPlan("profiles", "Policy A", "existing-id", "noop", "noop")
    tenant_id = apply_plan(_client(), plan, REPO_DOC)

    assert tenant_id == "existing-id"
    assert len(responses.calls) == 0


@responses.activate
def test_apply_plan_reassign_only_calls_assign():
    base = f"{GRAPH_BASE_URL}/deviceManagement/configurationPolicies"
    responses.add(responses.POST, f"{base}/existing-id/assign", status=204)

    plan = ImportPlan("profiles", "Policy A", "existing-id", "noop", "assign")
    apply_plan(_client(), plan, REPO_DOC)

    assert len(responses.calls) == 1
    assert responses.calls[0].request.url == f"{base}/existing-id/assign"
