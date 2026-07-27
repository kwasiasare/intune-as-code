"""apply_plan() executes the create/update/assign HTTP calls decided by
plan_import(). Verified here against a mocked Graph HTTP layer (no real
network, no credentials) using the `responses` library."""

from __future__ import annotations

import json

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
def test_apply_plan_update_patches_without_assign_when_noop():
    base = f"{GRAPH_BASE_URL}/deviceManagement/configurationPolicies"
    responses.add(responses.PATCH, f"{base}/existing-id", status=204)

    plan = ImportPlan("profiles", "Policy A", "existing-id", "update", "noop")
    tenant_id = apply_plan(_client(), plan, REPO_DOC)

    assert tenant_id == "existing-id"
    assert len(responses.calls) == 1
    assert responses.calls[0].request.method == "PATCH"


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
