from __future__ import annotations

import responses

from iac_cli.config import GRAPH_BASE_URL
from iac_cli.graph_client import GraphClient
from iac_cli.tenant_sync import (
    TenantPolicy,
    classify_settings_catalog_item,
    fetch_tenant_policies,
    plan_import,
)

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


def test_classify_settings_catalog_item_asr():
    item = {"templateReference": {"templateFamily": "endpointSecurityAttackSurfaceReductionRules"}}
    assert classify_settings_catalog_item(item) == "asr"


def test_classify_settings_catalog_item_profile():
    item = {"templateReference": {"templateFamily": "none"}}
    assert classify_settings_catalog_item(item) == "profiles"


def test_classify_settings_catalog_item_missing_template_reference():
    assert classify_settings_catalog_item({}) == "profiles"


def test_plan_import_create_when_absent():
    plan = plan_import(REPO_DOC, None)
    assert plan.properties_action == "create"
    assert plan.assignments_action == "assign"
    assert not plan.is_noop


def test_plan_import_create_with_no_assignments_does_not_reassign():
    doc = {**REPO_DOC, "assignments": []}
    plan = plan_import(doc, None)
    assert plan.properties_action == "create"
    assert plan.assignments_action == "noop"


def test_plan_import_noop_when_identical():
    tenant_policy = TenantPolicy(id="tenant-id-1", doc=REPO_DOC)
    plan = plan_import(REPO_DOC, tenant_policy)
    assert plan.is_noop
    assert plan.properties_action == "noop"
    assert plan.assignments_action == "noop"
    assert plan.tenant_id == "tenant-id-1"


def test_plan_import_update_when_properties_differ():
    tenant_doc = {
        **REPO_DOC,
        "properties": {"name": "Policy A", "platforms": "windows10", "technologies": "mdm,microsoftSense", "settings": []},
    }
    tenant_policy = TenantPolicy(id="tenant-id-1", doc=tenant_doc)
    plan = plan_import(REPO_DOC, tenant_policy)
    assert plan.properties_action == "update"
    assert plan.assignments_action == "noop"


def test_plan_import_reassign_when_assignments_differ():
    tenant_doc = {**REPO_DOC, "assignments": []}
    tenant_policy = TenantPolicy(id="tenant-id-1", doc=tenant_doc)
    plan = plan_import(REPO_DOC, tenant_policy)
    assert plan.properties_action == "noop"
    assert plan.assignments_action == "assign"


def test_plan_import_is_idempotent_across_repeated_calls():
    """Running plan_import twice against the same (already-synced) tenant
    state must never propose a second create/update -- this is the
    idempotency guarantee `iac import` relies on."""
    tenant_policy = TenantPolicy(id="tenant-id-1", doc=REPO_DOC)
    plan_1 = plan_import(REPO_DOC, tenant_policy)
    plan_2 = plan_import(REPO_DOC, tenant_policy)
    assert plan_1.is_noop and plan_2.is_noop


@responses.activate
def test_fetch_tenant_policies_paginates_and_classifies():
    settings_catalog_url = f"{GRAPH_BASE_URL}/deviceManagement/configurationPolicies"
    next_page_url = f"{settings_catalog_url}?$skiptoken=abc"

    responses.add(
        responses.GET,
        settings_catalog_url,
        json={
            "value": [
                {"id": "p1", "name": "Profile One", "platforms": "windows10", "technologies": "mdm"}
            ],
            "@odata.nextLink": next_page_url,
        },
        status=200,
        match=[],
    )
    responses.add(
        responses.GET,
        next_page_url,
        json={
            "value": [
                {
                    "id": "asr1",
                    "name": "ASR One",
                    "platforms": "windows10",
                    "technologies": "mdm",
                    "templateReference": {
                        "templateFamily": "endpointSecurityAttackSurfaceReductionRules"
                    },
                }
            ]
        },
        status=200,
        match=[],
    )
    responses.add(
        responses.GET,
        f"{settings_catalog_url}/p1/settings",
        json={"value": []},
        status=200,
    )
    responses.add(
        responses.GET,
        f"{settings_catalog_url}/p1/assignments",
        json={"value": []},
        status=200,
    )
    responses.add(
        responses.GET,
        f"{settings_catalog_url}/asr1/settings",
        json={"value": []},
        status=200,
    )
    responses.add(
        responses.GET,
        f"{settings_catalog_url}/asr1/assignments",
        json={"value": []},
        status=200,
    )
    responses.add(
        responses.GET,
        f"{GRAPH_BASE_URL}/deviceManagement/deviceCompliancePolicies",
        json={"value": []},
        status=200,
    )

    # `responses` patches the transport globally within this test, so a
    # real requests.Session works fine; supply a dummy no-op credential so
    # GraphClient's Authorization-header path has something to call.
    class _NoAuth:
        def get_token(self, *_a, **_kw):  # pragma: no cover - trivial
            class _Tok:
                token = "test-token"

            return _Tok()

    client = GraphClient(_NoAuth())
    snapshot = fetch_tenant_policies(client)

    assert ("profiles", "Profile One") in snapshot
    assert ("asr", "ASR One") in snapshot
    assert snapshot[("profiles", "Profile One")].id == "p1"
    assert snapshot[("asr", "ASR One")].id == "asr1"
