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
    item = {"templateReference": {"templateFamily": "endpointSecurityAttackSurfaceReduction"}}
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


def test_plan_import_noop_when_tenant_has_extra_server_side_fields():
    """Golden-fixture regression test for the convergence fix: a tenant
    doc shaped like a real `fetch_tenant_policies` result -- carrying
    creationSource/priorityMetaData/source (now volatile-stripped) and a
    templateReference with tenant-only, some-null extra keys -- must still
    be a `noop` against an unchanged repo doc that only ever mentions the
    minimal fields. Before the subset-comparison fix this would flap to
    `update` forever even though nothing meaningful changed."""
    repo_doc = {
        "schemaVersion": 1,
        "category": "asr",
        "name": "ASR Policy",
        "graphResourceType": "settingsCatalogPolicy",
        "properties": {
            "name": "ASR Policy",
            "platforms": "windows10",
            "technologies": "mdm,microsoftSense",
            "templateReference": {"templateFamily": "endpointSecurityAttackSurfaceReduction"},
            "settings": [],
        },
        "assignments": [],
    }
    # This is what `fetch_tenant_policies` would actually hand back after
    # build_policy_document -> normalize_graph_object runs on a raw Graph
    # payload that included creationSource/priorityMetaData/source and a
    # fuller templateReference -- i.e. already stripped of VOLATILE_FIELDS
    # and null-valued keys, exactly as tenant_sync.fetch_tenant_policies
    # produces it.
    tenant_doc_properties = {
        "name": "ASR Policy",
        "platforms": "windows10",
        "technologies": "mdm,microsoftSense",
        "templateReference": {
            "templateFamily": "endpointSecurityAttackSurfaceReduction",
            "templateId": "11111111-1111-1111-1111-111111111111_1",
        },
        "settings": [],
    }
    tenant_policy = TenantPolicy(
        id="tenant-id-1",
        doc={**repo_doc, "properties": tenant_doc_properties},
    )
    plan = plan_import(repo_doc, tenant_policy)
    assert plan.is_noop


def test_plan_import_update_when_repo_has_a_field_tenant_lacks():
    """The subset direction only goes one way: the tenant may have extra
    fields the repo doesn't mention (noop), but if the *repo* asks for
    something the tenant doesn't have, that's still a real update."""
    repo_doc = {
        "schemaVersion": 1,
        "category": "profiles",
        "name": "Policy A",
        "graphResourceType": "settingsCatalogPolicy",
        "properties": {
            "name": "Policy A",
            "platforms": "windows10",
            "technologies": "mdm",
            "roleScopeTagIds": ["1"],
            "settings": [],
        },
        "assignments": [],
    }
    tenant_policy = TenantPolicy(
        id="tenant-id-1",
        doc={
            **repo_doc,
            "properties": {
                "name": "Policy A",
                "platforms": "windows10",
                "technologies": "mdm",
                "settings": [],
            },
        },
    )
    plan = plan_import(repo_doc, tenant_policy)
    assert plan.properties_action == "update"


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
                        "templateFamily": "endpointSecurityAttackSurfaceReduction"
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


class _NoAuthCredential:
    def get_token(self, *_a, **_kw):
        class _Tok:
            token = "test-token"

        return _Tok()


@responses.activate
def test_fetch_tenant_policies_strips_extra_server_fields_and_null_template_reference():
    """Golden-fixture test: a raw settings-catalog payload shaped like a
    real tenant response -- carrying creationSource/priorityMetaData/source
    and `templateReference: null` (Graph's shape for an untemplated
    profile) -- must normalize with all of that gone, exercising the
    convergence fix through the real fetch path rather than calling
    normalize_graph_object directly."""
    settings_catalog_url = f"{GRAPH_BASE_URL}/deviceManagement/configurationPolicies"
    responses.add(
        responses.GET,
        settings_catalog_url,
        json={
            "value": [
                {
                    "id": "p1",
                    "name": "Profile One",
                    "platforms": "windows10",
                    "technologies": "mdm",
                    "templateReference": None,
                    "creationSource": "admin",
                    "priorityMetaData": {"priority": 1, "isPriorityEditable": True},
                    "source": "direct",
                }
            ]
        },
        status=200,
    )
    responses.add(responses.GET, f"{settings_catalog_url}/p1/settings", json={"value": []}, status=200)
    responses.add(
        responses.GET, f"{settings_catalog_url}/p1/assignments", json={"value": []}, status=200
    )
    responses.add(
        responses.GET,
        f"{GRAPH_BASE_URL}/deviceManagement/deviceCompliancePolicies",
        json={"value": []},
        status=200,
    )

    client = GraphClient(_NoAuthCredential())
    snapshot = fetch_tenant_policies(client)

    properties = snapshot[("profiles", "Profile One")].doc["properties"]
    assert "templateReference" not in properties
    assert "creationSource" not in properties
    assert "priorityMetaData" not in properties
    assert "source" not in properties


@responses.activate
def test_fetch_tenant_policies_expands_scheduled_actions_for_compliance():
    """scheduledActionsForRule is a Graph relationship -- a bare GET never
    returns it. fetch_tenant_policies must request it via $expand (with a
    nested $expand for scheduledActionConfigurations)."""
    compliance_url = f"{GRAPH_BASE_URL}/deviceManagement/deviceCompliancePolicies"
    responses.add(
        responses.GET,
        compliance_url,
        json={
            "value": [
                {
                    "id": "c1",
                    "@odata.type": "#microsoft.graph.windows10CompliancePolicy",
                    "displayName": "Windows Baseline",
                    "scheduledActionsForRule": [
                        {
                            "ruleName": "PasswordRequired",
                            "scheduledActionConfigurations": [
                                {"actionType": "block", "gracePeriodHours": 0}
                            ],
                        }
                    ],
                }
            ]
        },
        status=200,
    )
    responses.add(
        responses.GET, f"{compliance_url}/c1/assignments", json={"value": []}, status=200
    )
    responses.add(
        responses.GET,
        f"{GRAPH_BASE_URL}/deviceManagement/configurationPolicies",
        json={"value": []},
        status=200,
    )

    client = GraphClient(_NoAuthCredential())
    snapshot = fetch_tenant_policies(client)

    doc = snapshot[("compliance", "Windows Baseline")].doc
    scheduled = doc["properties"]["scheduledActionsForRule"]
    assert scheduled[0]["ruleName"] == "PasswordRequired"

    # The $expand was actually sent on the list call, not just handled if
    # Graph happened to include it anyway (requests URL-encodes `$` as
    # `%24` in the query string).
    list_call = next(
        c
        for c in responses.calls
        if c.request.url.startswith(compliance_url) and "expand" in c.request.url
    )
    assert "scheduledActionsForRule" in list_call.request.url
    assert "scheduledActionConfigurations" in list_call.request.url
