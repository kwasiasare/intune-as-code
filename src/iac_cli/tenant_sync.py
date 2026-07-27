"""Fetch normalized policy documents from a live tenant, and decide the
idempotent create/update/assign actions needed to bring a tenant in line
with a repo policy document.

Kept separate from `commands/import_cmd.py` so the decision logic
(`plan_import`) is a pure function of two dicts -- fully unit-testable
without any Graph/HTTP mocking.
"""

from __future__ import annotations

from dataclasses import dataclass

from iac_cli.config import (
    ASR_TEMPLATE_FAMILY,
    CATEGORIES,
    CATEGORY_ASR,
    CATEGORY_COMPLIANCE,
    CATEGORY_PROFILES,
    COMPLIANCE_POLICY_PATH,
    SETTINGS_CATALOG_PATH,
)
from iac_cli.graph_client import GraphClient
from iac_cli.normalize import build_policy_document, canonical_json, is_desired_subset, normalize_graph_object

PolicyKey = tuple[str, str]


@dataclass
class TenantPolicy:
    id: str
    doc: dict


def classify_settings_catalog_item(item: dict) -> str:
    template_family = (item.get("templateReference") or {}).get("templateFamily")
    return CATEGORY_ASR if template_family == ASR_TEMPLATE_FAMILY else CATEGORY_PROFILES


def fetch_tenant_policies(
    client: GraphClient, categories: list[str] | None = None
) -> dict[PolicyKey, TenantPolicy]:
    wanted = set(categories) if categories else set(CATEGORIES)
    result: dict[PolicyKey, TenantPolicy] = {}

    if CATEGORY_PROFILES in wanted or CATEGORY_ASR in wanted:
        for item in client.get_paged(SETTINGS_CATALOG_PATH):
            category = classify_settings_catalog_item(item)
            if category not in wanted:
                continue
            policy_id = item["id"]
            settings = list(client.get_paged(f"{SETTINGS_CATALOG_PATH}/{policy_id}/settings"))
            full_item = dict(item)
            full_item["settings"] = settings
            assignments = list(
                client.get_paged(f"{SETTINGS_CATALOG_PATH}/{policy_id}/assignments")
            )
            doc = build_policy_document(
                category=category, raw_resource=full_item, raw_assignments=assignments
            )
            result[(category, doc["name"])] = TenantPolicy(id=policy_id, doc=doc)

    if CATEGORY_COMPLIANCE in wanted:
        # scheduledActionsForRule is a Graph *relationship*, not a plain
        # property -- a bare GET on deviceCompliancePolicies never returns
        # it, so it must be pulled in with $expand (and the scheduled
        # action's own configurations need a nested $expand in turn).
        compliance_params = {
            "$expand": "scheduledActionsForRule($expand=scheduledActionConfigurations)"
        }
        for item in client.get_paged(COMPLIANCE_POLICY_PATH, params=compliance_params):
            policy_id = item["id"]
            assignments = list(
                client.get_paged(f"{COMPLIANCE_POLICY_PATH}/{policy_id}/assignments")
            )
            doc = build_policy_document(
                category=CATEGORY_COMPLIANCE, raw_resource=item, raw_assignments=assignments
            )
            result[(CATEGORY_COMPLIANCE, doc["name"])] = TenantPolicy(id=policy_id, doc=doc)

    return result


@dataclass
class ImportPlan:
    category: str
    name: str
    tenant_id: str | None
    properties_action: str  # "create" | "update" | "noop"
    assignments_action: str  # "assign" | "noop"

    @property
    def is_noop(self) -> bool:
        return self.properties_action == "noop" and self.assignments_action == "noop"


def plan_import(repo_doc: dict, tenant_policy: TenantPolicy | None) -> ImportPlan:
    """Pure decision function: given the desired (repo) document and the
    current tenant state (or None if the policy doesn't exist yet), decide
    what `iac import` needs to do. No I/O -- fully unit-testable."""
    category, name = repo_doc["category"], repo_doc["name"]

    if tenant_policy is None:
        assignments_action = "assign" if repo_doc.get("assignments") else "noop"
        return ImportPlan(category, name, None, "create", assignments_action)

    # Desired-state subset comparison, not strict equality: the repo
    # document only has to be a subset of what the tenant has. Graph
    # regularly hands back extra server-side keys a hand-authored repo
    # policy never mentions (creationSource, priorityMetaData, source --
    # now also stripped as volatile fields -- plus anything else Graph adds
    # over time); treating those as drift would make `iac import` flap
    # forever between "update" and "noop" without the repo ever actually
    # changing. The tenant side is already normalized (build_policy_document
    # -> normalize_graph_object) when it reaches here; normalize the repo
    # side the same way (strips nulls/volatile keys, stabilizes list order)
    # so both sides compare on equal footing.
    desired_properties = normalize_graph_object(repo_doc["properties"])
    props_match = is_desired_subset(desired_properties, tenant_policy.doc["properties"])
    assignments_match = canonical_json(repo_doc.get("assignments", [])) == canonical_json(
        tenant_policy.doc.get("assignments", [])
    )
    return ImportPlan(
        category,
        name,
        tenant_policy.id,
        "noop" if props_match else "update",
        "noop" if assignments_match else "assign",
    )
