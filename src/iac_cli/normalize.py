"""Normalize raw Microsoft Graph policy payloads into the repo's stable,
tenant-agnostic JSON format (and back into a Graph request body on import).

Normalization has two jobs:

1. Strip volatile, server-generated fields (see config.VOLATILE_FIELDS) at
   every depth so two exports of an unchanged policy produce byte-identical
   JSON, and so repo JSON never needs tenant-specific IDs.
2. Make member order deterministic. Graph does not guarantee stable
   ordering for arrays such as `settings` or `assignments`; two exports of
   the same unchanged policy can come back with elements in a different
   order. We sort list-of-object members by the first stable identifying
   key we find (see config.LIST_SORT_KEY_CANDIDATES), falling back to the
   canonical JSON representation of each element. Scalar lists are sorted
   too -- every list type used by the three resources in scope here
   (settings catalog values, compliance policy allow-lists, assignment
   targets) is a set with no order-dependent semantics; a hand-authored
   repo policy is free to list values in any order.
"""

from __future__ import annotations

import json
from typing import Any

from iac_cli.config import (
    CATEGORY_TO_RESOURCE_TYPE,
    LIST_SORT_KEY_CANDIDATES,
    RESOURCE_TYPE_COMPLIANCE,
    RESOURCE_TYPE_SETTINGS_CATALOG,
    SCHEMA_VERSION,
    VOLATILE_FIELDS,
)

# Graph key for the compliance-policy scheduled-actions relationship. Not
# settable via PATCH on the policy resource itself (it's a navigation
# property) -- see `graph_update_body` and
# `commands.import_cmd.apply_plan`.
SCHEDULED_ACTIONS_KEY = "scheduledActionsForRule"


def _strip_volatile(node: Any) -> Any:
    """Strip server-generated keys (config.VOLATILE_FIELDS) *and* any
    key whose value is null, at every depth. Graph frequently returns
    optional relationship/metadata fields as explicit `null` (e.g. an
    unset `templateReference.templateDisplayName`, or a settings-catalog
    policy created without a template returning `templateReference:
    null` altogether); keeping those around makes tenant exports noisy
    and prevents `iac import`'s desired-state comparison from converging
    against a repo document that simply omits them."""
    if isinstance(node, dict):
        return {
            key: _strip_volatile(value)
            for key, value in node.items()
            if key not in VOLATILE_FIELDS and value is not None
        }
    if isinstance(node, list):
        return [_strip_volatile(item) for item in node]
    return node


def _sort_key_for(item: Any) -> str:
    if isinstance(item, dict):
        for candidate in LIST_SORT_KEY_CANDIDATES:
            if candidate in item and isinstance(item[candidate], (str, int, float)):
                return f"{candidate}:{item[candidate]}"
        # No known stable key on this shape -- fall back to the item's own
        # canonical JSON so identical elements always sort identically.
        return json.dumps(item, sort_keys=True)
    return json.dumps(item, sort_keys=True)


def _sort_lists(node: Any) -> Any:
    if isinstance(node, dict):
        return {key: _sort_lists(value) for key, value in node.items()}
    if isinstance(node, list):
        sorted_items = sorted((_sort_lists(item) for item in node), key=_sort_key_for)
        return sorted_items
    return node


def normalize_graph_object(raw: dict[str, Any]) -> dict[str, Any]:
    """Strip volatile fields and stabilize list ordering on a raw Graph
    resource body (no assignments -- those are normalized separately)."""
    return _sort_lists(_strip_volatile(raw))


def normalize_assignments(raw_assignments: list[dict[str, Any]]) -> list[dict[str, Any]]:
    stripped = [_strip_volatile(a) for a in raw_assignments]
    return _sort_lists(stripped)  # type: ignore[return-value]


def build_policy_document(
    *,
    category: str,
    raw_resource: dict[str, Any],
    raw_assignments: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build the full normalized policy document written to
    policies/{category}/*.json from a raw Graph resource + its assignments."""
    resource_type = CATEGORY_TO_RESOURCE_TYPE[category]
    name = raw_resource.get("name") or raw_resource.get("displayName")
    if not name:
        raise ValueError("Graph resource has neither 'name' nor 'displayName'")

    return {
        "schemaVersion": SCHEMA_VERSION,
        "category": category,
        "name": name,
        "graphResourceType": resource_type,
        "properties": normalize_graph_object(raw_resource),
        "assignments": normalize_assignments(raw_assignments),
    }


def canonical_json(doc: dict[str, Any]) -> str:
    """Deterministic JSON text used for both on-disk files and diffing."""
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def graph_create_body(policy_doc: dict[str, Any]) -> dict[str, Any]:
    """Build the request body for POST (create) from a normalized policy
    document. `properties` is already Graph-shaped; assignments are applied
    separately via the resource's /assign action."""
    resource_type = policy_doc["graphResourceType"]
    body = dict(policy_doc["properties"])
    if resource_type == RESOURCE_TYPE_SETTINGS_CATALOG:
        body.setdefault("name", policy_doc["name"])
    else:
        body.setdefault("displayName", policy_doc["name"])
    return body


def graph_update_body(policy_doc: dict[str, Any]) -> dict[str, Any]:
    """Body for updating an existing resource. Same shape as create, except
    for compliance policies: `scheduledActionsForRule` is a Graph
    navigation property that a PATCH (or the settings-catalog full-body
    PUT) silently ignores. Scheduled actions are applied separately via
    `graph_schedule_actions_body` against the `.../scheduleActionsForRules`
    action endpoint (see `commands.import_cmd.apply_plan`)."""
    body = graph_create_body(policy_doc)
    if policy_doc.get("graphResourceType") == RESOURCE_TYPE_COMPLIANCE:
        body.pop(SCHEDULED_ACTIONS_KEY, None)
    return body


def graph_assign_body(policy_doc: dict[str, Any]) -> dict[str, Any]:
    """Body for POST .../assign, built from normalized assignment targets."""
    return {"assignments": policy_doc.get("assignments", [])}


def graph_schedule_actions_body(policy_doc: dict[str, Any]) -> dict[str, Any]:
    """Body for POST .../deviceCompliancePolicies/{id}/scheduleActionsForRules
    -- the only supported way to set/update a compliance policy's scheduled
    actions after creation (they cannot be PATCHed on the policy resource
    itself)."""
    scheduled = policy_doc.get("properties", {}).get(SCHEDULED_ACTIONS_KEY, [])
    return {"deviceComplianceScheduledActionForRules": scheduled}


def is_desired_subset(desired: Any, actual: Any) -> bool:
    """True if every key/value `desired` specifies is also present (and
    equal, recursively) in `actual`. Used by `tenant_sync.plan_import` to
    decide whether a repo policy already matches the tenant: the tenant is
    allowed to carry extra server-side keys/settings the repo document
    doesn't mention (e.g. a field Microsoft adds to the Settings Catalog
    schema after this repo's policies were authored) without that being
    treated as drift requiring an update. Lists must be the same length,
    compared element-by-element -- both sides are already sorted into a
    stable order by `normalize_graph_object`/`_sort_lists`, so this still
    catches an actual reordering or addition/removal of list items."""
    if isinstance(desired, dict):
        if not isinstance(actual, dict):
            return False
        return all(
            key in actual and is_desired_subset(value, actual[key])
            for key, value in desired.items()
        )
    if isinstance(desired, list):
        if not isinstance(actual, list) or len(desired) != len(actual):
            return False
        return all(is_desired_subset(d, a) for d, a in zip(desired, actual, strict=True))
    return desired == actual
