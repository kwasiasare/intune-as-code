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
    RESOURCE_TYPE_SETTINGS_CATALOG,
    SCHEMA_VERSION,
    VOLATILE_FIELDS,
)


def _strip_volatile(node: Any) -> Any:
    if isinstance(node, dict):
        return {
            key: _strip_volatile(value)
            for key, value in node.items()
            if key not in VOLATILE_FIELDS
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
    """Body for PATCH (update). Same shape as create for both resource
    types in scope."""
    return graph_create_body(policy_doc)


def graph_assign_body(policy_doc: dict[str, Any]) -> dict[str, Any]:
    """Body for POST .../assign, built from normalized assignment targets."""
    return {"assignments": policy_doc.get("assignments", [])}
