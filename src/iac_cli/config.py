"""Pinned Graph API surface and normalization constants.

Why `beta`, pinned deliberately (see README "API version pinning"):
  * deviceManagement/configurationPolicies (Settings Catalog) is the modern,
    single API surface for both settings-catalog configuration profiles
    *and* Attack Surface Reduction rules (ASR now ships as a Settings
    Catalog template, not the legacy deviceManagement/intents endpoint,
    which Microsoft has deprecated). Some settingDefinitions and the
    `templateReference.templateFamily` discriminator we rely on to tell
    ASR policies apart from generic profiles are still beta-only in a few
    tenant rings, so we pin the whole client to beta for consistency
    rather than mixing v1.0 and beta calls.
  * deviceManagement/deviceCompliancePolicies is GA in v1.0, but is pinned
    to beta here too so every resource in this tool goes through one
    version and one set of retry/pagination semantics. Flip
    GRAPH_API_VERSION to "v1.0" once ASR settings are fully GA there -- the
    resource paths below are identical in both versions.
"""

from __future__ import annotations

GRAPH_API_VERSION = "beta"
GRAPH_HOST = "https://graph.microsoft.com"
GRAPH_BASE_URL = f"{GRAPH_HOST}/{GRAPH_API_VERSION}"
GRAPH_DEFAULT_SCOPE = "https://graph.microsoft.com/.default"

# Required Graph application permission. Reused from the EP-1 Identity
# Lifecycle app registration; add this permission (admin-consented) rather
# than creating a new app registration.
REQUIRED_GRAPH_PERMISSION = "DeviceManagementConfiguration.ReadWrite.All"

# Settings Catalog policies (deviceManagement/configurationPolicies) back
# both "profiles" (generic settings catalog configuration profiles) and
# "asr" (Attack Surface Reduction rules, delivered as a Settings Catalog
# template). They are told apart by templateReference.templateFamily.
SETTINGS_CATALOG_PATH = "/deviceManagement/configurationPolicies"
COMPLIANCE_POLICY_PATH = "/deviceManagement/deviceCompliancePolicies"

ASR_TEMPLATE_FAMILY = "endpointSecurityAttackSurfaceReduction"

CATEGORY_PROFILES = "profiles"
CATEGORY_COMPLIANCE = "compliance"
CATEGORY_ASR = "asr"
CATEGORIES = (CATEGORY_PROFILES, CATEGORY_COMPLIANCE, CATEGORY_ASR)

RESOURCE_TYPE_SETTINGS_CATALOG = "settingsCatalogPolicy"
RESOURCE_TYPE_COMPLIANCE = "deviceCompliancePolicy"

CATEGORY_TO_GRAPH_PATH = {
    CATEGORY_PROFILES: SETTINGS_CATALOG_PATH,
    CATEGORY_ASR: SETTINGS_CATALOG_PATH,
    CATEGORY_COMPLIANCE: COMPLIANCE_POLICY_PATH,
}

CATEGORY_TO_RESOURCE_TYPE = {
    CATEGORY_PROFILES: RESOURCE_TYPE_SETTINGS_CATALOG,
    CATEGORY_ASR: RESOURCE_TYPE_SETTINGS_CATALOG,
    CATEGORY_COMPLIANCE: RESOURCE_TYPE_COMPLIANCE,
}

# Fields Microsoft Graph generates/mutates server-side. Stripped from every
# object at every depth during normalization so exported JSON is stable
# across export runs and diffable against hand-authored repo policies.
VOLATILE_FIELDS: frozenset[str] = frozenset(
    {
        "id",
        "createdDateTime",
        "lastModifiedDateTime",
        "modifiedDateTime",
        "version",
        "settingCount",
        "isAssigned",
        "@odata.context",
        "@odata.etag",
        "sourceId",
        "supportsScopeTags",
        "creationSource",
        "priorityMetaData",
        "source",
    }
)

# Keys used, in priority order, to sort list-of-object members during
# normalization so array order never causes spurious diffs. First matching
# key present on every element of the list wins.
LIST_SORT_KEY_CANDIDATES: tuple[str, ...] = (
    "settingDefinitionId",
    "groupId",
    "actionType",
    "name",
    "displayName",
    "@odata.type",
)

SCHEMA_VERSION = 1
POLICY_SCHEMA_RELATIVE_PATH = "schemas/policy.schema.json"
