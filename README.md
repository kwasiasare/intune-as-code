# Intune-as-Code

[![CI](https://github.com/spreadcomgh/intune-as-code/actions/workflows/ci.yml/badge.svg)](https://github.com/spreadcomgh/intune-as-code/actions/workflows/ci.yml)

Manage Microsoft Intune device management configuration the way software is
managed: exported as code, versioned in Git, reviewed via pull request,
deployed through a pipeline with dev -> prod promotion, and continuously
checked for drift.

Part of the [engineering-portfolio](../../..) program, Jira epic
[EP-2](https://spreadcomgh.atlassian.net/browse/EP-2). Second project in
build order -- it reuses the dev tenant and Entra app registration
established by the [Identity Lifecycle Automation](../03-identity-lifecycle)
project (EP-1) rather than provisioning its own.

## What's in scope

- **Settings Catalog configuration profiles** (`policies/profiles/`)
- **Compliance policies** (`policies/compliance/`) -- Windows, iOS, Android
- **Attack Surface Reduction rules**, delivered as Settings Catalog policies
  (`policies/asr/`)
- `export`, `validate`, `diff`, `import`, `drift` CLI commands
- CI (lint + test + validate), CD (import on merge), and scheduled drift
  detection via GitHub Actions

Out of scope for v1 (see [docs/plans/01-intune-as-code.md](../../docs/plans/01-intune-as-code.md)):
apps/packaging, scripts/remediations, Conditional Access (covered
conceptually in the Security Reporting project), and any GUI --
[IntuneManager-Enterprise](../../../..) remains the separate GUI tool.

## Architecture

```mermaid
flowchart LR
    subgraph Repo["Git repo (this project)"]
        Policies["policies/{profiles,compliance,asr}/*.json"]
        Schema["schemas/policy.schema.json"]
        CLI["iac CLI (export | validate | diff | import | drift)"]
    end

    subgraph GH["GitHub Actions"]
        CI["ci.yml\nlint + pytest + validate (on PR)"]
        Deploy["deploy.yml\nimport on merge to dev/master"]
        Drift["drift.yml\nscheduled drift check"]
    end

    subgraph Tenants["Microsoft Graph (beta)"]
        DevTenant[("Dev tenant\ndeviceManagement/*")]
        ProdTenant[("Prod tenant\ndeviceManagement/*")]
    end

    Dev["author / PR"] -->|git push| CI
    CI -->|merge to dev| Deploy
    Deploy -->|OIDC token exchange| DevTenant
    Deploy -->|merge to master| ProdTenant
    Drift -->|OIDC token exchange| DevTenant
    Drift -->|OIDC token exchange| ProdTenant
    Drift -->|drift found| Issue["GitHub issue\nwith markdown diff"]

    CLI --- Policies
    CLI --- Schema
    CLI -.reads/writes.-> DevTenant
    CLI -.reads/writes.-> ProdTenant
```

Auth: the shared Entra app registration from EP-1, with the
`DeviceManagementConfiguration.ReadWrite.All` Graph application permission
added (see [Setup](#setup)). GitHub Actions authenticates via OIDC federated
credentials -- no client secret is stored anywhere in this repo or its CI
environment.

## Normalization rules

Microsoft Graph doesn't return policies in a Git-friendly shape: every
object carries server-generated IDs and timestamps, and array ordering
(e.g. the `settings` list on a Settings Catalog policy) is not guaranteed
stable between calls. `iac export` normalizes every policy before writing
it to disk (`src/iac_cli/normalize.py`):

1. **Strip volatile fields** at every depth: `id`, `createdDateTime`,
   `lastModifiedDateTime`, `version`, `settingCount`, `isAssigned`,
   `@odata.context`, `@odata.etag`, etc. (`config.VOLATILE_FIELDS`).
   `@odata.type` is kept -- it's structural, not volatile.
2. **Stabilize list ordering.** List-of-object members are sorted by the
   first identifying key present on every element (`settingDefinitionId`,
   `groupId`, `name`, ...), falling back to each element's own canonical
   JSON. This makes two exports of an unchanged policy byte-identical even
   if Graph returned `settings` or `assignments` in a different order.
3. **Serialize deterministically**: `json.dumps(..., indent=2,
   sort_keys=True)`.

The resulting file has a uniform top-level shape regardless of resource
type -- see [`schemas/policy.schema.json`](schemas/policy.schema.json):

```jsonc
{
  "schemaVersion": 1,
  "category": "profiles",           // profiles | compliance | asr
  "name": "Windows - BitLocker Baseline",
  "graphResourceType": "settingsCatalogPolicy", // or deviceCompliancePolicy
  "properties": { /* normalized Graph resource body */ },
  "assignments": [ /* normalized assignment targets */ ]
}
```

`name` is the idempotency key `iac import` uses to decide create vs.
update -- it must be unique within a category (`iac validate` enforces
this).

## API version pinning

The client is pinned to **Graph `beta`** end to end
(`src/iac_cli/config.py`):

- `deviceManagement/configurationPolicies` (Settings Catalog) backs both
  `profiles` and `asr` policies. ASR now ships as a Settings Catalog
  template rather than the deprecated `deviceManagement/intents` endpoint;
  the two are told apart by
  `templateReference.templateFamily == "endpointSecurityAttackSurfaceReduction"`
  (`tenant_sync.classify_settings_catalog_item`). Some settings-catalog
  definitions and this discriminator are still beta-only on some tenant
  rings, so the whole client stays on `beta` for consistency rather than
  mixing versions per resource.
- `deviceManagement/deviceCompliancePolicies` is GA on `v1.0`, but is also
  called via `beta` here so every resource in this tool shares one
  version, one pagination model, and one retry/error path. Flip
  `GRAPH_API_VERSION` in `config.py` to `"v1.0"` once ASR settings are
  fully GA there -- resource paths are identical in both versions.

## Repository layout

```
src/iac_cli/            CLI package (installed as the `iac` console script)
  cli.py                 typer app: export | validate | diff | import | drift
  auth.py                 credential resolution (client secret / GitHub OIDC / DefaultAzureCredential)
  graph_client.py          thin requests-based Graph client (pagination, error handling)
  config.py                 pinned API version, endpoints, volatile-field list
  normalize.py               Graph <-> normalized-JSON transform (both directions)
  tenant_sync.py               fetch tenant state + idempotent import decision logic
  diffing.py                     repo-vs-tenant diff + markdown drift report
  schema_validate.py              JSON Schema validation
  policy_store.py                  policies/{category}/*.json read/write
  commands/                         one module per CLI subcommand
schemas/policy.schema.json  JSON Schema for the normalized policy format
policies/{profiles,compliance,asr}/  sample + real policies (3-5 realistic samples per category ship in this repo)
tests/                        pytest suite, Graph HTTP layer mocked with `responses`
.github/workflows/            ci.yml, deploy.yml, drift.yml
```

## Setup

### 1. Reuse the EP-1 app registration

This project does **not** create its own tenant or app registration --
story 1 of the original plan moved to EP-1 (Identity Lifecycle
Automation), which now runs first. Reuse that app registration and add
one Graph **application** permission (admin consent required):

| Permission | Type | Why |
|---|---|---|
| `DeviceManagementConfiguration.ReadWrite.All` | Application | Read/write Settings Catalog, ASR, and compliance policies |

Add a second **federated credential** on the same app registration scoped
to this repo (Entra portal -> App registrations -> your app ->
Certificates & secrets -> Federated credentials -> GitHub Actions):

- Organization: `spreadcomgh`, Repository: `intune-as-code`
- Entity type: **Environment**, one federated credential per GitHub
  Environment used below (`dev`, `prod`) -- subject
  `repo:spreadcomgh/intune-as-code:environment:dev` and
  `repo:spreadcomgh/intune-as-code:environment:prod`.

#### Optional but recommended: a separate read-only registration for drift

`drift.yml` only ever reads (`iac drift` never writes to Graph), while
`deploy.yml` needs `DeviceManagementConfiguration.ReadWrite.All`. Running
the scheduled drift check under the same read/write app registration works,
but a second, least-privilege app registration scoped to
`DeviceManagementConfiguration.Read.All` (application permission, admin
consent required) with its own federated credential for `dev`/`prod` is
better practice for a job that runs unattended every day. If you create
one, set its client id as `AZURE_CLIENT_ID_READONLY` (see below) --
`drift.yml` prefers it automatically and falls back to `AZURE_CLIENT_ID` if
it isn't set.

### 2. GitHub repo configuration

- Create GitHub **Environments** `dev` and `prod`. Add required reviewers
  to `prod` for a manual promotion gate (dev deploys automatically on
  merge; prod should not).
- Set these as **Environment variables/secrets** on both `dev` and `prod`
  (values differ per tenant):
  - `AZURE_TENANT_ID`
  - `AZURE_CLIENT_ID`
  - `AZURE_CLIENT_ID_READONLY` (optional, `drift.yml` only -- see above)
- No client secret is configured anywhere -- `auth.py` resolves a
  federated GitHub OIDC token into an Entra token at run time (see
  [Auth](#auth) below). `auth.py` also actively refuses to start if
  `AZURE_CLIENT_SECRET` is present while running in GitHub Actions, so a
  secret accidentally wired into a workflow's `env:` block fails loudly
  instead of silently being used.
- Branch protection on `master`: require the `ci` check, require PR
  review, no direct pushes (this project follows the standing
  dev -> test -> approve -> master workflow).

### 3. Local development

```bash
python -m venv .venv
. .venv/Scripts/activate   # or source .venv/bin/activate on macOS/Linux
pip install -e ".[dev]"
pytest
iac validate
```

`iac` must be run from within a checkout of this repo (it locates
`schemas/policy.schema.json` by walking up from its own package
directory). For live-tenant commands (`export`, `diff`, `import`,
`drift`), create a `.env` file at the repo root (already covered by
`.gitignore` -- never commit it) with the same three variables used in
CI, plus a client secret for local/dev-only interactive use:

```bash
# .env (gitignored -- do not commit)
AZURE_TENANT_ID=...
AZURE_CLIENT_ID=...
AZURE_CLIENT_SECRET=...   # dev-tenant convenience only -- auth.py refuses this in CI
```

Load it into your shell before running `iac` (bash/zsh):

```bash
set -a && source .env && set +a
```

## Auth

`src/iac_cli/auth.py` resolves a credential in this order:

1. Running in GitHub Actions (`GITHUB_ACTIONS=true`) with
   `AZURE_CLIENT_SECRET` also set -> hard error (`AuthConfigError`). A
   secret should never reach CI at all; this exists so a leaked/misconfigured
   one fails the run loudly instead of being silently used.
2. `AZURE_CLIENT_SECRET` set (and not in GitHub Actions) ->
   `ClientSecretCredential` (local/dev convenience only).
3. Running inside GitHub Actions with OIDC available
   (`ACTIONS_ID_TOKEN_REQUEST_TOKEN` / `_URL`, injected automatically when
   a job sets `permissions: id-token: write`) -> `ClientAssertionCredential`,
   exchanging a GitHub-issued OIDC token for an Entra token via the app
   registration's federated credential. This is the path `deploy.yml` and
   `drift.yml` use -- **no secret ever exists in the repo or CI
   environment.**
4. Otherwise -> `DefaultAzureCredential` (az cli / managed identity / VS
   Code login), for interactive local use.

## Usage

```bash
# Pull the live tenant's policies into policies/{profiles,compliance,asr}/
iac export

# Validate every policies/**/*.json against schemas/policy.schema.json
# (also checks category/directory consistency and name uniqueness).
# No tenant credentials needed.
iac validate

# Show a readable diff between repo (desired) and tenant (actual) state.
iac diff
iac diff --category profiles          # scope to one category
iac diff --check                      # exit 1 if any differences found

# Idempotently create/update tenant policies + assignments from the repo.
iac import --dry-run                  # shows planned actions without writing to Graph
                                       # (still reads the tenant via Graph to compute the plan)
iac import                            # apply it

# Diff + write a markdown report + exit non-zero on drift (used by drift.yml).
iac drift --report drift-report.md
```

`iac import` never deletes a tenant policy that has no matching repo file
-- that shows up as `removed` drift instead, for a human to review and
retire deliberately (via `iac export`-then-delete-then-import, or directly
in the portal).

### Example: `iac diff` output

```
─────────────────────────────── CHANGED profiles/Windows - Edge Browser Baseline ───────────────────────────────
tenant drift (content differs from repo)
--- tenant:profiles/Windows - Edge Browser Baseline
+++ repo:profiles/Windows - Edge Browser Baseline
@@ ...
-        "value": "..._smartscreenenabled_0",
+        "value": "..._smartscreenenabled_1",
```

## Drift detection workflow

`.github/workflows/drift.yml` runs `iac drift` on a daily schedule (and on
demand via `workflow_dispatch`) against both the `dev` and `prod`
environments:

1. `iac drift` diffs `policies/` against the live tenant and writes
   `drift-report-<env>.md`, exiting **1** if any policy differs
   (out-of-band tenant change) or a repo policy hasn't been imported yet,
   **0** if the repo matches the tenant, or **2** if the check itself
   couldn't complete (auth/Graph/schema error -- see [Auth](#auth) and
   `cli.main()`).
2. Exit code **1** (and only exit code 1) makes the workflow upload the
   report as a build artifact and open a GitHub issue labeled `drift:<env>`
   with the report as the issue body -- or comment on the existing open
   issue with that label, so repeated drift doesn't spam new issues. Exit
   code **2** fails the job with a clear `::error::` annotation instead --
   deliberately *without* opening a drift issue, since a broken check is
   not evidence of tenant drift.
3. The job itself fails (red) on either exit code 1 or 2, so it's visible
   from the Actions tab without opening the issue.

This satisfies the project's definition of done: a manual portal change
is flagged within 24h of the next scheduled run, and a broken/misconfigured
check is distinguishable from a real drift alert instead of paging on-call
for the wrong reason.

## Testing

```bash
pytest -v
```

80 tests, no network access or tenant credentials required. The Graph
HTTP layer is mocked with the [`responses`](https://github.com/getsentry/responses)
library at the `requests` transport level (`tests/test_tenant_sync.py`,
`tests/test_import_apply.py`), so `GraphClient`, pagination, and the
create/update/assign HTTP calls are exercised without touching a real
tenant. Coverage highlights:

- **Normalization round-trip** (`test_normalize.py`): re-exporting an
  unchanged policy with reordered settings, churned volatile fields, or a
  reassigned per-setting `id` all normalize to byte-identical JSON.
- **Diff correctness** (`test_diffing.py`): added/removed/changed
  detection and markdown report rendering.
- **Idempotent import decisions** (`test_tenant_sync.py`,
  `test_import_apply.py`): `plan_import()` is a pure function tested
  directly for create/update/noop/reassign combinations, and `apply_plan()`
  is tested against a mocked Graph transport to confirm the *right* HTTP
  calls (and only those) are made.
- **Validate failures** (`test_schema_validate.py`, `test_validate_cmd.py`):
  missing required fields, unknown category, category/directory mismatch,
  filename/slug mismatch, duplicate policy names, and invalid JSON.

## What's intentionally not built yet

- **No real-tenant runs.** This repo was built without cloud access -- no
  `iac export`/`import`/`diff`/`drift` command has been run against a real
  tenant. The 12 sample policies validate against the schema but their
  `settingDefinitionId`s (BitLocker, Defender, Edge, Update Rings) and ASR
  rule GUIDs are illustrative based on Microsoft's public documentation,
  not tenant-verified. **First real `iac export` against the dev tenant
  should be treated as a discovery step** -- confirm exact IDs and replace
  or supplement the samples with what the tenant actually returns.
- **No GitHub push, no live CI run.** Everything above has only run
  locally.
- **GitHub Environments, federated credentials, and branch protection**
  described under [Setup](#setup) are documented, not yet created --
  they require a real GitHub repo and Entra tenant.

## TODOs for the user

- [ ] Confirm/create the `intune-as-code` GitHub repo (public) and push
      `master` + `dev`.
- [ ] Add the `DeviceManagementConfiguration.ReadWrite.All` application
      permission (with admin consent) to the EP-1 app registration.
- [ ] Add the two GitHub-Actions federated credentials (`dev`, `prod`
      environment subjects) to that app registration.
- [ ] Create GitHub Environments `dev` and `prod`; set `AZURE_TENANT_ID`
      / `AZURE_CLIENT_ID` on each; add required reviewers to `prod`.
- [ ] Set branch protection on `master` (PR + CI required, no direct
      pushes).
- [ ] Run `iac export` against the real dev tenant once it's available,
      compare against the sample policies, and reconcile.
- [ ] First `iac import --dry-run` against the dev tenant, then a real
      import, to close out the "policy change via PR appears in dev
      tenant automatically" definition of done.
