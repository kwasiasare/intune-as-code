"""Auth abstraction: client-credential auth via azure-identity, with a
GitHub Actions OIDC (federated credential) path so no client secret ever
needs to live in the repo or CI environment.

Resolution order (first match wins):

1. ``AZURE_CLIENT_SECRET`` set -> ``ClientSecretCredential``. Local/dev
   convenience only (e.g. a throwaway dev-tenant app registration secret
   in a developer's own untracked .env) -- never used in CI.
2. Running inside GitHub Actions with the OIDC request token/URL present
   (``ACTIONS_ID_TOKEN_REQUEST_TOKEN`` / ``ACTIONS_ID_TOKEN_REQUEST_URL``,
   both injected automatically when a workflow job declares
   ``permissions: id-token: write``) -> ``ClientAssertionCredential``,
   exchanging a GitHub-issued OIDC token for an Entra token via the app
   registration's federated credential. This is the deploy.yml / drift.yml
   path and is how the plan's "no client secrets in the repo" requirement
   is met.
3. Otherwise -> ``DefaultAzureCredential`` (az cli / managed identity /
   VS Code login), for interactive local use against a dev tenant.
"""

from __future__ import annotations

import os

import requests
from azure.core.credentials import TokenCredential
from azure.identity import ClientAssertionCredential, ClientSecretCredential, DefaultAzureCredential

GITHUB_OIDC_AUDIENCE = "api://AzureADTokenExchange"


class AuthConfigError(RuntimeError):
    pass


def _require_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise AuthConfigError(f"required environment variable {name!r} is not set")
    return value


def _github_actions_oidc_available() -> bool:
    return bool(
        os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
        and os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL")
    )


def _fetch_github_oidc_assertion() -> str:
    """Callback passed to ClientAssertionCredential. Fetches a short-lived
    GitHub Actions OIDC token scoped to the Entra federated-credential
    audience. Must be a zero-arg callable (azure-identity calls it lazily
    on every token acquisition, not just once)."""
    request_url = _require_env("ACTIONS_ID_TOKEN_REQUEST_URL")
    request_token = _require_env("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    response = requests.get(
        request_url,
        params={"audience": GITHUB_OIDC_AUDIENCE},
        headers={"Authorization": f"Bearer {request_token}"},
        timeout=30,
    )
    response.raise_for_status()
    return response.json()["value"]


def get_credential() -> TokenCredential:
    tenant_id = _require_env("AZURE_TENANT_ID")
    client_id = _require_env("AZURE_CLIENT_ID")

    client_secret = os.environ.get("AZURE_CLIENT_SECRET")
    if client_secret:
        return ClientSecretCredential(
            tenant_id=tenant_id, client_id=client_id, client_secret=client_secret
        )

    if _github_actions_oidc_available():
        return ClientAssertionCredential(
            tenant_id=tenant_id,
            client_id=client_id,
            func=_fetch_github_oidc_assertion,
        )

    return DefaultAzureCredential(exclude_interactive_browser_credential=True)
