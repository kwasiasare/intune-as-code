from __future__ import annotations

import pytest
from azure.identity import ClientAssertionCredential, ClientSecretCredential, DefaultAzureCredential

from iac_cli.auth import AuthConfigError, get_credential


def test_get_credential_requires_tenant_and_client_id(monkeypatch):
    monkeypatch.delenv("AZURE_TENANT_ID", raising=False)
    monkeypatch.delenv("AZURE_CLIENT_ID", raising=False)
    with pytest.raises(AuthConfigError):
        get_credential()


def test_get_credential_prefers_client_secret(monkeypatch):
    monkeypatch.setenv("AZURE_TENANT_ID", "tenant-1")
    monkeypatch.setenv("AZURE_CLIENT_ID", "client-1")
    monkeypatch.setenv("AZURE_CLIENT_SECRET", "super-secret")
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", raising=False)
    monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_URL", raising=False)

    credential = get_credential()
    assert isinstance(credential, ClientSecretCredential)


def test_get_credential_uses_github_oidc_when_no_secret(monkeypatch):
    monkeypatch.setenv("AZURE_TENANT_ID", "tenant-1")
    monkeypatch.setenv("AZURE_CLIENT_ID", "client-1")
    monkeypatch.delenv("AZURE_CLIENT_SECRET", raising=False)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "gh-request-token")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://example.invalid/oidc")

    credential = get_credential()
    assert isinstance(credential, ClientAssertionCredential)


def test_get_credential_falls_back_to_default(monkeypatch):
    monkeypatch.setenv("AZURE_TENANT_ID", "tenant-1")
    monkeypatch.setenv("AZURE_CLIENT_ID", "client-1")
    monkeypatch.delenv("AZURE_CLIENT_SECRET", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", raising=False)
    monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_URL", raising=False)

    credential = get_credential()
    assert isinstance(credential, DefaultAzureCredential)


def test_get_credential_rejects_client_secret_in_github_actions(monkeypatch):
    """A client secret must never be honored in a GitHub Actions runner,
    even if one leaked into the environment -- CI is OIDC-only."""
    monkeypatch.setenv("AZURE_TENANT_ID", "tenant-1")
    monkeypatch.setenv("AZURE_CLIENT_ID", "client-1")
    monkeypatch.setenv("AZURE_CLIENT_SECRET", "leaked-secret")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")

    with pytest.raises(AuthConfigError, match="AZURE_CLIENT_SECRET"):
        get_credential()
