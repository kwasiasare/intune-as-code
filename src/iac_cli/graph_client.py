"""Thin, pinned-version Microsoft Graph HTTP client.

Deliberately not a generic SDK wrapper: a small `requests.Session`-backed
client with just the verbs this tool needs (get/get_paged/post/patch/
delete), so the whole HTTP surface can be mocked in tests with the
`responses` library without needing tenant credentials or network access.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import requests
from azure.core.credentials import TokenCredential
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from iac_cli.config import GRAPH_BASE_URL, GRAPH_DEFAULT_SCOPE

DEFAULT_TIMEOUT_SECONDS = 30

# Retried automatically at the transport level: 429 (throttled -- Graph
# always sends Retry-After, which urllib3's Retry respects by default) and
# the transient 5xx family. Anything else (4xx client errors, including
# auth failures) is never retried.
RETRY_STATUS_FORCELIST = (429, 500, 502, 503, 504)
RETRY_TOTAL = 5
RETRY_BACKOFF_FACTOR = 1.0

# Max characters of a Graph error response body kept in the exception
# message -- Graph error bodies can be large (validation errors sometimes
# echo the whole request body back); truncate so logs/console output stay
# readable while keeping the request-id needed to look the call up on the
# Graph service side.
_MAX_ERROR_BODY_CHARS = 500


def _build_retrying_session() -> requests.Session:
    session = requests.Session()
    retry = Retry(
        total=RETRY_TOTAL,
        backoff_factor=RETRY_BACKOFF_FACTOR,
        status_forcelist=RETRY_STATUS_FORCELIST,
        allowed_methods=frozenset({"GET", "POST", "PATCH", "PUT", "DELETE"}),
        respect_retry_after_header=True,
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session


class GraphError(RuntimeError):
    def __init__(self, method: str, url: str, response: requests.Response):
        self.method = method
        self.url = url
        self.status_code = response.status_code
        try:
            body = response.json()
        except ValueError:
            body = response.text
        self.body = body
        self.request_id = response.headers.get("request-id") or response.headers.get(
            "client-request-id"
        )
        body_text = json.dumps(body) if isinstance(body, (dict, list)) else str(body)
        if len(body_text) > _MAX_ERROR_BODY_CHARS:
            body_text = body_text[:_MAX_ERROR_BODY_CHARS] + "... [truncated]"
        request_id_part = f" (request-id: {self.request_id})" if self.request_id else ""
        super().__init__(
            f"Graph {method} {url} -> HTTP {response.status_code}{request_id_part}: {body_text}"
        )


class GraphClient:
    """Wraps a `requests.Session`. Pass a pre-built `session` in tests to
    intercept calls (e.g. via the `responses` library) with no real auth."""

    def __init__(
        self,
        credential: TokenCredential | None = None,
        *,
        base_url: str = GRAPH_BASE_URL,
        session: requests.Session | None = None,
        scope: str = GRAPH_DEFAULT_SCOPE,
    ) -> None:
        if credential is None and session is None:
            raise ValueError("GraphClient requires a credential (or an injected session for tests)")
        self._credential = credential
        self._scope = scope
        self.base_url = base_url.rstrip("/")
        # Only mount our retry/backoff adapter on a session we build
        # ourselves -- a caller-injected session (tests, via `responses`)
        # keeps whatever transport it was given.
        self.session = session or _build_retrying_session()

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self._credential is not None:
            token = self._credential.get_token(self._scope)
            headers["Authorization"] = f"Bearer {token.token}"
        return headers

    def _url(self, path_or_url: str) -> str:
        if path_or_url.startswith("http://") or path_or_url.startswith("https://"):
            return path_or_url
        return f"{self.base_url}/{path_or_url.lstrip('/')}"

    def _request(self, method: str, path_or_url: str, **kwargs: Any) -> requests.Response:
        url = self._url(path_or_url)
        kwargs.setdefault("timeout", DEFAULT_TIMEOUT_SECONDS)
        response = self.session.request(method, url, headers=self._headers(), **kwargs)
        if response.status_code >= 400:
            raise GraphError(method, url, response)
        return response

    def get(self, path: str, *, params: dict[str, Any] | None = None) -> dict[str, Any]:
        return self._request("GET", path, params=params).json()

    def get_paged(
        self, path: str, *, params: dict[str, Any] | None = None
    ) -> Iterator[dict[str, Any]]:
        """Yield every item across all pages of a Graph collection."""
        next_url: str | None = path
        next_params: dict[str, Any] | None = params
        while next_url:
            payload = self._request("GET", next_url, params=next_params).json()
            yield from payload.get("value", [])
            next_url = payload.get("@odata.nextLink")
            next_params = None  # nextLink is already a fully-qualified URL

    def post(self, path: str, json_body: dict[str, Any]) -> dict[str, Any] | None:
        response = self._request("POST", path, json=json_body)
        if response.status_code == 204 or not response.content:
            return None
        return response.json()

    def patch(self, path: str, json_body: dict[str, Any]) -> None:
        self._request("PATCH", path, json=json_body)

    def put(self, path: str, json_body: dict[str, Any]) -> dict[str, Any] | None:
        """Full-body replace. Needed for settings-catalog policy updates --
        see `commands.import_cmd.apply_plan` for why PATCH doesn't work
        there."""
        response = self._request("PUT", path, json=json_body)
        if response.status_code == 204 or not response.content:
            return None
        return response.json()

    def delete(self, path: str) -> None:
        self._request("DELETE", path)
