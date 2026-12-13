# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Concurrent OCI Registry v2 client with automatic Bearer authentication."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Protocol

from fleet_sync.manifest import FleetManifest, ImageSpec

DOCKER_HUB_REGISTRY = "registry-1.docker.io"
DOCKER_HUB_AUTH_HOST = "auth.docker.io"
MANIFEST_ACCEPT = (
    "application/vnd.oci.image.index.v1+json, "
    "application/vnd.docker.distribution.manifest.list.v2+json, "
    "application/vnd.oci.image.manifest.v1+json, "
    "application/vnd.docker.distribution.manifest.v2+json"
)

_BEARER_PARAM_RE = re.compile(r'([A-Za-z0-9_-]+)="([^"]*)"')
_VALID_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class CheckStatus(StrEnum):
    """Deterministic classification of an OCI image digest audit."""

    OK = "OK"
    DRIFT_STALE = "DRIFT_STALE"
    BROKEN_404 = "BROKEN_404"
    ARCH_MISMATCH = "ARCH_MISMATCH"
    ERROR = "ERROR"


@dataclass(frozen=True)
class HttpRequest:
    """Immutable HTTPS request descriptor."""

    method: str
    url: str
    headers: dict[str, str]
    timeout: float = 15.0


@dataclass(frozen=True)
class HttpResponse:
    """Immutable HTTP response snapshot."""

    status: int
    headers: dict[str, str]
    body: bytes


class HttpTransport(Protocol):
    """Port interface isolating OCI network I/O for hermetic unit testing."""

    def send(self, req: HttpRequest) -> HttpResponse:
        """Execute an HTTPS request and return status, headers, and body."""


@dataclass(frozen=True)
class RegistryTarget:
    """Normalized OCI registry host and repository path."""

    host: str
    repository: str


@dataclass(frozen=True)
class ImageCheckResult:
    """Outcome of checking a single manifest image against its OCI registry."""

    id: str
    repo: str
    tag: str
    pinned_digest: str
    live_digest: str | None
    status: CheckStatus
    pinned_exists: bool | None
    available_platforms: tuple[str, ...]
    missing_platforms: tuple[str, ...]
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize check result to JSON-ready dictionary."""
        return {
            "id": self.id,
            "repo": self.repo,
            "tag": self.tag,
            "pinned_digest": self.pinned_digest,
            "live_digest": self.live_digest,
            "status": str(self.status),
            "pinned_exists": self.pinned_exists,
            "available_platforms": list(self.available_platforms),
            "missing_platforms": list(self.missing_platforms),
            "detail": self.detail,
        }


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow HTTP redirects only toward HTTPS targets."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        *args: Any,
        **kwargs: Any,
    ) -> urllib.request.Request | None:
        newurl = str(kwargs["newurl"] if "newurl" in kwargs else args[4])
        if not newurl.startswith("https://"):
            raise ValueError(f"Blocked non-HTTPS redirect target: {newurl!r}")
        return super().redirect_request(req, *args, **kwargs)


def _lower_headers(raw_headers: Any) -> dict[str, str]:
    if not raw_headers:
        return {}
    return {k.lower(): v for k, v in raw_headers.items()}


class UrllibHttpsTransport:
    """Stdlib HTTPS-only transport backed by urllib.request.OpenerDirector."""

    def __init__(self) -> None:
        context = ssl.create_default_context()
        self._opener = urllib.request.OpenerDirector()
        self._opener.add_handler(urllib.request.HTTPSHandler(context=context))
        self._opener.add_handler(_HttpsOnlyRedirectHandler())
        self._opener.add_handler(urllib.request.HTTPErrorProcessor())
        self._opener.add_handler(urllib.request.HTTPDefaultErrorHandler())

    def send(self, req: HttpRequest) -> HttpResponse:
        """Perform an HTTPS request, normalizing HTTPError into HttpResponse."""
        if not req.url.startswith("https://"):
            raise ValueError(f"Only HTTPS URLs are permitted: {req.url!r}")
        url_req = urllib.request.Request(req.url, headers=req.headers, method=req.method)
        try:
            with self._opener.open(url_req, timeout=req.timeout) as resp:
                return HttpResponse(
                    status=int(resp.status),
                    headers=_lower_headers(resp.headers),
                    body=resp.read(),
                )
        except urllib.error.HTTPError as exc:
            body = exc.read() if exc.fp is not None else b""
            return HttpResponse(
                status=int(exc.code), headers=_lower_headers(exc.headers), body=body
            )


def _is_registry_host(segment: str) -> bool:
    return "." in segment or ":" in segment or segment == "localhost"


def _normalize_repo_for_host(host: str, rest: str) -> str:
    if host == DOCKER_HUB_REGISTRY and "/" not in rest:
        return f"library/{rest}"
    return rest


def normalize_registry_target(repo: str) -> RegistryTarget:
    """Split an image repository into (registry_host, oci_repository_path)."""
    parts = repo.split("/", 1)
    if len(parts) == 1:
        return RegistryTarget(host=DOCKER_HUB_REGISTRY, repository=f"library/{repo}")
    first, rest = parts
    if not _is_registry_host(first):
        return RegistryTarget(host=DOCKER_HUB_REGISTRY, repository=repo)
    host = DOCKER_HUB_REGISTRY if first in {"docker.io", "index.docker.io"} else first
    return RegistryTarget(host=host, repository=_normalize_repo_for_host(host, rest))


def parse_bearer_challenge(header_value: str) -> dict[str, str] | None:
    """Parse an OCI WWW-Authenticate Bearer challenge header."""
    stripped = header_value.strip()
    if not stripped.lower().startswith("bearer "):
        return None
    params = dict(_BEARER_PARAM_RE.findall(stripped[7:]))
    if "realm" not in params:
        return None
    return params


def _token_query_params(params: dict[str, str]) -> dict[str, str]:
    return {k: params[k] for k in ("service", "scope") if params.get(k)}


def _build_token_url(params: dict[str, str]) -> str:
    realm = params["realm"]
    if not realm.startswith("https://"):
        raise ValueError(f"Rejected non-HTTPS auth realm: {realm!r}")
    query = _token_query_params(params)
    if not query:
        return realm
    sep = "&" if "?" in realm else "?"
    return f"{realm}{sep}{urllib.parse.urlencode(query)}"


def _dockerhub_basic_header(realm_url: str, username: str, token: str) -> dict[str, str]:
    parsed = urllib.parse.urlparse(realm_url)
    if parsed.hostname != DOCKER_HUB_AUTH_HOST or not username or not token:
        return {}
    encoded = base64.b64encode(f"{username}:{token}".encode()).decode("ascii")
    return {"Authorization": f"Basic {encoded}"}


def _format_platform(os_name: Any, arch: Any) -> str | None:
    if isinstance(os_name, str) and isinstance(arch, str) and os_name != "unknown":
        return f"{os_name}/{arch}"
    return None


def _extract_entry_platform(item: Any) -> str | None:
    if not isinstance(item, dict):
        return None
    plat = item.get("platform")
    if not isinstance(plat, dict):
        return None
    return _format_platform(plat.get("os"), plat.get("architecture"))


def _extract_index_platforms(payload: dict[str, Any]) -> tuple[str, ...]:
    manifests = payload.get("manifests")
    if not isinstance(manifests, list):
        return ()
    labels = map(_extract_entry_platform, manifests)
    return tuple(sorted({label for label in labels if label is not None}))


def _resolve_live_digest(resp: HttpResponse) -> str | None:
    header_digest = resp.headers.get("docker-content-digest", "").strip()
    if _VALID_DIGEST_RE.match(header_digest):
        return header_digest
    if resp.body:
        return f"sha256:{hashlib.sha256(resp.body).hexdigest()}"
    return None


def classify_image_state(
    spec: ImageSpec,
    pinned_exists: bool,
    live_digest: str | None,
    available_platforms: tuple[str, ...],
) -> tuple[CheckStatus, tuple[str, ...], str]:
    """Deterministically classify an image check into CheckStatus."""
    avail_set = set(available_platforms)
    missing = tuple(filter(lambda p: p not in avail_set, spec.required_platforms))
    if not pinned_exists:
        return CheckStatus.BROKEN_404, missing, "Pinned digest returned 404 in registry"
    if missing:
        joined = ", ".join(missing)
        return CheckStatus.ARCH_MISMATCH, missing, f"Missing required platforms: {joined}"
    if live_digest != spec.digest:
        return CheckStatus.DRIFT_STALE, (), f"Live tag moved to {live_digest}"
    return CheckStatus.OK, (), "Pinned digest matches live multi-arch manifest"


def compute_check_exit_code(results: list[ImageCheckResult]) -> int:
    """Compute semantic exit code: 0 (all OK), 10 (DRIFT_STALE), 20 (BROKEN/ARCH/ERROR)."""
    severe = {CheckStatus.BROKEN_404, CheckStatus.ARCH_MISMATCH, CheckStatus.ERROR}
    if any(item.status in severe for item in results):
        return 20
    if any(item.status == CheckStatus.DRIFT_STALE for item in results):
        return 10
    return 0


def _parse_token_response(resp: HttpResponse) -> str:
    if resp.status != 200:
        raise RuntimeError(f"Auth token endpoint returned HTTP {resp.status}")
    token_data = json.loads(resp.body.decode("utf-8"))
    token = token_data.get("token") or token_data.get("access_token")
    if not isinstance(token, str) or not token:
        raise RuntimeError("Auth endpoint response missing bearer token")
    return token


def _parse_blob_platform(body: bytes) -> tuple[str, ...]:
    blob = json.loads(body.decode("utf-8"))
    os_name, arch = blob.get("os"), blob.get("architecture")
    if isinstance(os_name, str) and isinstance(arch, str):
        return (f"{os_name}/{arch}",)
    return ()


class OciRegistryClient:
    """Thread-safe OCI Registry v2 client supporting Docker Hub, MCR, and GHCR."""

    def __init__(
        self,
        transport: HttpTransport | None = None,
        timeout: float = 15.0,
        dockerhub_username: str | None = None,
        dockerhub_token: str | None = None,
    ) -> None:
        self._transport: HttpTransport = transport or UrllibHttpsTransport()
        self._timeout = timeout
        self._username = (
            os.environ.get("DOCKERHUB_USERNAME", "")
            if dockerhub_username is None
            else dockerhub_username
        )
        self._token = (
            os.environ.get("DOCKERHUB_TOKEN", "") if dockerhub_token is None else dockerhub_token
        )
        self._token_cache: dict[tuple[str, str, str], str] = {}
        self._lock = threading.Lock()

    def _fetch_bearer_token(self, params: dict[str, str]) -> str:
        cache_key = (params["realm"], params.get("service", ""), params.get("scope", ""))
        with self._lock:
            cached = self._token_cache.get(cache_key)
        if cached:
            return cached
        token_url = _build_token_url(params)
        headers = _dockerhub_basic_header(token_url, self._username, self._token)
        resp = self._transport.send(HttpRequest("GET", token_url, headers, self._timeout))
        token = _parse_token_response(resp)
        with self._lock:
            self._token_cache[cache_key] = token
        return token

    def _request_with_auth(
        self, method: str, url: str, extra_headers: dict[str, str]
    ) -> HttpResponse:
        resp = self._transport.send(HttpRequest(method, url, dict(extra_headers), self._timeout))
        if resp.status != 401:
            return resp
        challenge = parse_bearer_challenge(resp.headers.get("www-authenticate", ""))
        if challenge is None:
            return resp
        bearer = self._fetch_bearer_token(challenge)
        authed_headers = {**extra_headers, "Authorization": f"Bearer {bearer}"}
        return self._transport.send(HttpRequest(method, url, authed_headers, self._timeout))

    def _fetch_single_manifest_platform(
        self, target: RegistryTarget, payload: dict[str, Any]
    ) -> tuple[str, ...]:
        config = payload.get("config")
        digest = config.get("digest") if isinstance(config, dict) else None
        if not isinstance(digest, str):
            return ()
        blob_url = f"https://{target.host}/v2/{target.repository}/blobs/{digest}"
        resp = self._request_with_auth("GET", blob_url, {})
        return _parse_blob_platform(resp.body) if resp.status == 200 else ()

    def _inspect_live_tag(
        self, target: RegistryTarget, tag: str
    ) -> tuple[str | None, tuple[str, ...]]:
        tag_url = f"https://{target.host}/v2/{target.repository}/manifests/{tag}"
        resp = self._request_with_auth("GET", tag_url, {"Accept": MANIFEST_ACCEPT})
        if resp.status != 200:
            raise RuntimeError(f"Live tag {tag!r} returned HTTP {resp.status}")
        live_digest = _resolve_live_digest(resp)
        payload = json.loads(resp.body.decode("utf-8"))
        if not isinstance(payload, dict):
            raise RuntimeError("Manifest payload is not a JSON object")
        platforms = _extract_index_platforms(payload)
        if not platforms:
            platforms = self._fetch_single_manifest_platform(target, payload)
        return live_digest, platforms

    def check_image(self, spec: ImageSpec) -> ImageCheckResult:
        """Audit a single ImageSpec against its upstream OCI registry."""
        target = normalize_registry_target(spec.repo)
        head_url = f"https://{target.host}/v2/{target.repository}/manifests/{spec.digest}"
        try:
            head_resp = self._request_with_auth("HEAD", head_url, {"Accept": MANIFEST_ACCEPT})
            if head_resp.status not in {200, 404}:
                raise RuntimeError(f"HEAD pinned digest returned HTTP {head_resp.status}")
            pinned_exists = head_resp.status == 200
            live_digest, platforms = self._inspect_live_tag(target, spec.tag)
            status, missing, detail = classify_image_state(
                spec, pinned_exists, live_digest, platforms
            )
            return ImageCheckResult(
                id=spec.id,
                repo=spec.repo,
                tag=spec.tag,
                pinned_digest=spec.digest,
                live_digest=live_digest,
                status=status,
                pinned_exists=pinned_exists,
                available_platforms=platforms,
                missing_platforms=missing,
                detail=detail,
            )
        except Exception as exc:
            return ImageCheckResult(
                id=spec.id,
                repo=spec.repo,
                tag=spec.tag,
                pinned_digest=spec.digest,
                live_digest=None,
                status=CheckStatus.ERROR,
                pinned_exists=None,
                available_platforms=(),
                missing_platforms=spec.required_platforms,
                detail=str(exc),
            )

    def check_manifest(
        self, manifest: FleetManifest, max_workers: int = 8
    ) -> list[ImageCheckResult]:
        """Concurrently check every image in a FleetManifest in deterministic order."""
        worker_count = max(1, min(max_workers, len(manifest.images)))
        with ThreadPoolExecutor(max_workers=worker_count) as pool:
            return list(pool.map(self.check_image, manifest.images))
