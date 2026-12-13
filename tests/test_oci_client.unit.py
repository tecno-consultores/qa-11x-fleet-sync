# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Unit tests for fleet_sync.oci_client (100% offline with fake HTTPS transport)."""

from __future__ import annotations

import hashlib
import json
import urllib.request
from collections.abc import Callable
from typing import Any

import pytest

from fleet_sync.manifest import FleetManifest, ImageSpec, TrivyGate
from fleet_sync.oci_client import (
    CheckStatus,
    HttpRequest,
    HttpResponse,
    OciRegistryClient,
    UrllibHttpsTransport,
    _HttpsOnlyRedirectHandler,
    compute_check_exit_code,
    normalize_registry_target,
    parse_bearer_challenge,
)

DIGEST_PINNED = "sha256:" + "1" * 64
DIGEST_NEW = "sha256:" + "2" * 64
CONFIG_DIGEST = "sha256:" + "3" * 64


class FakeTransport:
    """In-memory deterministic transport recording every request."""

    def __init__(self, handler: Callable[[HttpRequest], HttpResponse]) -> None:
        self._handler = handler
        self.calls: list[HttpRequest] = []

    def send(self, req: HttpRequest) -> HttpResponse:
        self.calls.append(req)
        return self._handler(req)


def _spec(
    image_id: str = "py-uv",
    repo: str = "sinfallas/base-python-uv",
    tag: str = "3.15",
    platforms: tuple[str, ...] = ("linux/amd64", "linux/arm64"),
) -> ImageSpec:
    return ImageSpec(
        id=image_id,
        repo=repo,
        tag=tag,
        digest=DIGEST_PINNED,
        required_platforms=platforms,
        require_non_root=True,
        trivy_gate=TrivyGate(),
    )


def _index_body(platforms: list[tuple[str, str]]) -> bytes:
    entries = [{"platform": {"os": o, "architecture": a}} for o, a in platforms]
    entries.append({"platform": {"os": "unknown", "architecture": "unknown"}})
    return json.dumps({"manifests": entries}).encode("utf-8")


def test_normalize_registry_target_variants() -> None:
    assert normalize_registry_target("alpine").host == "registry-1.docker.io"
    assert normalize_registry_target("alpine").repository == "library/alpine"
    assert normalize_registry_target("sinfallas/base-go").repository == "sinfallas/base-go"
    assert normalize_registry_target("docker.io/postgres").repository == "library/postgres"
    assert normalize_registry_target("mcr.microsoft.com/playwright").host == "mcr.microsoft.com"
    assert normalize_registry_target("ghcr.io/org/tool").host == "ghcr.io"


def test_parse_bearer_challenge() -> None:
    header = 'Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repo:x:pull"'
    parsed = parse_bearer_challenge(header)
    assert parsed is not None
    assert parsed["realm"] == "https://auth.docker.io/token"
    assert parse_bearer_challenge("Basic realm=foo") is None
    assert parse_bearer_challenge('Bearer service="x"') is None


def test_check_ok_with_dockerhub_bearer_auth_and_cache() -> None:
    auth_calls = 0

    def handler(req: HttpRequest) -> HttpResponse:
        nonlocal auth_calls
        if req.url.startswith("https://auth.docker.io/token"):
            auth_calls += 1
            assert req.headers.get("Authorization", "").startswith("Basic ")
            return HttpResponse(200, {}, json.dumps({"token": "mock-bearer-token"}).encode())
        if "Authorization" not in req.headers:
            return HttpResponse(
                401,
                {
                    "www-authenticate": (
                        'Bearer realm="https://auth.docker.io/token",'
                        'service="registry.docker.io",scope="repository:sinfallas/base-python-uv:pull"'
                    )
                },
                b"",
            )
        if req.method == "HEAD":
            return HttpResponse(200, {"docker-content-digest": DIGEST_PINNED}, b"")
        return HttpResponse(
            200,
            {"docker-content-digest": DIGEST_PINNED},
            _index_body([("linux", "amd64"), ("linux", "arm64")]),
        )

    transport = FakeTransport(handler)
    client = OciRegistryClient(
        transport=transport,
        dockerhub_username="mock-user",
        dockerhub_token="mock-dockerhub-token-123456",
    )
    res = client.check_image(_spec())
    assert res.status == CheckStatus.OK
    assert res.pinned_exists is True
    assert res.live_digest == DIGEST_PINNED
    assert auth_calls == 1
    assert compute_check_exit_code([res]) == 0
    assert res.to_dict()["status"] == "OK"


def test_dockerhub_credentials_never_sent_to_mcr_or_ghcr() -> None:
    def handler(req: HttpRequest) -> HttpResponse:
        if req.url.startswith("https://ghcr.io/token"):
            assert "Authorization" not in req.headers
            return HttpResponse(200, {}, json.dumps({"access_token": "mock-ghcr-jwt"}).encode())
        if "Authorization" not in req.headers:
            return HttpResponse(
                401,
                {"www-authenticate": 'Bearer realm="https://ghcr.io/token",service="ghcr.io"'},
                b"",
            )
        if req.method == "HEAD":
            return HttpResponse(200, {}, b"")
        return HttpResponse(
            200,
            {"docker-content-digest": DIGEST_NEW},
            _index_body([("linux", "amd64"), ("linux", "arm64")]),
        )

    client = OciRegistryClient(
        transport=FakeTransport(handler),
        dockerhub_username="mock-user",
        dockerhub_token="mock-dockerhub-token-123456",
    )
    res = client.check_image(_spec(image_id="ghcr-img", repo="ghcr.io/acme/demo", tag="1.0"))
    assert res.status == CheckStatus.DRIFT_STALE
    assert res.live_digest == DIGEST_NEW
    assert compute_check_exit_code([res]) == 10


def test_check_broken_404_and_arch_mismatch() -> None:
    def handler_404(req: HttpRequest) -> HttpResponse:
        if req.method == "HEAD":
            return HttpResponse(404, {}, b"")
        return HttpResponse(
            200,
            {"docker-content-digest": DIGEST_NEW},
            _index_body([("linux", "amd64"), ("linux", "arm64")]),
        )

    client_404 = OciRegistryClient(transport=FakeTransport(handler_404))
    res_404 = client_404.check_image(_spec())
    assert res_404.status == CheckStatus.BROKEN_404
    assert compute_check_exit_code([res_404]) == 20

    def handler_arch(req: HttpRequest) -> HttpResponse:
        if req.method == "HEAD":
            return HttpResponse(200, {}, b"")
        return HttpResponse(
            200,
            {"docker-content-digest": DIGEST_PINNED},
            _index_body([("linux", "amd64")]),
        )

    client_arch = OciRegistryClient(transport=FakeTransport(handler_arch))
    res_arch = client_arch.check_image(_spec())
    assert res_arch.status == CheckStatus.ARCH_MISMATCH
    assert res_arch.missing_platforms == ("linux/arm64",)
    assert compute_check_exit_code([res_arch]) == 20


def test_single_arch_manifest_and_body_digest_fallback() -> None:
    manifest_body = json.dumps({"config": {"digest": CONFIG_DIGEST}}).encode("utf-8")
    expected_digest = f"sha256:{hashlib.sha256(manifest_body).hexdigest()}"
    spec = ImageSpec(
        id="single-arch",
        repo="gaiadocker/iproute2",
        tag="latest",
        digest=expected_digest,
        required_platforms=("linux/amd64",),
        require_non_root=False,
        trivy_gate=TrivyGate(),
    )

    def handler(req: HttpRequest) -> HttpResponse:
        if req.method == "HEAD":
            return HttpResponse(200, {}, b"")
        if "/blobs/" in req.url:
            return HttpResponse(
                200, {}, json.dumps({"os": "linux", "architecture": "amd64"}).encode()
            )
        return HttpResponse(200, {}, manifest_body)

    client = OciRegistryClient(transport=FakeTransport(handler))
    res = client.check_image(spec)
    assert res.status == CheckStatus.OK
    assert res.available_platforms == ("linux/amd64",)


@pytest.mark.parametrize(
    "handler",
    [
        lambda _r: HttpResponse(500, {}, b""),
        lambda r: HttpResponse(200, {}, b"") if r.method == "HEAD" else HttpResponse(503, {}, b""),
        lambda r: (
            HttpResponse(200, {}, b"") if r.method == "HEAD" else HttpResponse(200, {}, b"[]")
        ),
        lambda r: (
            HttpResponse(
                401, {"www-authenticate": 'Bearer realm="http://insecure.local/token"'}, b""
            )
            if "Authorization" not in r.headers
            else HttpResponse(200, {}, b"")
        ),
        lambda r: (
            HttpResponse(500, {}, b"")
            if "auth.docker.io" in r.url
            else HttpResponse(
                401, {"www-authenticate": 'Bearer realm="https://auth.docker.io/token"'}, b""
            )
        ),
        lambda r: (
            HttpResponse(200, {}, b"{}")
            if "auth.docker.io" in r.url
            else HttpResponse(
                401, {"www-authenticate": 'Bearer realm="https://auth.docker.io/token"'}, b""
            )
        ),
    ],
)
def test_check_error_branches_fail_closed(handler: Any) -> None:
    client = OciRegistryClient(transport=FakeTransport(handler))
    res = client.check_image(_spec())
    assert res.status == CheckStatus.ERROR
    assert compute_check_exit_code([res]) == 20


def test_check_manifest_preserves_order_and_https_guards() -> None:
    spec_a = _spec(image_id="img-a", repo="alpine", tag="3.21", platforms=("linux/amd64",))
    spec_b = _spec(image_id="img-b", repo="postgres", tag="17-alpine", platforms=("linux/amd64",))
    manifest = FleetManifest(schema_version="1.0", images=(spec_a, spec_b), skip_paths=())

    def handler(req: HttpRequest) -> HttpResponse:
        if req.method == "HEAD":
            return HttpResponse(200, {}, b"")
        return HttpResponse(
            200, {"docker-content-digest": DIGEST_PINNED}, _index_body([("linux", "amd64")])
        )

    results = OciRegistryClient(transport=FakeTransport(handler)).check_manifest(
        manifest, max_workers=2
    )
    assert [r.id for r in results] == ["img-a", "img-b"]

    transport = UrllibHttpsTransport()
    with pytest.raises(ValueError, match="Only HTTPS"):
        transport.send(HttpRequest("GET", "http://example.com", {}))

    redirect = _HttpsOnlyRedirectHandler()
    dummy_req = urllib.request.Request("https://example.com")
    with pytest.raises(ValueError, match="non-HTTPS redirect"):
        redirect.redirect_request(dummy_req, None, 302, "Found", {}, "http://downgrade.local")
