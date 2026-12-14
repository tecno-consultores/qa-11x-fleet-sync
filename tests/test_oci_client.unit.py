# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Unit tests for fleet_sync.oci_client (100% offline with fake HTTPS transport)."""

from __future__ import annotations

import hashlib
import http.client
import io
import json
import urllib.error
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
    _build_token_url,
    _extract_entry_platform,
    _extract_index_platforms,
    _HttpsOnlyRedirectHandler,
    _parse_blob_platform,
    _resolve_live_digest,
    classify_image_state,
    compute_check_exit_code,
    normalize_registry_target,
    parse_bearer_challenge,
    validate_auth_realm_url,
)
from fleet_sync.oci_transport import _lower_headers, _url_origin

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


def test_req_002_redirect_strips_authorization_cross_host_and_keeps_same_origin() -> None:
    """REQ-002: strip Authorization on cross-host/port HTTPS redirects; keep on same origin."""
    redirect = _HttpsOnlyRedirectHandler()
    req = urllib.request.Request(
        "https://registry-1.docker.io/v2/demo/manifests/latest",
        headers={"Authorization": "Bearer fake-token-1234567890", "Accept": "application/json"},
    )
    req.add_unredirected_header("authorization", "Bearer fake-unredirected-123456")

    same = redirect.redirect_request(
        req, None, 302, "Found", {}, "https://registry-1.docker.io:443/v2/demo/blobs/abc"
    )
    assert same is not None
    assert same.get_header("Authorization") == "Bearer fake-token-1234567890"

    cross_host = redirect.redirect_request(
        req, None, 302, "Found", {}, "https://cdn.other.example/blobs/abc"
    )
    assert cross_host is not None
    assert "authorization" not in {k.lower() for k in cross_host.headers}
    assert "authorization" not in {k.lower() for k in cross_host.unredirected_hdrs}
    assert cross_host.get_header("Accept") == "application/json"

    cross_port = redirect.redirect_request(
        req, None, 307, "Temporary Redirect", {}, "https://registry-1.docker.io:8443/v2/blobs/abc"
    )
    assert cross_port is not None
    assert "authorization" not in {k.lower() for k in cross_port.headers}


@pytest.mark.parametrize(
    "bad_realm",
    [
        "http://auth.docker.io/token",
        "https:///token",
        "https://localhost/token",
        "https://sub.localhost./token",
        "https://10.0.0.1/token",
        "https://172.16.0.1/token",
        "https://192.168.1.1/token",
        "https://127.0.0.1/token",
        "https://169.254.169.254/latest/meta-data",
        "https://[::1]/token",
        "https://[fe80::1]/token",
        "https://[fc00::1]/token",
        "https://[::ffff:169.254.169.254]/token",
        "https://[::ffff:10.0.0.1]/token",
        "https://0.0.0.0/token",
        "https://224.0.0.1/token",
        "https://240.0.0.1/token",
    ],
)
def test_req_002_ssrf_rejects_forbidden_realm_hosts(bad_realm: str) -> None:
    """REQ-002: reject non-HTTPS, localhost, and private/link-local/loopback realm targets."""
    with pytest.raises(ValueError, match="Rejected"):
        validate_auth_realm_url(bad_realm)

    seen_urls: list[str] = []

    def handler(req: HttpRequest) -> HttpResponse:
        seen_urls.append(req.url)
        return HttpResponse(
            401, {"www-authenticate": f'Bearer realm="{bad_realm}",service="reg"'}, b""
        )

    res = OciRegistryClient(transport=FakeTransport(handler)).check_image(_spec())
    assert res.status == CheckStatus.ERROR
    assert len(seen_urls) == 1


def test_req_002_allows_public_realm_hosts_and_public_ips() -> None:
    """REQ-002: allow valid HTTPS public domain and globally routable IP realms."""
    assert validate_auth_realm_url("https://auth.docker.io/token") == "https://auth.docker.io/token"
    assert validate_auth_realm_url("https://1.1.1.1/token") == "https://1.1.1.1/token"
    ipv6_realm = "https://[2606:4700:4700::1111]/token"
    assert validate_auth_realm_url(ipv6_realm) == ipv6_realm


class _FakeUrlOpenResp:
    def __init__(self, status: int, headers: dict[str, str], body: bytes) -> None:
        self.status = status
        self.headers = headers
        self._body = body

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _FakeUrlOpenResp:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None


def test_urllib_transport_send_and_helpers_kill_mutants(monkeypatch: pytest.MonkeyPatch) -> None:
    """Cover UrllibHttpsTransport.send, _lower_headers, _url_origin, and redirect edge cases."""
    assert _lower_headers(None) == {}
    assert _lower_headers({}) == {}
    assert _lower_headers({"Content-Type": "application/json", "X-Tag": "V1"}) == {
        "content-type": "application/json",
        "x-tag": "V1",
    }
    assert _url_origin("https://Registry.IO/v2") == ("https", "registry.io", 443)
    assert _url_origin("http://Example.COM/v2") == ("http", "example.com", 80)
    assert _url_origin("https://registry.io:8443/v2") == ("https", "registry.io", 8443)

    transport = UrllibHttpsTransport()
    seen: list[tuple[str, str, float]] = []

    def _fake_open(req: urllib.request.Request, timeout: float = 0.0) -> _FakeUrlOpenResp:
        seen.append((req.full_url, req.get_method(), timeout))
        return _FakeUrlOpenResp(200, {"Docker-Content-Digest": DIGEST_PINNED}, b'{"ok":true}')

    monkeypatch.setattr(transport._opener, "open", _fake_open)
    ok = transport.send(HttpRequest("HEAD", "https://registry-1.docker.io/v2/", {"X": "1"}, 7.5))
    assert ok.status == 200
    assert ok.headers == {"docker-content-digest": DIGEST_PINNED}
    assert ok.body == b'{"ok":true}'
    assert seen == [("https://registry-1.docker.io/v2/", "HEAD", 7.5)]

    def _raise_http_body(_req: urllib.request.Request, timeout: float = 0.0) -> Any:
        hdrs = http.client.HTTPMessage()
        hdrs["X-Err"] = "missing"
        raise urllib.error.HTTPError(
            "https://registry-1.docker.io/v2/",
            404,
            "Not Found",
            hdrs,
            io.BytesIO(b"missing digest"),
        )

    monkeypatch.setattr(transport._opener, "open", _raise_http_body)
    err_body = transport.send(HttpRequest("GET", "https://registry-1.docker.io/v2/", {}))
    assert err_body.status == 404
    assert err_body.headers == {"x-err": "missing"}
    assert err_body.body == b"missing digest"

    def _raise_http_empty(_req: urllib.request.Request, timeout: float = 0.0) -> Any:
        raise urllib.error.HTTPError(
            "https://registry-1.docker.io/v2/", 500, "Err", http.client.HTTPMessage(), None
        )

    monkeypatch.setattr(transport._opener, "open", _raise_http_empty)
    err_empty = transport.send(HttpRequest("GET", "https://registry-1.docker.io/v2/", {}))
    assert err_empty.status == 500
    assert err_empty.headers == {}
    assert err_empty.body == b""


def test_redirect_kwarg_and_none_return(monkeypatch: pytest.MonkeyPatch) -> None:
    handler = _HttpsOnlyRedirectHandler()
    req = urllib.request.Request(
        "https://registry-1.docker.io/v2/a",
        headers={"Authorization": "Bearer fake-token-123456"},
    )
    kw_res = handler.redirect_request(
        req, None, 302, "Found", {}, newurl="https://other.example/v2/b"
    )
    assert kw_res is not None
    assert "authorization" not in {k.lower() for k in kw_res.headers}

    monkeypatch.setattr(
        urllib.request.HTTPRedirectHandler, "redirect_request", lambda *_a, **_k: None
    )
    assert handler.redirect_request(req, None, 302, "Found", {}, "https://other.example/x") is None


def test_oci_client_parsers_normalizers_and_auth_edges(monkeypatch: pytest.MonkeyPatch) -> None:
    assert normalize_registry_target("index.docker.io/alpine").repository == "library/alpine"
    assert normalize_registry_target("docker.io/org/app").repository == "org/app"
    assert normalize_registry_target("localhost:5000/app").host == "localhost:5000"
    assert normalize_registry_target("localhost/app").host == "localhost"

    plain_tok = _build_token_url({"realm": "https://auth.docker.io/token"})
    assert plain_tok == "https://auth.docker.io/token"
    with_q = _build_token_url({"realm": "https://auth.docker.io/token?a=1", "service": "s"})
    assert with_q == "https://auth.docker.io/token?a=1&service=s"

    assert _extract_entry_platform("not-dict") is None
    assert _extract_entry_platform({"platform": "not-dict"}) is None
    assert _extract_entry_platform({"platform": {"os": "unknown", "architecture": "amd64"}}) is None
    assert _extract_index_platforms({"manifests": "bad"}) == ()
    assert _parse_blob_platform(b'{"os": 123, "architecture": "amd64"}') == ()
    assert _resolve_live_digest(HttpResponse(200, {"docker-content-digest": "bad"}, b"")) is None

    plats = ("linux/amd64", "linux/arm64")
    st_ok, miss_ok, det_ok = classify_image_state(_spec(), True, DIGEST_PINNED, plats)
    assert (st_ok, miss_ok) == (CheckStatus.OK, ())
    assert "matches" in det_ok
    st_drift, _, det_drift = classify_image_state(_spec(), True, DIGEST_NEW, plats)
    assert st_drift == CheckStatus.DRIFT_STALE
    assert DIGEST_NEW in det_drift

    monkeypatch.setenv("DOCKERHUB_USERNAME", "mock-env-user")
    monkeypatch.setenv("DOCKERHUB_TOKEN", "mock-env-token-123456")
    non_bearer_client = OciRegistryClient(
        transport=FakeTransport(lambda _r: HttpResponse(401, {"www-authenticate": "Basic x"}, b""))
    )
    err_res = non_bearer_client.check_image(_spec())
    assert err_res.status == CheckStatus.ERROR
    assert "401" in err_res.detail
    assert err_res.to_dict()["pinned_exists"] is None

    no_cfg = FakeTransport(
        lambda r: (
            HttpResponse(200, {}, b"")
            if r.method == "HEAD"
            else HttpResponse(200, {"docker-content-digest": DIGEST_PINNED}, b'{"config": {}}')
        )
    )
    no_plat = OciRegistryClient(transport=no_cfg).check_image(_spec())
    assert no_plat.status == CheckStatus.ARCH_MISMATCH
    assert no_plat.available_platforms == ()
