# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Unit tests for fleet_sync.oci_client (100% offline with fake HTTPS transport)."""

from __future__ import annotations

import hashlib
import http.client
import io
import json
import socket
import ssl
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
from fleet_sync.oci_transport import (
    MAX_REDIRECTS,
    MAX_RESPONSE_BYTES,
    _lower_headers,
    _PinnedConnectionFactory,
    _PinnedHTTPSConnection,
    _PinnedHTTPSHandler,
    _url_origin,
    resolve_public_ip,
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


def _relay_token_response(req: HttpRequest, seen_auth_headers: list[str]) -> HttpResponse:
    auth = req.headers.get("Authorization")
    if auth:
        seen_auth_headers.append(auth)
    return HttpResponse(200, {}, json.dumps({"token": "anon-tok"}).encode())


def _relay_registry_response(req: HttpRequest) -> HttpResponse:
    if "Authorization" not in req.headers:
        challenge = (
            'Bearer realm="https://auth.docker.io/token",'
            'service="registry.docker.io",scope="repository:org/private:pull"'
        )
        return HttpResponse(401, {"www-authenticate": challenge}, b"")
    if req.method == "HEAD":
        return HttpResponse(200, {}, b"")
    return HttpResponse(
        200,
        {"docker-content-digest": DIGEST_PINNED},
        _index_body([("linux", "amd64"), ("linux", "arm64")]),
    )


def test_cross_registry_dockerhub_token_relay_blocked() -> None:
    """[CON-04] Third-party registry returning auth.docker.io realm must never get Basic creds."""
    seen_auth_headers: list[str] = []

    def handler(req: HttpRequest) -> HttpResponse:
        if req.url.startswith("https://auth.docker.io/token"):
            return _relay_token_response(req, seen_auth_headers)
        return _relay_registry_response(req)

    client = OciRegistryClient(
        transport=FakeTransport(handler),
        dockerhub_username="mock-user",
        dockerhub_token="mock-dockerhub-token-123456",
    )
    res = client.check_image(_spec(image_id="evil-relay", repo="ghcr.io/evil/demo", tag="1.0"))
    assert res.status == CheckStatus.OK
    assert seen_auth_headers == []


def test_config_digest_path_traversal_blocked() -> None:
    """[CON-04] Invalid config.digest path injection must fail closed before issuing blob GET."""
    blob_calls: list[str] = []
    bad_manifest = json.dumps({"config": {"digest": "../../etc/passwd"}}).encode("utf-8")

    def traversal_handler(req: HttpRequest) -> HttpResponse:
        if "/blobs/" in req.url:
            blob_calls.append(req.url)
        if req.method == "HEAD":
            return HttpResponse(200, {}, b"")
        return HttpResponse(200, {"docker-content-digest": DIGEST_PINNED}, bad_manifest)

    trav_client = OciRegistryClient(transport=FakeTransport(traversal_handler))
    trav_res = trav_client.check_image(_spec(image_id="bad-digest"))
    assert trav_res.status == CheckStatus.ERROR
    assert "SEC-PATH-01" in trav_res.detail
    assert blob_calls == []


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


def _fake_addrinfo(ip: str, port: int = 443) -> list[tuple[Any, ...]]:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    return [(family, socket.SOCK_STREAM, 6, "", (ip, port))]


def test_req_002_redirect_strips_authorization_cross_host_and_keeps_same_origin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """REQ-002: strip Authorization on cross-host/port HTTPS redirects; keep on same origin."""
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_k: _fake_addrinfo("93.184.216.34"))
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
    assert same.__dict__["_pinned_ip"] == "93.184.216.34"
    assert same.__dict__["_redirect_hops"] == 1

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
        "https://100.64.0.1/token",
        "https://100.127.255.254/token",
        "https://172.16.0.1/token",
        "https://192.168.1.1/token",
        "https://127.0.0.1/token",
        "https://169.254.169.254/latest/meta-data",
        "https://metadata.google.internal/token",
        "https://metadata.goog/token",
        "https://ip6-localhost/token",
        "https://user:pass@auth.docker.io/token",
        "https://auth.docker.io:99999/token",
        "https://[::1]/token",
        "https://[fe80::1]/token",
        "https://[fc00::1]/token",
        "https://[::ffff:169.254.169.254]/token",
        "https://[::ffff:10.0.0.1]/token",
        "https://[2002:0a00:0001::1]/token",
        "https://[2001:0000:4136:e378:8000:63bf:f5ff:fffe]/token",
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

    def read(self, amt: int = -1) -> bytes:
        return self._body if amt < 0 else self._body[:amt]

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
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_k: _fake_addrinfo("93.184.216.34"))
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


def test_h07_resolve_public_ip_allows_public_and_blocks_mixed_or_broken_dns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-07: Pre-DNS resolution validates every returned IP and fails closed on DNS errors."""
    assert resolve_public_ip("1.1.1.1", 443) == "1.1.1.1"
    assert resolve_public_ip("[2606:4700:4700::1111]", 443) == "2606:4700:4700::1111"

    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_k: _fake_addrinfo("93.184.216.34"))
    assert resolve_public_ip("registry-1.docker.io", 443) == "93.184.216.34"
    assert (
        validate_auth_realm_url("https://auth.docker.io/token", resolve_dns=True)
        == "https://auth.docker.io/token"
    )

    mixed = [*_fake_addrinfo("93.184.216.34"), *_fake_addrinfo("169.254.169.254")]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_k: mixed)
    with pytest.raises(ValueError, match="Rejected forbidden SSRF IP"):
        resolve_public_ip("dual-record.evil.test", 443)

    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_k: _fake_addrinfo("not-an-ip"))
    with pytest.raises(ValueError, match="Rejected forbidden SSRF IP"):
        resolve_public_ip("malformed.evil.test", 443)

    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_k: [])
    with pytest.raises(ValueError, match="No DNS records"):
        resolve_public_ip("empty.evil.test", 443)

    def _raise_gai(*_args: object, **_kwargs: object) -> list[tuple[Any, ...]]:
        raise socket.gaierror("offline")

    monkeypatch.setattr(socket, "getaddrinfo", _raise_gai)
    with pytest.raises(ValueError, match="DNS resolution failed"):
        resolve_public_ip("nxdomain.evil.test", 443)


@pytest.mark.parametrize(
    "resolved_ip",
    [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "169.254.169.254",
        "0.0.0.0",
        "224.0.0.1",
        "240.0.0.1",
        "::1",
        "fe80::1%eth0",
        "fc00::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "2002:0a00:0001::1",
        "2001:0000:4136:e378:8000:63bf:f5ff:fffe",
    ],
)
def test_h07_dns_rebinding_non_global_ips_rejected(
    monkeypatch: pytest.MonkeyPatch, resolved_ip: str
) -> None:
    """H-07: Reject every non-global IPv4/IPv6 range returned by DNS resolution."""
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_k: _fake_addrinfo(resolved_ip))
    with pytest.raises(ValueError, match="Rejected forbidden SSRF IP"):
        resolve_public_ip("rebind.evil.test", 443)


class _FakeRawSocket:
    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


class _FakeTlsContext(ssl.SSLContext):
    def __new__(cls, *_args: object, **_kwargs: object) -> _FakeTlsContext:
        return super().__new__(cls, ssl.PROTOCOL_TLS_CLIENT)

    def __init__(self, *, fail_wrap: bool = False) -> None:
        self.fail_wrap = fail_wrap
        self.wrapped: list[tuple[Any, str | None]] = []

    def wrap_socket(self, sock: Any, *_args: Any, **kwargs: Any) -> Any:
        server_hostname = kwargs.get("server_hostname")
        self.wrapped.append((sock, server_hostname))
        if self.fail_wrap:
            raise ssl.SSLError("tls handshake failed")
        return sock


def test_h07_pinned_https_connection_uses_pinned_ip_and_sni(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-07: _PinnedHTTPSConnection connects to pinned IP while setting TLS SNI and Host."""
    default_conn = _PinnedHTTPSConnection("registry-1.docker.io", pinned_ip="93.184.216.34")
    assert default_conn.host == "registry-1.docker.io"
    assert default_conn.port == 443

    dialed: list[tuple[tuple[str, int], float | None]] = []
    raw_ok = _FakeRawSocket()

    def _fake_create_conn(address: tuple[str, int], timeout: float | None = None) -> _FakeRawSocket:
        dialed.append((address, timeout))
        return raw_ok

    monkeypatch.setattr(socket, "create_connection", _fake_create_conn)
    ctx_ok = _FakeTlsContext(fail_wrap=False)
    conn = _PinnedHTTPSConnection(
        "registry-1.docker.io:8443",
        pinned_ip="93.184.216.34",
        timeout=7.0,
        context=ctx_ok,
    )
    conn.connect()
    assert conn.host == "registry-1.docker.io"
    assert conn.port == 8443
    assert dialed == [(("93.184.216.34", 8443), 7.0)]
    assert ctx_ok.wrapped == [(raw_ok, "registry-1.docker.io")]
    assert conn.sock is raw_ok

    raw_fail = _FakeRawSocket()
    monkeypatch.setattr(socket, "create_connection", lambda *_a, **_k: raw_fail)
    ctx_fail = _FakeTlsContext(fail_wrap=True)
    failing_conn = _PinnedHTTPSConnection(
        "registry-1.docker.io", pinned_ip="93.184.216.34", context=ctx_fail
    )
    with pytest.raises(ssl.SSLError, match="tls handshake failed"):
        failing_conn.connect()
    assert raw_fail.closed is True


def test_h07_pinned_https_handler_resolves_once_and_reuses_redirect_pin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-07: _PinnedHTTPSHandler resolves DNS once and honors redirect-pinned IPs."""
    ctx = ssl.create_default_context()
    handler = _PinnedHTTPSHandler(context=ctx)
    dns_calls = 0

    def _counting_dns(*_args: object, **_kwargs: object) -> list[tuple[Any, ...]]:
        nonlocal dns_calls
        dns_calls += 1
        return _fake_addrinfo("93.184.216.34")

    monkeypatch.setattr(socket, "getaddrinfo", _counting_dns)
    built_conns: list[_PinnedHTTPSConnection] = []

    def _fake_do_open(
        factory: _PinnedConnectionFactory, req: urllib.request.Request, **kwargs: Any
    ) -> Any:
        conn = factory(req.host, timeout=9.0, context=kwargs.get("context"))
        assert isinstance(conn, _PinnedHTTPSConnection)
        built_conns.append(conn)
        fallback = factory(req.host, timeout=None, context=None)
        assert isinstance(fallback, _PinnedHTTPSConnection)
        return _FakeUrlOpenResp(200, {}, b"ok")

    monkeypatch.setattr(handler, "do_open", _fake_do_open)
    req_fresh = urllib.request.Request("https://registry-1.docker.io/v2/")
    handler.https_open(req_fresh)
    assert dns_calls == 1
    assert built_conns[0]._pinned_ip == "93.184.216.34"
    assert built_conns[0].host == "registry-1.docker.io"

    req_pinned = urllib.request.Request("https://cdn.example/blob")
    req_pinned.__dict__["_pinned_ip"] = "1.1.1.1"
    handler.https_open(req_pinned)
    assert dns_calls == 1
    assert built_conns[1]._pinned_ip == "1.1.1.1"

    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_k: _fake_addrinfo("10.0.0.1"))
    with pytest.raises(ValueError, match="Rejected forbidden SSRF IP"):
        handler.https_open(urllib.request.Request("https://rebind.evil.test/v2/"))


def test_h07_redirect_handler_blocks_ssrf_and_enforces_hop_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-07: Redirects to private/IMDS/rebinding targets or >5 hops fail closed."""
    handler = _HttpsOnlyRedirectHandler()
    base_req = urllib.request.Request("https://registry-1.docker.io/v2/demo/blobs/abc")

    for bad_target in (
        "https://127.0.0.1/secret",
        "https://169.254.169.254/latest/meta-data",
        "https://100.64.0.1/internal",
        "https://[::1]/secret",
        "https://user:pass@cdn.example/blob",
    ):
        with pytest.raises(ValueError, match="Rejected"):
            handler.redirect_request(base_req, None, 302, "Found", {}, bad_target)

    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_k: _fake_addrinfo("169.254.169.254"))
    with pytest.raises(ValueError, match="Rejected forbidden SSRF IP"):
        handler.redirect_request(base_req, None, 302, "Found", {}, "https://rebind.evil.test/x")

    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_k: _fake_addrinfo("93.184.216.34"))
    current: urllib.request.Request = base_req
    for hop in range(1, MAX_REDIRECTS + 1):
        target = f"https://cdn.example/{hop}"
        nxt = handler.redirect_request(current, None, 302, "Found", {}, target)
        assert nxt is not None
        assert nxt.__dict__["_redirect_hops"] == hop
        current = nxt
    with pytest.raises(ValueError, match=f"exceeded max {MAX_REDIRECTS} hops"):
        handler.redirect_request(current, None, 302, "Found", {}, "https://cdn.example/too-many")


def test_h07_transport_bounds_response_and_error_body_size(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H-07: Bound response and HTTPError body reads to MAX_RESPONSE_BYTES."""
    assert MAX_REDIRECTS == 5
    assert MAX_RESPONSE_BYTES == 8 * 1024 * 1024

    transport = UrllibHttpsTransport(max_response_bytes=16)
    with pytest.raises(ValueError, match="Rejected forbidden SSRF host"):
        transport.send(HttpRequest("GET", "https://169.254.169.254/latest/meta-data", {}))

    monkeypatch.setattr(
        transport._opener, "open", lambda _r, timeout=0.0: _FakeUrlOpenResp(200, {}, b"x" * 16)
    )
    ok = transport.send(HttpRequest("GET", "https://registry-1.docker.io/v2/", {}))
    assert ok.body == b"x" * 16

    monkeypatch.setattr(
        transport._opener, "open", lambda _r, timeout=0.0: _FakeUrlOpenResp(200, {}, b"x" * 17)
    )
    with pytest.raises(ValueError, match="exceeded maximum allowed size"):
        transport.send(HttpRequest("GET", "https://registry-1.docker.io/v2/", {}))

    def _raise_huge_err(_req: urllib.request.Request, timeout: float = 0.0) -> Any:
        raise urllib.error.HTTPError(
            "https://registry-1.docker.io/v2/",
            500,
            "Err",
            http.client.HTTPMessage(),
            io.BytesIO(b"e" * 17),
        )

    monkeypatch.setattr(transport._opener, "open", _raise_huge_err)
    with pytest.raises(ValueError, match="exceeded maximum allowed size"):
        transport.send(HttpRequest("GET", "https://registry-1.docker.io/v2/", {}))


def test_oci_client_retries_transient_http_statuses(monkeypatch: pytest.MonkeyPatch) -> None:
    """OciRegistryClient retries HTTP 429/502/503/504 with bounded backoff."""
    responses = [
        HttpResponse(status=429, headers={}, body=b""),
        HttpResponse(status=503, headers={}, body=b""),
        HttpResponse(status=200, headers={}, body=b"{}"),
    ]
    sleeps: list[float] = []
    monkeypatch.setattr("fleet_sync.oci_client.time.sleep", sleeps.append)

    class _FlakyTransport:
        def send(self, _req: HttpRequest) -> HttpResponse:
            return responses.pop(0)

    client = OciRegistryClient(transport=_FlakyTransport())
    resp = client._request_with_auth("GET", "https://registry-1.docker.io/v2/", {})
    assert resp.status == 200
    assert sleeps == [0.25, 0.5]
