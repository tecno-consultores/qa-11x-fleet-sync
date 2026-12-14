# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""HTTPS-only OCI transport, cross-host redirect stripping, and realm SSRF guards."""

from __future__ import annotations

import ipaddress
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Protocol

_BLOCKED_IP_ATTRS = (
    "is_private",
    "is_loopback",
    "is_link_local",
    "is_multicast",
    "is_reserved",
    "is_unspecified",
)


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


def _extract_redirect_url(args: tuple[Any, ...], kwargs: dict[str, Any]) -> str:
    return str(kwargs["newurl"] if "newurl" in kwargs else args[4])


def _url_origin(url: str) -> tuple[str, str, int]:
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    default_port = 443 if scheme == "https" else 80
    return scheme, host, parsed.port or default_port


def _strip_auth_from_dict(hdrs: dict[str, str]) -> None:
    to_remove = [k for k in hdrs if k.lower() == "authorization"]
    for key in to_remove:
        del hdrs[key]


def _strip_auth_headers(request: urllib.request.Request) -> None:
    for attr in ("headers", "unredirected_hdrs"):
        hdrs: dict[str, str] = getattr(request, attr, {})
        _strip_auth_from_dict(hdrs)


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow HTTPS-only redirects and strip Authorization on cross-host hops."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        *args: Any,
        **kwargs: Any,
    ) -> urllib.request.Request | None:
        newurl = _extract_redirect_url(args, kwargs)
        if not newurl.startswith("https://"):
            raise ValueError(f"Blocked non-HTTPS redirect target: {newurl!r}")
        redirected = super().redirect_request(req, *args, **kwargs)
        if redirected is not None and _url_origin(req.full_url) != _url_origin(newurl):
            _strip_auth_headers(redirected)
        return redirected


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


def _unwrap_ip(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _is_non_global_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    target = _unwrap_ip(addr)
    return not target.is_global or any(getattr(target, attr) for attr in _BLOCKED_IP_ATTRS)


def _is_forbidden_realm_host(hostname: str) -> bool:
    clean = hostname.rstrip(".").lower()
    if clean in {"", "localhost"} or clean.endswith(".localhost"):
        return True
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError:
        return False
    return _is_non_global_ip(ip_obj)


def validate_auth_realm_url(realm: str) -> str:
    """Validate that a Bearer auth realm uses HTTPS and a non-private/non-SSRF host."""
    parsed = urllib.parse.urlparse(realm)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Rejected non-HTTPS auth realm: {realm!r}")
    host = parsed.hostname or ""
    if _is_forbidden_realm_host(host):
        raise ValueError(f"Rejected forbidden SSRF auth realm host: {realm!r}")
    return realm
