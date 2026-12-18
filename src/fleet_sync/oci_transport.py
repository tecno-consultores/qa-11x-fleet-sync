# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""HTTPS-only OCI transport with Pre-DNS anti-SSRF, pinned sockets, and bounded reads."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Protocol

MAX_REDIRECTS = 5
MAX_RESPONSE_BYTES = 8 * 1024 * 1024

_FORBIDDEN_HOSTNAMES = frozenset(
    {"", "localhost", "ip6-localhost", "metadata.google.internal", "metadata.goog"}
)
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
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


def _unwrap_embedded_v4(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> tuple[ipaddress.IPv4Address, ...]:
    if not isinstance(addr, ipaddress.IPv6Address):
        return ()
    teredo = addr.teredo if addr.teredo is not None else ()
    return tuple(filter(None, (addr.ipv4_mapped, addr.sixtofour, *teredo)))


def _is_cgnat_v4(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NET


def _is_single_ip_non_global(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        _is_cgnat_v4(addr)
        or not addr.is_global
        or any(getattr(addr, attr) for attr in _BLOCKED_IP_ATTRS)
    )


def _is_non_global_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return _is_single_ip_non_global(addr) or any(
        _is_single_ip_non_global(v4) for v4 in _unwrap_embedded_v4(addr)
    )


def _is_forbidden_hostname(clean: str) -> bool:
    return clean in _FORBIDDEN_HOSTNAMES or clean.endswith(".localhost")


def _parse_literal_ip(clean: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(clean)
    except ValueError:
        return None


def _validate_resolved_ip(ip_text: str, original_host: str) -> str:
    clean = ip_text.split("%", 1)[0].strip("[]")
    ip_obj = _parse_literal_ip(clean)
    if ip_obj is None or _is_non_global_ip(ip_obj):
        raise ValueError(f"Rejected forbidden SSRF IP {ip_text!r} resolved for {original_host!r}")
    return str(ip_obj)


def _extract_https_port(parsed: urllib.parse.ParseResult, url: str) -> int:
    try:
        raw_port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Rejected invalid port in URL {url!r}: {exc}") from exc
    return raw_port if raw_port is not None else 443


def _check_host_static(hostname: str) -> tuple[str, str | None]:
    clean = hostname.strip("[]").rstrip(".").lower()
    if _is_forbidden_hostname(clean):
        raise ValueError(f"Rejected forbidden SSRF host: {hostname!r}")
    literal = _parse_literal_ip(clean)
    if literal is None:
        return clean, None
    if _is_non_global_ip(literal):
        raise ValueError(f"Rejected forbidden SSRF host: {hostname!r}")
    return clean, str(literal)


def _validate_https_url_static(
    url: str, *, scheme_error: str = "Rejected non-HTTPS URL"
) -> tuple[str, int]:
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme.lower() != "https":
        raise ValueError(f"{scheme_error}: {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Rejected URL with embedded credentials: {url!r}")
    host, _ = _check_host_static(parsed.hostname or "")
    return host, _extract_https_port(parsed, url)


def _lookup_addrinfo_ips(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"DNS resolution failed for {host!r}: {exc}") from exc
    if not infos:
        raise ValueError(f"No DNS records resolved for {host!r}")
    return [str(entry[4][0]) for entry in infos]


def resolve_public_ip(host: str, port: int) -> str:
    """Pre-resolve host via getaddrinfo and verify every returned IP is globally routable."""
    clean, literal_ip = _check_host_static(host)
    if literal_ip is not None:
        return literal_ip
    validated = [_validate_resolved_ip(ip, clean) for ip in _lookup_addrinfo_ips(clean, port)]
    return validated[0]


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


def _attach_redirect_state(
    redirected: urllib.request.Request, pinned_ip: str, hops: int
) -> urllib.request.Request:
    redirected.__dict__["_pinned_ip"] = pinned_ip
    redirected.__dict__["_redirect_hops"] = hops
    return redirected


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Enforce HTTPS-only redirects, pre-DNS SSRF checks, hop limits, and auth stripping."""

    max_redirections = MAX_REDIRECTS

    def redirect_request(
        self,
        req: urllib.request.Request,
        *args: Any,
        **kwargs: Any,
    ) -> urllib.request.Request | None:
        hops = int(req.__dict__.get("_redirect_hops", 0)) + 1
        if hops > MAX_REDIRECTS:
            raise ValueError(f"Blocked redirect: exceeded max {MAX_REDIRECTS} hops")
        newurl = _extract_redirect_url(args, kwargs)
        host, port = _validate_https_url_static(
            newurl, scheme_error="Blocked non-HTTPS redirect target"
        )
        pinned_ip = resolve_public_ip(host, port)
        redirected = super().redirect_request(req, *args, **kwargs)
        if redirected is None:
            return None
        if _url_origin(req.full_url) != _url_origin(newurl):
            _strip_auth_headers(redirected)
        return _attach_redirect_state(redirected, pinned_ip, hops)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinned to a pre-validated IP to prevent DNS rebinding TOCTOU."""

    def __init__(
        self,
        host: str,
        *,
        pinned_ip: str,
        timeout: float = 15.0,
        context: ssl.SSLContext | None = None,
    ) -> None:
        ssl_ctx = context if context is not None else ssl.create_default_context()
        super().__init__(host, timeout=timeout, context=ssl_ctx)
        self._pinned_ip = pinned_ip
        self._ssl_ctx = ssl_ctx

    def connect(self) -> None:
        raw = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._ssl_ctx.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


class _PinnedConnectionFactory:
    """Callable HTTPSConnection factory bound to a pre-validated IP literal."""

    def __init__(self, pinned_ip: str, default_context: ssl.SSLContext) -> None:
        self._pinned_ip = pinned_ip
        self._default_context = default_context

    def __call__(self, host: str, **kwargs: Any) -> http.client.HTTPConnection:
        raw_timeout = kwargs.get("timeout")
        timeout = float(raw_timeout) if isinstance(raw_timeout, int | float) else 15.0
        context = kwargs.get("context")
        ssl_ctx = context if isinstance(context, ssl.SSLContext) else self._default_context
        return _PinnedHTTPSConnection(
            host,
            pinned_ip=self._pinned_ip,
            timeout=timeout,
            context=ssl_ctx,
        )


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """HTTPSHandler that pre-resolves public IPs and pins sockets against DNS rebinding."""

    def __init__(self, context: ssl.SSLContext) -> None:
        super().__init__(context=context)
        self._ssl_ctx = context

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        pinned_ip = req.__dict__.get("_pinned_ip")
        if not isinstance(pinned_ip, str) or not pinned_ip:
            host, port = _validate_https_url_static(req.full_url)
            pinned_ip = resolve_public_ip(host, port)
        factory = _PinnedConnectionFactory(pinned_ip, self._ssl_ctx)
        return self.do_open(factory, req, context=self._ssl_ctx)


def _lower_headers(raw_headers: Any) -> dict[str, str]:
    if not raw_headers:
        return {}
    return {k.lower(): v for k, v in raw_headers.items()}


def _read_bounded_body(reader: Any, max_bytes: int) -> bytes:
    data = bytes(reader.read(max_bytes + 1))
    if len(data) > max_bytes:
        raise ValueError(f"Response body exceeded maximum allowed size ({max_bytes} bytes)")
    return data


class UrllibHttpsTransport:
    """Stdlib HTTPS-only transport with pre-DNS SSRF checks, pinned sockets, and bounded reads."""

    def __init__(self, max_response_bytes: int | None = None) -> None:
        context = ssl.create_default_context()
        self._max_response_bytes = max_response_bytes
        self._opener = urllib.request.OpenerDirector()
        self._opener.add_handler(_PinnedHTTPSHandler(context=context))
        self._opener.add_handler(_HttpsOnlyRedirectHandler())
        self._opener.add_handler(urllib.request.HTTPErrorProcessor())
        self._opener.add_handler(urllib.request.HTTPDefaultErrorHandler())

    def _effective_limit(self) -> int:
        if self._max_response_bytes is None:
            return MAX_RESPONSE_BYTES
        return self._max_response_bytes

    def send(self, req: HttpRequest) -> HttpResponse:
        """Perform an HTTPS request, normalizing HTTPError into HttpResponse."""
        _validate_https_url_static(req.url, scheme_error="Only HTTPS URLs are permitted")
        url_req = urllib.request.Request(req.url, headers=req.headers, method=req.method)
        limit = self._effective_limit()
        try:
            with self._opener.open(url_req, timeout=req.timeout) as resp:
                return HttpResponse(
                    status=int(resp.status),
                    headers=_lower_headers(resp.headers),
                    body=_read_bounded_body(resp, limit),
                )
        except urllib.error.HTTPError as exc:
            return HttpResponse(
                status=int(exc.code),
                headers=_lower_headers(exc.headers),
                body=_read_bounded_body(exc, limit),
            )


def validate_auth_realm_url(realm: str, *, resolve_dns: bool = False) -> str:
    """Validate that a Bearer auth realm uses HTTPS and a globally routable host."""
    host, port = _validate_https_url_static(realm, scheme_error="Rejected non-HTTPS auth realm")
    if resolve_dns:
        resolve_public_ip(host, port)
    return realm
