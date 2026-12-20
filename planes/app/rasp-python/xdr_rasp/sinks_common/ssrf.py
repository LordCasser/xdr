"""Post-DNS SSRF protection (`socket.getaddrinfo` -> real IPv4/IPv6 check before connect).

Defeats DNS Rebinding, IPv4-mapped IPv6 (`::ffff:169.254.169.254`), legacy IP encodings,
and cloud Instance Metadata Service (IMDS) exfiltration.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import urllib.parse
import urllib.request
from typing import Any, Callable, Optional, Sequence

from xdr_rasp.bridge.native import RaspAgent, RaspSecurityBlocked, resolve_agent
from xdr_rasp.bridge.tlv import Verdict, VerdictAction
from xdr_rasp.context.scope import RequestContext, current_request

_ALLOWED_HTTP_SCHEMES = frozenset(("http", "https"))

_DEFAULT_PORTS = {
    "http": 80,
    "https": 443,
    "ftp": 21,
    "ws": 80,
    "wss": 443,
}

ResolverFn = Callable[[str, int, int, int], list[Any]]


def _parse_host_and_port(host_or_url: str, explicit_port: int = 0) -> tuple[str, int]:
    raw = host_or_url.strip()
    if not raw:
        return ("", explicit_port)

    if "://" in raw:
        parsed = urllib.parse.urlsplit(raw)
        host = parsed.hostname or ""
        try:
            port = parsed.port or explicit_port or _DEFAULT_PORTS.get(parsed.scheme.lower(), 80)
        except ValueError:
            port = explicit_port or 80
        return (host, port)

    # Bracketed IPv6: `[::1]:8080` or `[::ffff:169.254.169.254]`
    if raw.startswith("["):
        end = raw.find("]")
        if end != -1:
            host = raw[1:end]
            rest = raw[end + 1 :]
            if rest.startswith(":") and rest[1:].isdigit():
                return (host, int(rest[1:]))
            return (host, explicit_port or 80)

    # Bare IPv6 address (contains >= 2 colons)
    if raw.count(":") >= 2:
        return (raw, explicit_port or 80)

    if ":" in raw:
        host_part, port_part = raw.rsplit(":", 1)
        if port_part.isdigit():
            return (host_part, int(port_part))

    return (raw, explicit_port or 80)


def _is_ip_literal(host: str) -> bool:
    no_zone = host.split("%", 1)[0]
    try:
        ipaddress.ip_address(no_zone)
        return True
    except ValueError:
        return False


def _resolve_host_ips(
    host: str,
    port: int,
    resolver: Optional[ResolverFn] = None,
) -> tuple[list[str], list[Any]]:
    if not host:
        return ([], [])

    if _is_ip_literal(host):
        no_zone = host.split("%", 1)[0]
        ip_obj = ipaddress.ip_address(no_zone)
        af = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
        sockaddr = (host, port, 0, 0) if af == socket.AF_INET6 else (host, port)
        return ([host], [(af, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)])

    lookup = resolver if resolver is not None else socket.getaddrinfo
    try:
        infos = lookup(host, port, 0, socket.SOCK_STREAM)
    except OSError:
        return ([], [])

    ips: list[str] = []
    seen: set[str] = set()
    for info in infos:
        sockaddr = info[4]
        if sockaddr:
            ip_str = str(sockaddr[0])
            if ip_str not in seen:
                seen.add(ip_str)
                ips.append(ip_str)
    return (ips, infos)


def check_ssrf(
    host_or_url: str,
    port: int = 0,
    *,
    resolved_ips: Optional[Sequence[str]] = None,
    resolve_dns: bool = True,
    resolver: Optional[ResolverFn] = None,
    agent: Optional[RaspAgent] = None,
    req: Optional[RequestContext] = None,
) -> Verdict:
    """Resolves DNS (unless `resolved_ips` is provided) and checks real target IPs via Rust engine."""
    active_agent = resolve_agent(agent)
    if active_agent is None:
        return Verdict.allow()

    host, effective_port = _parse_host_and_port(host_or_url, port)
    if resolved_ips is not None:
        ips = [str(ip) for ip in resolved_ips]
    elif resolve_dns:
        ips, _ = _resolve_host_ips(host, effective_port, resolver=resolver)
    else:
        ips = []

    active_req = req if req is not None else current_request()
    return active_agent.eval_ssrf(
        host_or_url,
        ips,
        effective_port,
        req=active_req,
        raise_on_block=True,
    )


def safe_create_connection(
    address: tuple[str, int],
    timeout: Optional[float] = None,
    source_address: Optional[tuple[str, int]] = None,
    *,
    agent: Optional[RaspAgent] = None,
    resolver: Optional[ResolverFn] = None,
) -> socket.socket:
    """Post-DNS SSRF-safe `socket.create_connection` using single-resolution IP pinning.

    Resolves DNS exactly once, validates EVERY resolved IPv4/IPv6 address against the Rust
    SSRF engine, and dials the validated IP directly so a second DNS lookup cannot rebind.
    """
    host, port = address
    active_agent = resolve_agent(agent)
    ips, addrinfos = _resolve_host_ips(host, port, resolver=resolver)

    if active_agent is not None:
        active_agent.eval_ssrf(
            host,
            ips,
            port,
            req=current_request(),
            raise_on_block=True,
        )

    if not addrinfos:
        raise socket.gaierror(f"unable to resolve host: {host!r}")

    last_err: Optional[OSError] = None
    for af, socktype, proto, _, sockaddr in addrinfos:
        sock: Optional[socket.socket] = None
        try:
            sock = socket.socket(af, socktype, proto)
            if timeout is not None:
                sock.settimeout(timeout)
            if source_address is not None:
                sock.bind(source_address)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_err = exc
            if sock is not None:
                sock.close()

    if last_err is not None:
        raise last_err
    raise OSError(f"failed to connect to {host}:{port}")


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(
        self,
        host: str,
        port: Optional[int] = None,
        timeout: Any = socket._GLOBAL_DEFAULT_TIMEOUT,
        source_address: Optional[tuple[str, int]] = None,
        *,
        agent: Optional[RaspAgent] = None,
        resolver: Optional[ResolverFn] = None,
    ) -> None:
        super().__init__(host, port=port, timeout=timeout, source_address=source_address)
        self._xdr_agent = agent
        self._xdr_resolver = resolver

    def connect(self) -> None:
        timeout_val = None if self.timeout is socket._GLOBAL_DEFAULT_TIMEOUT else self.timeout
        self.sock = safe_create_connection(
            (self.host, self.port),
            timeout=timeout_val,
            source_address=self.source_address,
            agent=self._xdr_agent,
            resolver=self._xdr_resolver,
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        host: str,
        port: Optional[int] = None,
        timeout: Any = socket._GLOBAL_DEFAULT_TIMEOUT,
        source_address: Optional[tuple[str, int]] = None,
        context: Optional[ssl.SSLContext] = None,
        *,
        agent: Optional[RaspAgent] = None,
        resolver: Optional[ResolverFn] = None,
    ) -> None:
        super().__init__(
            host,
            port=port,
            timeout=timeout,
            source_address=source_address,
            context=context,
        )
        self._xdr_agent = agent
        self._xdr_resolver = resolver

    def connect(self) -> None:
        timeout_val = None if self.timeout is socket._GLOBAL_DEFAULT_TIMEOUT else self.timeout
        raw_sock = safe_create_connection(
            (self.host, self.port),
            timeout=timeout_val,
            source_address=self.source_address,
            agent=self._xdr_agent,
            resolver=self._xdr_resolver,
        )
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)


def _validate_http_scheme(
    url_str: str,
    *,
    agent: Optional[RaspAgent] = None,
    req: Optional[RequestContext] = None,
) -> None:
    """Enforces that `safe_urlopen` and its redirects only permit `http://` or `https://`."""
    scheme = urllib.parse.urlsplit(url_str.strip()).scheme.lower()
    if scheme in _ALLOWED_HTTP_SCHEMES:
        return

    active_agent = resolve_agent(agent)
    active_req = req if req is not None else current_request()
    summary = f"disallowed URL scheme `{scheme or '<empty>'}` in safe_urlopen"
    if active_agent is not None:
        active_agent.report_vm_detection(
            detector_id="python.ssrf.bad_scheme",
            category="ssrf",
            high_confidence=True,
            summary=summary,
            evidence=url_str[:180],
            req=active_req,
            raise_on_block=True,
        )
    raise RaspSecurityBlocked(
        Verdict(
            action=VerdictAction.BLOCK_REQUEST,
            http_status=403,
            flags=1,
            rule_id="python.ssrf.bad_scheme",
            ioa_id="IOA-APP-SSRF-003",
            detail_code=0,
            class_uid=6002,
        ),
        message=summary,
    )


def safe_urlopen(
    url: str | urllib.request.Request,
    data: Optional[bytes] = None,
    timeout: Any = socket._GLOBAL_DEFAULT_TIMEOUT,
    *,
    agent: Optional[RaspAgent] = None,
    resolver: Optional[ResolverFn] = None,
    context: Optional[ssl.SSLContext] = None,
) -> Any:
    """Protected `urllib.request.urlopen` with HTTP/HTTPS scheme enforcement, post-DNS IP pinning,
    and redirect re-validation."""
    target_url = url.full_url if isinstance(url, urllib.request.Request) else url
    _validate_http_scheme(target_url, agent=agent)
    check_ssrf(target_url, agent=agent, resolver=resolver)

    def _http_factory(host: str, **kwargs: Any) -> _PinnedHTTPConnection:
        return _PinnedHTTPConnection(host, agent=agent, resolver=resolver, **kwargs)

    def _https_factory(host: str, **kwargs: Any) -> _PinnedHTTPSConnection:
        return _PinnedHTTPSConnection(
            host,
            context=context,
            agent=agent,
            resolver=resolver,
            **kwargs,
        )

    class _SafeHTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, req: urllib.request.Request) -> Any:
            return self.do_open(_http_factory, req)

    class _SafeHTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, req: urllib.request.Request) -> Any:
            return self.do_open(_https_factory, req)

    class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
        def http_error_302(
            self,
            req: urllib.request.Request,
            fp: Any,
            code: int,
            msg: str,
            headers: Any,
        ) -> Any:
            if "location" in headers:
                newurl = headers["location"]
            elif "uri" in headers:
                newurl = headers["uri"]
            else:
                return super().http_error_302(req, fp, code, msg, headers)
            resolved_url = urllib.parse.urljoin(req.full_url, newurl.strip())
            _validate_http_scheme(resolved_url, agent=agent)
            return super().http_error_302(req, fp, code, msg, headers)

        http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

        def redirect_request(
            self,
            req: urllib.request.Request,
            fp: Any,
            code: int,
            msg: str,
            headers: Any,
            newurl: str,
        ) -> Optional[urllib.request.Request]:
            _validate_http_scheme(newurl, agent=agent)
            check_ssrf(newurl, agent=agent, resolver=resolver)
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    # Construct an OpenerDirector strictly limited to HTTP/HTTPS handlers so urllib's
    # default FileHandler / FTPHandler / DataHandler are never registered.
    opener = urllib.request.OpenerDirector()
    for handler in (
        urllib.request.UnknownHandler(),
        _SafeHTTPHandler(),
        _SafeHTTPSHandler(),
        urllib.request.HTTPDefaultErrorHandler(),
        _SafeRedirectHandler(),
        urllib.request.HTTPErrorProcessor(),
    ):
        opener.add_handler(handler)
    return opener.open(url, data=data, timeout=timeout)
