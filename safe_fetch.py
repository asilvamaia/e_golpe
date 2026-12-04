"""Bounded, proxy-free transport for untrusted public URLs."""
from contextlib import closing
from http.client import HTTPConnection, HTTPSConnection, HTTPException
import ipaddress
import os
import socket
import ssl
import time
from threading import BoundedSemaphore
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

_REDIRECT = {301, 302, 303, 307, 308}
_SLOTS = BoundedSemaphore(4)
_TLS_CONTEXT = ssl.create_default_context()

class PublicFetchError(ValueError):
    pass

def remote_fetch_enabled():
    setting = os.getenv("ENABLE_PUBLIC_FETCH")
    if setting is not None:
        return setting.strip().lower() in {"true", "1", "yes"}
    return os.getenv("APP_ENV", "production").strip().lower() in {"development", "test"}


def parse_public_url(url):
    if not isinstance(url, str) or not 1 <= len(url) <= 8192 or any(ord(c) < 33 or ord(c) == 127 for c in url):
        raise PublicFetchError("Endereço inválido.")
    try:
        parts = urlsplit(url)
        if parts.scheme not in ('http', 'https') or not parts.hostname or parts.username is not None or parts.password is not None or '\\' in parts.netloc:
            raise PublicFetchError("Informe um endereço HTTP ou HTTPS válido, sem credenciais.")
        port = 443 if parts.scheme == 'https' else 80
        if parts.port not in (None, port):
            raise PublicFetchError("Porta não permitida.")
        host = parts.hostname.encode('idna').decode('ascii').rstrip('.').lower()
        if not host or '%' in host:
            raise PublicFetchError("Endereço inválido.")
        return parts, host, port
    except (ValueError, UnicodeError) as exc:
        if isinstance(exc, PublicFetchError):
            raise
        raise PublicFetchError("Endereço inválido.") from exc

def resolve_public(host, port):
    records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not records:
        raise PublicFetchError("Destino não encontrado.")
    approved = []
    for family, socktype, proto, _, sockaddr in records:
        ip = ipaddress.ip_address(sockaddr[0])
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local:
            raise PublicFetchError("O destino não é público.")
        approved.append((family, socktype, proto, sockaddr))
    return approved

def _connect(addresses, deadline, cap):
    # Connect to the already-checked sockaddr directly: no second DNS lookup.
    for family, socktype, proto, address in addresses:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock = socket.socket(family, socktype, proto)
        try:
            sock.settimeout(min(cap, remaining))
            sock.connect(address)
            return sock
        except OSError:
            sock.close()
    raise PublicFetchError("Destino indisponível.")

def verified_certificate(host, deadline_seconds=4):
    if not remote_fetch_enabled():
        raise PublicFetchError("Coleta externa desabilitada neste ambiente.")
    deadline = time.monotonic() + deadline_seconds
    if not _SLOTS.acquire(timeout=0.25):
        raise PublicFetchError("Limite de consultas externas atingido.")
    try:
        addresses = resolve_public(host, 443)
        with _connect(addresses, deadline, deadline_seconds) as sock:
            with _TLS_CONTEXT.wrap_socket(sock, server_hostname=host) as secured:
                return secured.getpeercert()
    finally:
        _SLOTS.release()

def fetch_public(url, *, method='GET', max_bytes=1024 * 1024, max_redirects=4, timeout=12, allowed_types=None):
    if not remote_fetch_enabled():
        raise PublicFetchError("Coleta externa desabilitada neste ambiente.")
    if method not in ('GET', 'HEAD'):
        raise ValueError("Método não permitido.")
    if not _SLOTS.acquire(timeout=0.25):
        raise PublicFetchError("Limite de consultas externas atingido.")
    try:
        deadline = time.monotonic() + timeout
        current = url
        for _ in range(max_redirects + 1):
            parts, host, port = parse_public_url(current)
            addresses = resolve_public(host, port)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise PublicFetchError("Tempo limite da consulta atingido.")
            if parts.scheme == 'https':
                conn = HTTPSConnection(host, port, timeout=min(5,remaining), context=_TLS_CONTEXT)
            else:
                conn = HTTPConnection(host, port, timeout=min(5,remaining))
            conn._create_connection = lambda *_args, **_kwargs: _connect(addresses, deadline, 5)
            path = quote(parts.path or '/', safe="/%:@!$&'()*+,;=-._~")
            query = quote(parts.query, safe="/%?:@!$&'()*+,;=-._~[]")
            request_target = urlunsplit(('', '', path, query, ''))
            with closing(conn):
                conn.request(method, request_target, headers={'User-Agent':'EGolpe/2', 'Accept-Encoding':'identity','Connection':'close'})
                with closing(conn.getresponse()) as res:
                    if res.status in _REDIRECT:
                        location = res.getheader('Location')
                        if not location:
                            raise PublicFetchError("Redirecionamento sem destino.")
                        current = urljoin(current, location)
                        continue
                    if method == 'HEAD':
                        return b'', '', current
                    if not 200 <= res.status < 300:
                        raise PublicFetchError("O destino não retornou conteúdo.")
                    mime = (res.getheader('Content-Type') or '').split(';',1)[0].strip().lower()
                    if allowed_types and mime not in allowed_types:
                        raise PublicFetchError("Formato remoto não permitido.")
                    if (res.getheader('Content-Encoding') or 'identity').lower() != 'identity':
                        raise PublicFetchError("Codificação remota não permitida.")
                    length = res.getheader('Content-Length')
                    if length is not None and (not length.isascii() or not length.isdecimal() or len(length) > 12 or int(length) > max_bytes):
                        raise PublicFetchError("Conteúdo remoto excede o limite.")
                    body = bytearray()
                    while len(body) <= max_bytes:
                        if time.monotonic() >= deadline:
                            raise PublicFetchError("Tempo limite da consulta atingido.")
                        chunk = res.read1(min(64 * 1024, max_bytes + 1 - len(body)))
                        if not chunk:
                            return bytes(body), mime, current
                        body.extend(chunk)
                    raise PublicFetchError("Conteúdo remoto excede o limite.")
        raise PublicFetchError("Limite de redirecionamentos atingido.")
    except (OSError, HTTPException, UnicodeError) as exc:
        raise PublicFetchError("Não foi possível consultar o destino público.") from exc
    finally:
        _SLOTS.release()
