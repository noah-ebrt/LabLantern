"""Shared low-level utilities with no internal app dependencies.

Centralizes version parsing, atomic file writes, bearer token extraction,
safe JSON decoding, outbound URL/redirect hardening, and pinned HTTPS calls
to break circular imports and remove duplicated helpers across server/app/.
"""
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_VER_NUM = re.compile(r"\d+")
_VER_PART = re.compile(r"\d+|[a-z]+")
_SHA_HEX = re.compile(r"^[0-9a-f]{64}$")


def version_tuple(v: str | None) -> tuple[int, ...]:
    """Extract numeric version tuple (e.g. '0.12.3' -> (0, 12, 3)); empty -> (0,)."""
    nums = [int(x) for x in _VER_NUM.findall(v or "")]
    return tuple(nums) if nums else (0,)


def compare_version_key(v: str | None) -> tuple[tuple[int, int, str], ...]:
    """Natural alphanumeric sort key for package/product version strings ('10.0' > '9.0')."""
    if not v:
        return ()
    parts: list[tuple[int, int, str]] = []
    for tok in _VER_PART.findall(v.lower()):
        if tok.isdigit():
            parts.append((1, int(tok), ""))
        else:
            parts.append((0, 0, tok))
    return tuple(parts)


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Write bytes atomically using a unique temp file in the target directory."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def atomic_write_text(path: Path, text: str) -> None:
    atomic_write_bytes(path, text.encode("utf-8"))


def extract_bearer(authorization: str | None) -> str:
    """Return the bearer token only if the header uses the 'Bearer ' prefix."""
    if not authorization or not authorization.startswith("Bearer "):
        return ""
    return authorization[7:].strip()


def safe_json_loads(raw: str | None, default: Any = None) -> Any:
    if not raw:
        return {} if default is None else default
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return {} if default is None else default


def format_image_ref(image: str, image_id: str, container_name: str = "") -> str:
    """Display reference for a container image, naming the container if untagged (sha256:)."""
    ref = image or ""
    if ref.startswith("sha256:") or not ref:
        short = image_id[7:19] if image_id.startswith("sha256:") else image_id[:12]
        ref = f"{container_name or 'container'} ({short})"
    return ref[:200]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"redirect blocked ({code})", headers, fp)


def no_redirect_urlopen(req, *, timeout: float = 15, context: ssl.SSLContext | None = None):
    """Open an HTTP(S) request without following redirects."""
    handlers: list[Any] = [_NoRedirect()]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    return urllib.request.build_opener(*handlers).open(req, timeout=timeout)


def _ip_is_blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, *, allow_private: bool) -> bool:
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        return True
    if not allow_private and ip.is_private:
        return True
    return False


def validate_outbound_url(url: str, *, allow_http: bool = False, allow_private: bool = False) -> str | None:
    """Return an error string if URL targets loopback/link-local/metadata or disallowed scheme/IP."""
    try:
        u = urlsplit(url.strip())
    except ValueError:
        return "invalid URL"
    schemes = ("https", "http") if allow_http else ("https",)
    if u.scheme not in schemes or not u.hostname:
        return f"URL must start with {'http(s)://' if allow_http else 'https://'}"
    try:
        port = u.port
    except ValueError:
        return "invalid port"
    if port is not None and not (1 <= port <= 65535):
        return "invalid port"
    host = u.hostname.lower().strip(".")
    if host in ("localhost", "ip6-localhost", "ip6-loopback") or host.endswith(".localhost"):
        return "loopback address is not allowed"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    if _ip_is_blocked(ip, allow_private=allow_private):
        return "target IP address is not allowed"
    return None


def unverified_ssl_context() -> ssl.SSLContext:
    """TLS context for self-signed LAN appliances; identity is enforced via SHA-256 cert pinning."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def split_https_url(url: str) -> tuple[str, int, str]:
    """Parse an HTTPS appliance/router URL into (host, port, base_path)."""
    u = urlsplit(url.rstrip("/"))
    if u.scheme != "https" or not u.hostname:
        raise ValueError("URL must start with https://")
    return u.hostname, u.port or 443, u.path.rstrip("/")


def check_tls_pin(sock, expected: str) -> None:
    """Verify the peer certificate SHA-256 matches the pinned fingerprint."""
    der = sock.getpeercert(binary_form=True)
    if not der:
        raise ConnectionError("device presented no TLS certificate")
    got = hashlib.sha256(der).hexdigest()
    if got != expected:
        raise ConnectionError(f"certificate changed (now {got[:16]}…, expected {expected[:16]}…)")


def read_tls_fingerprint(url: str, timeout: float = 15) -> str:
    """Connect over TLS and return the SHA-256 hex fingerprint of the server certificate."""
    host, port, _ = split_https_url(url)
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with unverified_ssl_context().wrap_socket(raw, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        raise ConnectionError("device presented no TLS certificate")
    return hashlib.sha256(der).hexdigest()


def pinned_https_request(
    url: str,
    method: str,
    path: str,
    *,
    fingerprint: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 15,
    max_bytes: int = 8_000_000,
) -> tuple[int, bytes]:
    """Execute one HTTPS request with mandatory SHA-256 certificate pinning and no redirects."""
    host, port, base = split_https_url(url)
    conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=unverified_ssl_context())
    try:
        conn.connect()
        check_tls_pin(conn.sock, fingerprint)
        conn.request(method, base + path, body=body, headers=headers or {})
        res = conn.getresponse()
        raw = res.read(max_bytes)
        return res.status, raw
    finally:
        conn.close()
