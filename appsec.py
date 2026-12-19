"""Pure security controls for a synthetic document service."""
from dataclasses import dataclass
from html import escape
from ipaddress import ip_address
from urllib.parse import urljoin, urlsplit

HOST = "api.example.com"
MAX_TEXT = 8192
MAX_URL = 2048


def _identifier(value):
    return type(value) is str and 0 < len(value) <= 128 and bool(value.strip())


def can_read(tenant, subject, record):
    """Trusted tenant/subject, exact matching against a validated record."""
    return (_identifier(tenant) and _identifier(subject) and type(record) is dict
            and _identifier(record.get("tenant")) and _identifier(record.get("owner"))
            and record["tenant"] == tenant and record["owner"] == subject)


def authorize_document(principal, record):
    """Explicit read scope in addition to tenant and owner authorization."""
    if type(principal) is not dict:
        return False
    scopes = principal.get("scopes")
    if type(scopes) not in (list, tuple, set, frozenset):
        return False
    if not all(_identifier(scope) for scope in scopes) or "documents:read" not in scopes:
        return False
    return can_read(principal.get("tenant"), principal.get("subject"), record)


def render_title(title):
    """Render bounded untrusted text in HTML text context only."""
    if type(title) is not str or len(title) > MAX_TEXT:
        raise ValueError("invalid title")
    return "<h1>" + escape(title, quote=True) + "</h1>"


def _safe_url_text(url):
    return (type(url) is str and 0 < len(url) <= MAX_URL
            and all(33 <= ord(c) <= 126 for c in url)
            and "\\" not in url)


def allowed_origin(url):
    """Strict ASCII HTTPS origin allowlist; not a complete SSRF defense."""
    if not _safe_url_text(url):
        return False
    try:
        p = urlsplit(url)
        return (p.scheme == "https" and p.netloc.lower() in (HOST, HOST + ":443")
                and p.hostname == HOST and p.port in (None, 443)
                and p.username is None and p.password is None and not p.fragment)
    except ValueError:
        return False


@dataclass(frozen=True)
class Destination:
    url: str
    server_name: str
    addresses: tuple[str, ...]


def approved_destination(url, resolve):
    """Validate all injected DNS candidates; no socket or network access."""
    if not allowed_origin(url):
        raise ValueError("destination denied")
    addresses = resolve(HOST)
    if type(addresses) not in (list, tuple) or not 1 <= len(addresses) <= 16:
        raise ValueError("invalid address set")
    accepted = set()
    for raw in addresses:
        if type(raw) is not str or "%" in raw:
            raise ValueError("invalid address")
        try:
            address = ip_address(raw)
        except ValueError as exc:
            raise ValueError("invalid address") from exc
        if address.version == 6 and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        if (not address.is_global or address.is_multicast or address.is_reserved
                or address.is_loopback or address.is_link_local
                or address.is_unspecified or address.is_private):
            raise ValueError("nonpublic destination")
        accepted.add(str(address))
    return Destination(url, HOST, tuple(sorted(accepted)))


def approved_redirect(current_url, location, resolve):
    """Repeat origin and DNS policy for each proposed redirect hop."""
    if not allowed_origin(current_url) or not _safe_url_text(location):
        raise ValueError("invalid redirect")
    return approved_destination(urljoin(current_url, location), resolve)
