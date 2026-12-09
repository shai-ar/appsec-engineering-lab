"""Defensive application-security primitives; local reference only."""
import html
import re
from urllib.parse import urlsplit
from dataclasses import dataclass

@dataclass(frozen=True)
class Principal:
    tenant: str
    subject: str
    scopes: frozenset

def authorize_object(principal, record, scope):
    """Deny by default; principal must come from verified authentication."""
    return bool(principal.tenant and principal.subject and
                scope in principal.scopes and
                record.get("tenant") == principal.tenant and
                record.get("owner") == principal.subject)

def render_text(value):
    """HTML text context only; not JavaScript, CSS or URL contexts."""
    return html.escape(value, quote=True)

def allowed_destination(url, hosts):
    """Exact HTTPS hostname allowlist; not a complete SSRF defense."""
    try:
        p = urlsplit(url)
        return (p.scheme == "https" and p.hostname in hosts and
                p.username is None and p.password is None and
                p.port in (None, 443) and not any(ord(c)<33 for c in url))
    except ValueError:
        return False

def redact(text):
    """Illustrative redaction, not comprehensive DLP."""
    return re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._~+/-]+=*",r"\1[REDACTED]",text)
