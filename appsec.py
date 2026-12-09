"""Pure security controls for a synthetic document service."""
from html import escape
from urllib.parse import urlsplit
def can_read(tenant,subject,record):
    return bool(tenant and subject and record.get("tenant")==tenant and record.get("owner")==subject)
def render_title(title):
    return "<h1>"+escape(title,quote=True)+"</h1>"
def allowed_origin(url):
    try:
        p=urlsplit(url)
        return p.scheme=="https" and p.hostname=="api.example.com" and p.port in (None,443) and p.username is None and p.password is None and not any(ord(c)<33 for c in url)
    except ValueError:
        return False
