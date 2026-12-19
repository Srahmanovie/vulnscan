"""Defense-in-depth HTTP target policy for authorized scanner requests."""
import ipaddress
import socket
from urllib.parse import urlsplit
import requests

class TargetPolicyError(ValueError):
    """Raised when a requested URL violates scanner scope or network policy."""

def canonical_origin(url):
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise TargetPolicyError("Malformed target URL") from exc
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise TargetPolicyError("Only absolute HTTP(S) URLs are permitted")
    if parts.username is not None or parts.password is not None:
        raise TargetPolicyError("Credentials embedded in target URLs are forbidden")
    host = parts.hostname.rstrip(".").lower()
    return parts.scheme, host, port or (443 if parts.scheme == "https" else 80)

def resolve_public(host):
    try:
        addresses = {ipaddress.ip_address(host)}
    except ValueError:
        try:
            answers = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise TargetPolicyError("Target DNS resolution failed") from exc
        addresses = {ipaddress.ip_address(item[4][0].split("%", 1)[0]) for item in answers}
    if not addresses or any(not address.is_global for address in addresses):
        raise TargetPolicyError("Target resolves to non-public address space")
    return addresses

class ScopedSession(requests.Session):
    """Session limited to one public origin; automatic redirects are disabled."""
    def __init__(self, target_url):
        super().__init__()
        self.origin = canonical_origin(target_url)
        resolve_public(self.origin[1])
        self.trust_env = False

    def request(self, method, url, **kwargs):
        origin = canonical_origin(url)
        if origin != self.origin:
            raise TargetPolicyError("Cross-origin request blocked by target scope")
        resolve_public(origin[1])
        kwargs["allow_redirects"] = False
        return super().request(method, url, **kwargs)
