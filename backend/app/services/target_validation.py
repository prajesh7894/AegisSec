import ipaddress
import re
from urllib.parse import urlparse


DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)

CLOUD_METADATA_NETWORKS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("0.0.0.0/8"),
)


class TargetValidationError(ValueError):
    pass


def classify_target(target: str) -> str:
    value = target.strip()
    if not value:
        raise TargetValidationError("Target is required.")

    parsed = urlparse(value)
    if parsed.scheme:
        if parsed.scheme in {"http", "https"} and parsed.hostname and DOMAIN_RE.match(parsed.hostname):
            return "url"
        raise TargetValidationError("Target URL must use HTTP or HTTPS and include a valid hostname.")

    host = parsed.hostname if parsed.scheme else value

    try:
        ipaddress.ip_address(host)
        return "ip"
    except ValueError:
        pass

    if DOMAIN_RE.match(host):
        return "domain"

    raise TargetValidationError("Target must be a valid domain, IP address, or HTTP(S) URL.")


def validate_target(target: str) -> None:
    try:
        classify_target(target)
    except TargetValidationError as exc:
        raise ValueError(str(exc)) from exc


def is_restricted_ip(ip_str: str, allow_private: bool = True) -> str | None:
    """Return a rejection reason if an IP is link-local/metadata (or private in prod)."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return None

    for net in CLOUD_METADATA_NETWORKS:
        if addr in net:
            return f"Target IP {ip_str} falls in restricted link-local/metadata range ({net})."

    if not allow_private and (addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_multicast):
        return f"Target IP {ip_str} is a private or loopback address restricted in production mode."

    return None
