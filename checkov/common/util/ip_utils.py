from __future__ import annotations

from ipaddress import ip_network
from typing import Any


def is_unrestricted_cidr(cidr: Any) -> bool | None:
    """Whether the CIDR covers every address, e.g. 0.0.0.0/0 or ::/0; None if it is not a valid CIDR."""
    if not isinstance(cidr, str):
        return None
    try:
        return ip_network(cidr, strict=False).prefixlen == 0
    except ValueError:
        return None
