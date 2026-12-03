"""Node identity derived from the egress address.

    uuid = uuid5(NAMESPACE, "edge|" + public_ip)

Same address -> same UUID, so a client config keeps working across restarts and
container rebuilds. Nothing is stored and nothing is agreed with a panel.
"""

from __future__ import annotations

import ipaddress
import uuid

NAMESPACE = uuid.UUID("6f1d1c4e-9c1a-5a5f-9f0e-71b2f3a44c10")


def normalise(ip: str) -> str:
    value = (ip or "").strip().strip("[]")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return value.lower()


def uuid_for_ip(ip: str) -> str:
    if not (ip or "").strip():
        raise ValueError("an address is required")
    return str(uuid.uuid5(NAMESPACE, "edge|" + normalise(ip)))


def uuid_for_ip_prefix(ip: str, v4_bits: int = 24, v6_bits: int = 64) -> str:
    value = (ip or "").strip().strip("[]")
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return uuid_for_ip(value)
    bits = v4_bits if addr.version == 4 else v6_bits
    return str(uuid.uuid5(NAMESPACE, "edge|" + str(ipaddress.ip_network(f"{addr}/{bits}", strict=False))))
