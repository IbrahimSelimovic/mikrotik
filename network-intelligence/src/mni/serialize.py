"""JSON-friendly output with secrets masked."""

from __future__ import annotations

import ipaddress
from dataclasses import fields, is_dataclass
from enum import Enum
from typing import Any

from .model.values import AddressRange, IntRange
from .topology.model import SegmentKey

MASK = "***"
_SECRET_WORDS = ("password", "secret", "passphrase", "private-key", "preshared-key", "shared-key", "md5-key")
#: Script bodies regularly embed credentials.
_SECRET_NAMES = {"source", "on-event", "on-up", "on-down", "script", "lease-script", "key"}
_IP_TYPES = (
    ipaddress.IPv4Address,
    ipaddress.IPv6Address,
    ipaddress.IPv4Network,
    ipaddress.IPv6Network,
    ipaddress.IPv4Interface,
    ipaddress.IPv6Interface,
)


def is_sensitive(name: str) -> bool:
    leaf = name.rsplit(".", 1)[-1]
    return leaf in _SECRET_NAMES or any(word in leaf for word in _SECRET_WORDS)


def shown_value(name: str, text: str, dynamic: bool = False) -> str:
    """A property value as it would be written in an export, or the mask."""
    if is_sensitive(name):
        return MASK
    text = text.replace("\r", "").replace("\n", " ")
    return f'"{text}"' if not dynamic and (not text or any(c in text for c in ' ;="')) else text


def to_jsonable(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, _IP_TYPES + (AddressRange, IntRange, SegmentKey)):
        return str(value)
    if is_dataclass(value) and not isinstance(value, type):
        return {f.name: to_jsonable(getattr(value, f.name)) for f in fields(value) if f.metadata.get("json", True)}
    if isinstance(value, dict):
        return {str(k): MASK if isinstance(v, str) and is_sensitive(str(k)) else to_jsonable(v) for k, v in value.items()}
    if isinstance(value, frozenset):
        return sorted(value)
    if isinstance(value, (list, tuple)):
        return [to_jsonable(v) for v in value]
    return value
