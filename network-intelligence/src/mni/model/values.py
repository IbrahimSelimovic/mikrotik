"""Typed property values and the functions that decode them.

Decoders raise `ValueError` on bad input; the builder turns that into a diagnostic.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Union

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
IPInterface = Union[ipaddress.IPv4Interface, ipaddress.IPv6Interface]


@dataclass(frozen=True, slots=True)
class IntRange:
    """Inclusive integer range (ports, VLAN IDs, packet sizes)."""

    start: int
    end: int

    def __contains__(self, value: int) -> bool:
        return self.start <= value <= self.end

    def __str__(self) -> str:
        return str(self.start) if self.start == self.end else f"{self.start}-{self.end}"


@dataclass(frozen=True, slots=True)
class AddressRange:
    """Inclusive address range. Also represents a single host or a subnet."""

    start: IPAddress
    end: IPAddress

    def __contains__(self, address: IPAddress) -> bool:
        return address.version == self.start.version and self.start <= address <= self.end

    def contains_range(self, other: "AddressRange") -> bool:
        return other.start in self and other.end in self

    def overlaps(self, other: "AddressRange") -> bool:
        return (
            self.start.version == other.start.version
            and self.start <= other.end
            and other.start <= self.end
        )

    def __str__(self) -> str:
        return str(self.start) if self.start == self.end else f"{self.start}-{self.end}"


MatcherValue = Union[AddressRange, tuple[IntRange, ...], frozenset[str], str, None]


@dataclass(frozen=True, slots=True)
class Matcher:
    """One firewall match condition.

    `value` is None when the text could not be decoded. Such a matcher still
    restricts the rule in an unknown way and must never be treated as "any".
    """

    raw: str
    value: MatcherValue
    negated: bool = False

    @property
    def known(self) -> bool:
        return self.value is not None


@dataclass(frozen=True, slots=True)
class Gateway:
    """A next hop: `10.0.0.1`, `ether1`, `10.0.0.1%ether1` or `10.0.0.1@table`."""

    raw: str
    address: IPAddress | None = None
    interface: str | None = None
    table: str | None = None


_TRUE, _FALSE = {"yes", "true"}, {"no", "false"}


def parse_bool(text: str) -> bool:
    if text in _TRUE:
        return True
    if text in _FALSE:
        return False
    raise ValueError("expected yes or no")


def _number(text: str, low: int, high: int) -> int:
    if not re.fullmatch(r"[0-9]{1,10}", text):
        raise ValueError("expected a number")
    number = int(text)
    if not low <= number <= high:
        raise ValueError(f"must be between {low} and {high}")
    return number


def parse_int(text: str, low: int = 0, high: int = 2**32 - 1) -> int:
    return _number(text, low, high)


def parse_int_ranges(text: str, low: int = 0, high: int = 65535) -> tuple[IntRange, ...]:
    """Decode `80,443,8000-8100`."""
    ranges = []
    for part in text.split(","):
        first, dash, last = part.strip().partition("-")
        start = _number(first, low, high)
        end = _number(last, low, high) if dash else start
        if end < start:
            raise ValueError("range end is below its start")
        ranges.append(IntRange(start, end))
    return tuple(ranges)


def parse_asn(text: str) -> int:
    """Decode plain (`65001`) and dotted (`1.10`) AS numbers."""
    if "." in text:
        high, _, low = text.partition(".")
        return _number(high, 0, 65535) * 65536 + _number(low, 0, 65535)
    return _number(text, 0, 2**32 - 1)


def parse_address(text: str) -> IPAddress:
    return ipaddress.ip_address(text)


def parse_network(text: str) -> IPNetwork:
    """Decode a prefix. A bare address is a host prefix; host bits are masked."""
    return ipaddress.ip_network(text, strict=False)


def parse_interface_address(text: str) -> IPInterface:
    """Decode an address assignment, applying the RouterOS default prefix length.

    Exports write IPv4 /32 without a prefix. For IPv6 the default is /64.
    """
    if "/" not in text and ":" in text:
        text += "/64"
    return ipaddress.ip_interface(text)


def parse_address_range(text: str) -> AddressRange:
    """Decode `10.0.0.1`, `10.0.0.0/24` or `10.0.0.1-10.0.0.9`."""
    if "-" in text:
        first, _, last = text.partition("-")
        start, end = ipaddress.ip_address(first.strip()), ipaddress.ip_address(last.strip())
        if start.version != end.version:
            raise ValueError("range mixes IPv4 and IPv6")
        if end < start:
            raise ValueError("range end is below its start")
        return AddressRange(start, end)
    network = parse_network(text)
    return AddressRange(network.network_address, network.broadcast_address)


def parse_address_ranges(text: str) -> tuple[AddressRange, ...]:
    return tuple(parse_address_range(part.strip()) for part in text.split(","))


def parse_list(text: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in text.split(",") if part.strip())


def parse_gateway(text: str) -> Gateway:
    rest, at, table = text.partition("@")
    head, percent, interface = rest.partition("%")
    try:
        address = ipaddress.ip_address(head)
    except ValueError:
        if percent or not head:
            raise ValueError("gateway address is not valid") from None
        if re.fullmatch(r"[0-9.]+(/[0-9]+)?", head):
            # Digits and dots only: a damaged address, not an interface name.
            raise ValueError("gateway address is not valid") from None
        return Gateway(text, None, head, table if at else None)
    return Gateway(text, address, interface or None, table if at else None)
