"""What the topology consists of.

The topology states facts and marks what it cannot know. It does not judge:
overlaps, unreachable networks and the like become findings in stage 3.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from ..model.entities import IpAddress, Route
from ..model.source import SourceRef
from ..model.values import Gateway, IntRange, IPAddress, IPNetwork


class State(str, Enum):
    """Configured state. Link state is never known from an export."""

    ACTIVE = "active"
    INACTIVE = "inactive"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class Gap:
    """Something the export does not determine. Lowers certainty of findings."""

    subject: str
    message: str
    origin: SourceRef | None = None


# --- Layer 2 ---------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SegmentKey:
    """Identifies a broadcast domain: a bridge or port, and a VLAN on it."""

    base: str
    vlan_id: int | None = None

    def __str__(self) -> str:
        return self.base if self.vlan_id is None else f"{self.base}:{self.vlan_id}"


@dataclass(frozen=True, slots=True)
class SegmentMember:
    interface: str
    tagged: bool
    #: "port", "static" (VLAN table), "pvid" (automatic), "vlan-interface"
    #: (automatic, 7.16+) or "transparent" (bridge without VLAN filtering).
    source: str


@dataclass(frozen=True, slots=True)
class Segment:
    key: SegmentKey
    members: tuple[SegmentMember, ...]
    #: Interfaces through which the router itself takes part at layer 3.
    router_interfaces: tuple[str, ...] = ()

    def ports(self) -> tuple[str, ...]:
        """Members other than the bridge itself."""
        return tuple(m.interface for m in self.members if m.interface != self.key.base or m.source == "port")


@dataclass(frozen=True, slots=True)
class TrunkRange:
    """A VLAN range carried by a bridge with no other use on this router."""

    bridge: str
    vlan_ids: IntRange
    tagged: tuple[str, ...]


# --- Zones -----------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Zone:
    """An interface list with include and exclude applied."""

    name: str
    members: frozenset[str]
    #: False if a referenced list is missing or members only exist at run time.
    complete: bool = True


# --- Layer 3 ---------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ConnectedNetwork:
    prefix: IPNetwork
    address: IpAddress
    #: Where RouterOS really applies it: the bridge or bond for a slave port.
    interface: str | None
    segment: SegmentKey | None
    table: str
    state: State
    reason: str = ""


@dataclass(frozen=True, slots=True)
class DynamicSource:
    """Something that adds addresses or routes at run time."""

    kind: str  # "dhcp-client", "ppp-client", "lte", "pool", "bgp", "ospf", "rip", ...
    table: str = "main"
    family: int = 4
    interface: str | None = None
    adds_address: bool = False
    adds_default_route: bool = False
    adds_any_route: bool = False
    distance: int | None = None


class HopStatus(str, Enum):
    DIRECT = "direct"  # in a connected network, or an interface gateway
    RECURSIVE = "recursive"  # found through another route
    SELF = "self"  # the gateway is this router's own address
    UNREACHABLE = "unreachable"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class NextHop:
    gateway: Gateway
    status: HopStatus
    interface: str | None = None
    reason: str = ""

    @property
    def usable(self) -> bool:
        return self.status in (HopStatus.DIRECT, HopStatus.RECURSIVE)


@dataclass(frozen=True, slots=True)
class ResolvedRoute:
    route: Route
    hops: tuple[NextHop, ...]
    state: State
    reason: str = ""


@dataclass(frozen=True, slots=True)
class Uplink:
    """An interface that a default route leaves through."""

    interface: str
    table: str
    source: str  # "static" or the kind of a DynamicSource
    certain: bool


@dataclass(frozen=True, slots=True)
class LookupResult:
    """Outcome of a longest-prefix match in one table.

    `certain` is False if a run-time route or an undecided entry could win.
    """

    kind: str  # "local", "connected", "route", "blackhole" or "none"
    certain: bool
    network: ConnectedNetwork | None = None
    routes: tuple[ResolvedRoute, ...] = ()  # more than one means ECMP
    reasons: tuple[str, ...] = ()


@dataclass(slots=True)
class Topology:
    segments: dict[SegmentKey, Segment] = field(default_factory=dict)
    trunks: list[TrunkRange] = field(default_factory=list)
    #: Port or bond member -> the bridge or bond it belongs to.
    masters: dict[str, str] = field(default_factory=dict)
    interface_states: dict[str, State] = field(default_factory=dict)
    #: Where each interface attaches. None: the router has no access to a segment.
    attachments: dict[str, SegmentKey | None] = field(default_factory=dict)
    zones: dict[str, Zone] = field(default_factory=dict)
    tables: dict[str, str] = field(default_factory=dict)  # name -> "main", "table" or "vrf"
    interface_tables: dict[str, str] = field(default_factory=dict)  # VRF members only
    networks: list[ConnectedNetwork] = field(default_factory=list)
    dynamic_sources: list[DynamicSource] = field(default_factory=list)
    routes: list[ResolvedRoute] = field(default_factory=list)
    uplinks: list[Uplink] = field(default_factory=list)
    gaps: list[Gap] = field(default_factory=list)

    def master_of(self, interface: str) -> str:
        """The interface that carries layer 3 for this one; itself if not a slave."""
        seen = set()
        while interface in self.masters and interface not in seen:
            seen.add(interface)
            interface = self.masters[interface]
        return interface

    def segment_of(self, interface: str) -> Segment | None:
        key = self.attachments.get(interface)
        return self.segments.get(key) if key else None

    def zones_of(self, interface: str) -> set[str]:
        return {name for name, zone in self.zones.items() if interface in zone.members}

    def table_of(self, interface: str) -> str:
        return self.interface_tables.get(interface, "main")

    def networks_in(self, table: str) -> list[ConnectedNetwork]:
        return [n for n in self.networks if n.table == table]

    def lookup(self, destination: IPAddress, table: str = "main") -> LookupResult:
        """Route lookup in one table. Policy routing is the caller's job."""
        from .layer3 import lookup

        return lookup(self, destination, table)
