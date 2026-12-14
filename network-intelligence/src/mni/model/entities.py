"""Typed configuration entities.

`None` in a field means "not set in the export" or "could not be decoded";
`Entity.complete` tells the two apart. RouterOS defaults are only filled in where
they are certain.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .source import SourceRef
from .values import (
    AddressRange,
    Gateway,
    IntRange,
    IPAddress,
    IPInterface,
    IPNetwork,
    Matcher,
)


@dataclass(slots=True, kw_only=True)
class Entity:
    origins: tuple[SourceRef, ...] = ()
    disabled: bool = False
    comment: str | None = None
    #: False when the source was damaged or a property could not be decoded.
    complete: bool = True
    #: Properties present in the export that this model does not interpret.
    unmodelled: dict[str, str] = field(default_factory=dict)
    #: Remarks RouterOS itself wrote above the item, e.g. "ether2 not ready".
    export_notes: tuple[str, ...] = ()


# --- Layer 2 ---------------------------------------------------------------


@dataclass(slots=True, kw_only=True)
class Interface(Entity):
    name: str
    kind: str  # "ethernet", "bridge", "vlan", "wireguard", "pppoe-client", ...
    default_name: str | None = None
    mtu: int | None = None
    mac_address: str | None = None
    #: The interface this one runs on (VLAN, VRRP, MACVLAN, MACsec, PPPoE client).
    parent: str | None = None
    #: PPP-style clients can install a default route when they connect.
    add_default_route: bool = False
    default_route_distance: int = 1
    #: True when inferred from a reference because exports omit untouched ports.
    implicit: bool = False


@dataclass(slots=True, kw_only=True)
class Bridge(Interface):
    vlan_filtering: bool = False
    pvid: int = 1
    protocol_mode: str = "rstp"
    frame_types: str = "admit-all"
    ingress_filtering: bool = True  # v7 default


@dataclass(slots=True, kw_only=True)
class VlanInterface(Interface):
    vlan_id: int | None = None


@dataclass(slots=True, kw_only=True)
class Bonding(Interface):
    slaves: tuple[str, ...] = ()
    mode: str = "balance-rr"


@dataclass(slots=True, kw_only=True)
class BridgePort(Entity):
    bridge: str | None
    interface: str | None
    pvid: int = 1
    frame_types: str = "admit-all"
    ingress_filtering: bool = True  # v7 default


@dataclass(slots=True, kw_only=True)
class BridgeVlan(Entity):
    bridge: str | None
    vlan_ids: tuple[IntRange, ...] = ()
    tagged: tuple[str, ...] = ()
    untagged: tuple[str, ...] = ()


@dataclass(slots=True, kw_only=True)
class InterfaceList(Entity):
    name: str
    include: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()


@dataclass(slots=True, kw_only=True)
class InterfaceListMember(Entity):
    list: str | None
    interface: str | None


@dataclass(slots=True, kw_only=True)
class WireGuardPeer(Entity):
    interface: str | None
    allowed_addresses: tuple[IPNetwork, ...] = ()
    endpoint_address: str | None = None


# --- Addressing ------------------------------------------------------------


@dataclass(slots=True, kw_only=True)
class IpAddress(Entity):
    address: IPInterface
    interface: str | None
    #: Explicit `network=`; differs from the prefix on point-to-point links.
    network: IPAddress | None = None
    from_pool: str | None = None

    @property
    def connected_network(self) -> IPNetwork:
        """The prefix that becomes a connected route."""
        own = self.address.network
        if (
            self.network is not None
            and own.prefixlen == own.max_prefixlen
            and self.network != self.address.ip
        ):
            return type(own)(self.network)
        return own


@dataclass(slots=True, kw_only=True)
class IpPool(Entity):
    name: str
    ranges: tuple[AddressRange, ...] = ()
    next_pool: str | None = None


@dataclass(slots=True, kw_only=True)
class DhcpServer(Entity):
    name: str | None
    interface: str | None
    address_pool: str | None = None
    relay: IPAddress | None = None


@dataclass(slots=True, kw_only=True)
class DhcpNetwork(Entity):
    address: IPNetwork
    gateways: tuple[IPAddress, ...] = ()
    dns_servers: tuple[IPAddress, ...] = ()


@dataclass(slots=True, kw_only=True)
class DhcpLease(Entity):
    address: IPAddress | None
    mac_address: str | None = None
    server: str | None = None


@dataclass(slots=True, kw_only=True)
class DhcpClient(Entity):
    interface: str | None
    add_default_route: str = "yes"  # yes | no | special-classless
    default_route_distance: int = 1


# --- Routing ---------------------------------------------------------------


@dataclass(slots=True, kw_only=True)
class Route(Entity):
    destination: IPNetwork
    gateways: tuple[Gateway, ...] = ()
    distance: int = 1
    routing_table: str = "main"
    blackhole: bool = False
    check_gateway: str | None = None
    preferred_source: IPAddress | None = None
    scope: int = 30
    target_scope: int = 10


@dataclass(slots=True, kw_only=True)
class RoutingTable(Entity):
    name: str
    fib: bool = False


@dataclass(slots=True, kw_only=True)
class RoutingRule(Entity):
    index: int
    action: str = "lookup"
    table: str | None = None
    source: IPNetwork | None = None
    destination: IPNetwork | None = None
    interface: str | None = None
    routing_mark: str | None = None


@dataclass(slots=True, kw_only=True)
class Vrf(Entity):
    name: str
    interfaces: tuple[str, ...] = ()


@dataclass(slots=True, kw_only=True)
class BgpPeerSettings(Entity):
    """Fields shared by connections and templates. None means "inherit"."""

    name: str | None
    local_as: int | None = None
    router_id: str | None = None
    templates: tuple[str, ...] = ()
    routing_table: str | None = None
    vrf: str | None = None
    input_filter: str | None = None
    output_filter: str | None = None
    output_network: str | None = None
    redistribute: tuple[str, ...] = ()


@dataclass(slots=True, kw_only=True)
class BgpTemplate(BgpPeerSettings):
    pass


@dataclass(slots=True, kw_only=True)
class BgpConnection(BgpPeerSettings):
    instance: str | None = None
    local_address: str | None = None  # an address or an interface name
    local_role: str | None = None
    remote_address: IPNetwork | None = None
    remote_as: int | None = None


@dataclass(slots=True, kw_only=True)
class BgpInstance(Entity):
    """`/routing bgp instance`, present in newer v7 releases."""

    name: str
    local_as: int | None = None
    router_id: str | None = None
    vrf: str | None = None


# --- Services --------------------------------------------------------------


@dataclass(slots=True, kw_only=True)
class IpService(Entity):
    """An item of `/ip service`. Services left at their defaults are not exported."""

    name: str
    port: int | None = None
    allowed: tuple[IPNetwork, ...] = ()


@dataclass(slots=True, kw_only=True)
class Settings(Entity):
    """A menu with a single unnamed item, such as `/ip dns`."""

    values: dict[str, str] = field(default_factory=dict)


# --- Firewall --------------------------------------------------------------


@dataclass(slots=True, kw_only=True)
class FirewallRule(Entity):
    family: int  # 4 or 6
    table: str  # "raw", "mangle", "nat" or "filter"
    index: int  # position within the table, counting disabled rules
    chain: str | None
    action: str = "accept"
    matchers: dict[str, Matcher] = field(default_factory=dict)
    #: Action arguments: to-addresses, to-ports, jump-target, reject-with, ...
    parameters: dict[str, str] = field(default_factory=dict)
    #: False when `move` or `place-before` made the position uncertain.
    order_certain: bool = True

    @property
    def fully_understood(self) -> bool:
        """Whether analysis may draw confirmed conclusions from this rule."""
        return self.complete and not self.unmodelled and all(m.known for m in self.matchers.values())


@dataclass(slots=True, kw_only=True)
class AddressListEntry(Entity):
    family: int
    list: str | None
    address: AddressRange | None  # None for DNS names
    domain: str | None = None
    dynamic_timeout: bool = False
