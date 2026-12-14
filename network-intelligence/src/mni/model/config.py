"""The root of the typed model: one router, as described by one export."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .entities import (
    AddressListEntry,
    BgpConnection,
    BgpInstance,
    BgpTemplate,
    Bonding,
    Bridge,
    BridgePort,
    BridgeVlan,
    DhcpClient,
    DhcpLease,
    DhcpNetwork,
    DhcpServer,
    FirewallRule,
    Interface,
    InterfaceList,
    InterfaceListMember,
    IpAddress,
    IpPool,
    IpService,
    Route,
    RoutingRule,
    RoutingTable,
    Settings,
    VlanInterface,
    Vrf,
    WireGuardPeer,
)
from .source import Diagnostic, DiagnosticLevel, SourceRef


@dataclass(slots=True)
class ExportMetadata:
    """Facts from the comment header. All None if the header is missing."""

    version: str | None = None
    exported_at: str | None = None
    model: str | None = None
    serial_number: str | None = None
    software_id: str | None = None

    @property
    def major_version(self) -> int | None:
        head = (self.version or "").split(".")[0]
        return int(head) if head.isdecimal() else None

    def at_least(self, major: int, minor: int) -> bool | None:
        """Compare the RouterOS version; None if the export does not say."""
        match = re.match(r"(\d+)\.(\d+)", self.version or "")
        return (int(match[1]), int(match[2])) >= (major, minor) if match else None


@dataclass(frozen=True, slots=True)
class UnresolvedReference:
    """A property naming an interface the export neither declares nor implies."""

    name: str
    used_by: str  # e.g. "/ip address interface"
    origin: SourceRef
    #: The name is an internal ID such as `*1F`: the target was deleted.
    deleted_object: bool = False


@dataclass(slots=True)
class RouterConfig:
    source_name: str = "<text>"
    metadata: ExportMetadata = field(default_factory=ExportMetadata)
    identity: str | None = None
    #: Menus with one unnamed item that change forwarding: /ip settings etc.
    ip_settings: dict[str, str] = field(default_factory=dict)
    ipv6_settings: dict[str, str] = field(default_factory=dict)
    routing_settings: dict[str, str] = field(default_factory=dict)

    services: list[IpService] = field(default_factory=list)
    #: Single-item menus that start a network service: "/ip dns", "/snmp", ...
    settings: dict[str, Settings] = field(default_factory=dict)

    interfaces: list[Interface] = field(default_factory=list)
    bridge_ports: list[BridgePort] = field(default_factory=list)
    bridge_vlans: list[BridgeVlan] = field(default_factory=list)
    interface_lists: list[InterfaceList] = field(default_factory=list)
    interface_list_members: list[InterfaceListMember] = field(default_factory=list)
    wireguard_peers: list[WireGuardPeer] = field(default_factory=list)

    addresses: list[IpAddress] = field(default_factory=list)
    pools: list[IpPool] = field(default_factory=list)
    dhcp_servers: list[DhcpServer] = field(default_factory=list)
    dhcp_networks: list[DhcpNetwork] = field(default_factory=list)
    dhcp_leases: list[DhcpLease] = field(default_factory=list)
    dhcp_clients: list[DhcpClient] = field(default_factory=list)

    routes: list[Route] = field(default_factory=list)
    routing_tables: list[RoutingTable] = field(default_factory=list)
    routing_rules: list[RoutingRule] = field(default_factory=list)
    vrfs: list[Vrf] = field(default_factory=list)
    bgp_instances: list[BgpInstance] = field(default_factory=list)
    bgp_templates: list[BgpTemplate] = field(default_factory=list)
    bgp_connections: list[BgpConnection] = field(default_factory=list)

    firewall_rules: list[FirewallRule] = field(default_factory=list)
    address_lists: list[AddressListEntry] = field(default_factory=list)

    unresolved: list[UnresolvedReference] = field(default_factory=list)
    #: Menus with content that is available only as untyped records.
    unmodelled_menus: list[str] = field(default_factory=list)
    diagnostics: list[Diagnostic] = field(default_factory=list)
    #: Command text per location, with secrets masked. For quoting in reports.
    excerpts: dict[SourceRef, str] = field(default_factory=dict, repr=False, metadata={"json": False})
    #: Identifies exactly which file was analysed.
    sha256: str | None = None

    def interface(self, name: str) -> Interface | None:
        return next((i for i in self.interfaces if i.name == name), None)

    @property
    def bridges(self) -> list[Bridge]:
        return [i for i in self.interfaces if isinstance(i, Bridge)]

    @property
    def vlans(self) -> list[VlanInterface]:
        return [i for i in self.interfaces if isinstance(i, VlanInterface)]

    @property
    def bondings(self) -> list[Bonding]:
        return [i for i in self.interfaces if isinstance(i, Bonding)]

    def rules(self, table: str, chain: str | None = None, family: int = 4) -> list[FirewallRule]:
        """Firewall rules in evaluation order."""
        return [
            r
            for r in self.firewall_rules
            if r.table == table and r.family == family and chain in (None, r.chain)
        ]

    @property
    def is_partial(self) -> bool:
        """True when configuration data is known to have been lost."""
        return any(d.level is DiagnosticLevel.ERROR for d in self.diagnostics)
