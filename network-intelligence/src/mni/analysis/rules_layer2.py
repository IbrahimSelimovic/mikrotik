"""Networks cut off below layer 3, and references that lead nowhere."""

from __future__ import annotations

from ..model.config import RouterConfig
from ..model.entities import Bridge, VlanInterface
from ..model.findings import Severity
from ..topology import State, Topology
from .engine import Issue, rule
from .rules_addressing import is_host, live_networks


@rule("L2-001", "Network has no connection to any port")
def isolated_network(config: RouterConfig, topology: Topology):
    # A host address marks an interface as a loopback, whatever else it carries.
    loopbacks = {n.interface for n in live_networks(topology) if is_host(n.prefix)}
    with_ports = {p.bridge for p in config.bridge_ports}
    for n in live_networks(topology):
        if n.interface in loopbacks:
            continue
        interface = config.interface(n.interface) if n.interface else None
        if n.state is not State.ACTIVE or is_host(n.prefix) or not isinstance(interface, (Bridge, VlanInterface)):
            continue
        segment = topology.segments.get(n.segment) if n.segment else None
        if segment is None and isinstance(interface, Bridge):
            yield Issue(
                f"Network {n.prefix} is cut off by the bridge frame-types",
                Severity.HIGH,
                f"The address is on {interface.name} itself, which is untagged, but the bridge only admits tagged frames.",
                (n.address, interface),
                "Move the address to a VLAN interface, or change frame-types on the bridge.",
            )
        elif segment is None:
            parent = interface.parent
            yield Issue(
                f"Network {n.prefix} is cut off from its bridge",
                Severity.HIGH,
                f"{interface.name} needs {parent} to be a member of its VLAN, but the bridge VLAN settings do not "
                "include it. The router cannot exchange traffic with this network.",
                (n.address, interface),
                f"Add {parent} to the VLAN's tagged members in /interface bridge vlan.",
            )
        elif isinstance(config.interface(segment.key.base), Bridge) and not segment.ports():
            yield Issue(
                f"Network {n.prefix} has no ports",
                Severity.MEDIUM if segment.key.base in with_ports else Severity.LOW,
                f"No enabled port carries the segment of {interface.name}, so no device can be in this network.",
                (n.address, interface),
                "Add the intended ports to the bridge or VLAN, or remove the network.",
                (
                    "The network is not an internal one (loopback, containers).",
                    "No port joins at run time, for example through CAPsMAN or MVRP.",
                ),
            )


@rule("L2-002", "VLAN interface on a slave port")
def vlan_on_slave(config: RouterConfig, topology: Topology):
    for vlan in config.vlans:
        if vlan.parent in topology.masters and topology.interface_states[vlan.name] is not State.INACTIVE:
            master = topology.masters[vlan.parent]
            yield Issue(
                f"VLAN interface {vlan.name} is on slave port {vlan.parent}",
                Severity.MEDIUM,
                f"{vlan.parent} is a member of {master}, which handles its traffic. "
                f"{vlan.name} does not receive it reliably.",
                (vlan,),
                f"Create the VLAN interface on {topology.master_of(vlan.parent)}.",
            )


@rule("L2-003", "Untagged VLAN does not match the port's PVID")
def pvid_mismatch(config: RouterConfig, topology: Topology):
    filtering = {b.name for b in config.bridges if b.vlan_filtering and not b.disabled}
    ports = {(p.bridge, p.interface): p for p in config.bridge_ports if not p.disabled}
    for entry in config.bridge_vlans:
        if entry.disabled or entry.bridge not in filtering:
            continue
        for name in entry.untagged:
            port = ports.get((entry.bridge, name))
            if port and port.frame_types == "admit-only-vlan-tagged" and port.ingress_filtering:
                continue  # untagged frames are refused, so the pvid plays no role
            if port and entry.vlan_ids and not any(port.pvid in r for r in entry.vlan_ids):
                vlans = ",".join(map(str, entry.vlan_ids))
                yield Issue(
                    f"{name} sends VLAN {vlans} untagged but receives into VLAN {port.pvid}",
                    Severity.MEDIUM,
                    f"The VLAN table lists {name} as untagged for VLAN {vlans}, while its pvid puts incoming "
                    f"untagged frames into VLAN {port.pvid}. Traffic works in one direction only.",
                    (entry, port),
                    "Set the port's pvid to the VLAN it should belong to.",
                )


@rule("REF-001", "Reference to an interface that does not exist")
def dangling_reference(config: RouterConfig, topology: Topology):
    by_origin = {}
    for items in (
        config.interfaces, config.bridge_ports, config.bridge_vlans, config.interface_list_members,
        config.wireguard_peers, config.addresses, config.dhcp_servers, config.dhcp_clients, config.vrfs,
        config.routing_rules, config.routes, config.firewall_rules,
    ):  # fmt: skip
        by_origin.update({e.origins[-1]: e for e in items if e.origins})
    for reference in config.unresolved:
        entity = by_origin[reference.origin]
        if entity.disabled:
            continue
        if reference.deleted_object:
            yield Issue(
                f"{reference.used_by} points to a deleted interface",
                Severity.MEDIUM,
                f"RouterOS exported the internal ID {reference.name} because the interface no longer exists. "
                "The setting has no effect.",
                (entity,),
                "Remove the entry or select an existing interface.",
            )
        else:
            yield Issue(
                f"{reference.used_by} names unknown interface {reference.name}",
                Severity.MEDIUM,
                f"{reference.name} is not defined in the export and is not a factory port name.",
                (entity,),
                "Check the name.",
                ("The export covers the whole configuration and the interface is not created at run time.",),
            )
