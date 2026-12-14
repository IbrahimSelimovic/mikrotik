"""Unreachable destinations and routing inconsistencies."""

from __future__ import annotations

import ipaddress
from collections import defaultdict

from ..model.config import RouterConfig
from ..model.entities import BgpConnection
from ..model.findings import Severity
from ..topology import HopStatus, State, Topology
from .engine import Issue, rule
from .rules_addressing import is_host, live_networks


def _name(route) -> str:
    table = "" if route.routing_table == "main" else f" in table {route.routing_table}"
    return f"{'Default route' if not route.destination.prefixlen else f'Route to {route.destination}'}{table}"


@rule("ROUTE-001", "Route with an unreachable gateway")
def unreachable_gateway(config: RouterConfig, topology: Topology):
    for item in topology.routes:
        route = item.route
        if route.disabled or route.blackhole or route.routing_table not in topology.tables:
            continue
        dead = [h for h in item.hops if h.status is HopStatus.UNREACHABLE]
        if not dead:
            continue
        reasons = "; ".join(f"{h.gateway.raw}: {h.reason}" for h in dead)
        if len(dead) == len(item.hops):
            yield Issue(
                f"{_name(route)} has no reachable gateway",
                Severity.HIGH,
                f"The route stays inactive ({reasons}).",
                (route,),
                "Correct the gateway, or add the network it belongs to.",
            )
        else:
            yield Issue(
                f"{_name(route)} has a dead gateway",
                Severity.MEDIUM,
                f"Only part of its {len(item.hops)} gateways can be used ({reasons}).",
                (route,),
                "Correct or remove the unreachable gateway.",
            )


@rule("ROUTE-002", "Route points back to the router itself")
def own_gateway(config: RouterConfig, topology: Topology):
    for item in topology.routes:
        own = [h for h in item.hops if h.status is HopStatus.SELF]
        if own and not item.route.disabled:
            yield Issue(
                f"{_name(item.route)} uses the router's own address as gateway",
                Severity.HIGH,
                f"{own[0].gateway.raw} is configured on this router, so it cannot be a next hop.",
                (item.route,),
                "Use the address of the neighbouring router.",
            )


@rule("ROUTE-003", "Use of an undefined routing table")
def undefined_table(config: RouterConfig, topology: Topology):
    def issue(entity, what: str, table: str) -> Issue:
        return Issue(
            f"{what} uses undefined routing table {table}",
            Severity.MEDIUM,
            f"Table {table} is not declared or is disabled in /routing table, so this has no effect.",
            (entity,),
            "Add the table to /routing table, or correct the name.",
        )

    for route in config.routes:
        if not route.disabled and route.routing_table not in topology.tables and route.routing_table != "unknown":
            yield issue(route, _name(route).split(" in table")[0], route.routing_table)
    for item in config.routing_rules:
        if not item.disabled and item.table and item.table not in topology.tables:
            yield issue(item, f"Routing rule {item.index}", item.table)
    for item in config.rules("mangle") + config.rules("mangle", family=6):
        mark = item.parameters.get("new-routing-mark")
        if not item.disabled and item.action == "mark-routing" and mark and mark not in topology.tables and "$" not in mark:
            yield issue(item, f"Mangle rule {item.index}", mark)


@rule("ROUTE-004", "Policy routing into a table without routes")
def empty_table(config: RouterConfig, topology: Topology):
    usable = {r.route.routing_table for r in topology.routes if r.state is not State.INACTIVE}
    usable |= {n.table for n in live_networks(topology)} | {s.table for s in topology.dynamic_sources}
    for item in config.routing_rules:
        if item.disabled or item.table not in topology.tables or item.table in usable:
            continue
        only = item.action == "lookup-only-in-table"
        if not only and item.action != "lookup":
            continue
        effect = "Matching traffic is dropped." if only else "Matching traffic falls back to the main table."
        yield Issue(
            f"Routing rule {item.index} uses table {item.table}, which has no usable route",
            Severity.HIGH if only else Severity.MEDIUM,
            f"No active route exists in {item.table}. {effect}",
            (item,),
            "Add a working route to the table or remove the rule.",
        )


@rule("ROUTE-005", "Redundant or competing routes")
def competing_routes(config: RouterConfig, topology: Topology):
    groups = defaultdict(list)
    for item in topology.routes:
        if item.state is not State.INACTIVE:
            groups[item.route.routing_table, item.route.destination, item.route.distance].append(item.route)
    for routes in groups.values():
        gateways = [(tuple(g.raw for g in r.gateways), r.blackhole) for r in routes]
        if len(routes) < 2:
            continue
        if len(set(gateways)) < len(gateways):
            yield Issue(
                f"{_name(routes[0])} is configured more than once",
                Severity.LOW,
                "Several entries have the same destination, distance and gateway.",
                tuple(routes),
                "Remove the duplicates.",
            )
        else:
            yield Issue(
                f"{_name(routes[0])} has {len(routes)} entries with equal distance",
                Severity.LOW,
                "RouterOS v7 combines them and balances traffic over all gateways.",
                tuple(routes),
                "Use different distances if one path is meant as a backup.",
                ("Load balancing is not intended.",),
            )
    connected = {(n.table, n.prefix): n for n in live_networks(topology) if n.state is State.ACTIVE}
    for item in topology.routes:
        n = connected.get((item.route.routing_table, item.route.destination))
        if n and item.state is State.ACTIVE and item.route.distance > 0 and not item.route.blackhole:
            yield Issue(
                f"{_name(item.route)} is never used",
                Severity.LOW,
                f"{n.prefix} is directly connected on {n.interface}, and connected routes are preferred.",
                (item.route, n.address),
                "Remove the route, or check whether the address is correct.",
                ("The route is not a deliberate backup for when the interface is down.",),
            )


@rule("ROUTE-006", "Missing or fragile default route")
def default_route(config: RouterConfig, topology: Topology):
    defaults = [r.route for r in topology.routes if r.route.destination == ipaddress.ip_network("0.0.0.0/0")]
    defaults = [r for r in defaults if not r.disabled]
    runtime = any(s.adds_default_route and s.family == 4 for s in topology.dynamic_sources)
    addresses = [n.address for n in live_networks(topology) if n.prefix.version == 4]
    if not defaults and not runtime and addresses:
        yield Issue(
            "No IPv4 default route",
            Severity.LOW,
            "Nothing in the export provides a default route, so only listed destinations are reachable.",
            tuple(addresses),
            "Add a default route if the router should reach other networks.",
            ("The router is not meant to be isolated.",),
        )
    by_table = defaultdict(list)
    for route in defaults:
        by_table[route.routing_table].append(route)
    for routes in by_table.values():
        routes.sort(key=lambda r: r.distance)
        first = [r for r in routes if r.distance == routes[0].distance]
        unchecked = [r for r in first if r.check_gateway in (None, "none") and any(g.address for g in r.gateways)]
        if len(routes) > len(first) and unchecked:
            yield Issue(
                f"{_name(routes[0])} does not detect a failed provider",
                Severity.LOW,
                "A backup with a higher distance exists, but the primary has no check-gateway. "
                "It stays active while the local port is up, even if the provider is unreachable.",
                (*unchecked, *(r for r in routes if r not in first)),
                "Set check-gateway=ping on the primary, or monitor a remote host with a recursive route.",
                ("Failure is not detected some other way, such as a script or Netwatch.",),
            )


@rule("WG-001", "Route into WireGuard without a matching peer")
def wireguard_route(config: RouterConfig, topology: Topology):
    tunnels = {i.name for i in config.interfaces if i.kind == "wireguard"}
    for item in topology.routes:
        if item.state is not State.ACTIVE:
            continue
        destination = item.route.destination
        for name in {h.interface for h in item.hops if h.usable and h.interface in tunnels}:
            peers = [p for p in config.wireguard_peers if p.interface == name and not p.disabled]
            allowed = [a for p in peers for a in p.allowed_addresses if a.version == destination.version]
            if any(destination.subnet_of(a) for a in ipaddress.collapse_addresses(allowed)):
                continue
            some = any(destination.overlaps(a) for a in allowed)
            yield Issue(
                f"{_name(item.route)} is not {'fully ' if some else ''}allowed by any peer of {name}",
                Severity.MEDIUM if some else Severity.HIGH,
                f"WireGuard drops packets whose destination is in no peer's allowed-address; "
                f"{destination} is {'only partly covered' if some else 'not covered'}.",
                (item.route, *peers),
                "Add the destination to allowed-address of the right peer.",
            )


# --- BGP -------------------------------------------------------------------


def _local_as(config: RouterConfig, connection: BgpConnection) -> int | None:
    if connection.local_as is not None:
        return connection.local_as
    for item in config.bgp_templates:
        if item.name in connection.templates and item.local_as is not None:
            return item.local_as
    return next((i.local_as for i in config.bgp_instances if i.name == connection.instance), None)


@rule("BGP-001", "BGP role contradicts the AS numbers")
def role_mismatch(config: RouterConfig, topology: Topology):
    for c in config.bgp_connections:
        local = _local_as(config, c)
        if c.disabled or local is None or c.remote_as is None or not c.local_role:
            continue
        internal = c.local_role.startswith("ibgp")
        if not internal and not c.local_role.startswith("ebgp"):
            continue
        if internal != (local == c.remote_as):
            yield Issue(
                f"BGP connection {c.name} has the wrong role",
                Severity.HIGH,
                f"The role is {c.local_role}, but the local AS is {local} and the remote AS is {c.remote_as}.",
                (c,),
                "Use an ibgp role for the same AS and an ebgp role for different ones.",
            )


@rule("BGP-002", "External BGP peer is not directly connected")
def peer_not_connected(config: RouterConfig, topology: Topology):
    for c in config.bgp_connections:
        peer = c.remote_address
        if c.disabled or peer is None or not is_host(peer) or not (c.local_role or "").startswith("ebgp"):
            continue
        if c.unmodelled.get("multihop") == "yes" or peer.network_address.is_link_local:
            continue
        table = c.vrf or "main"
        if any(
            n.prefix.version == peer.version and peer.network_address in n.prefix and n.table == table
            for n in live_networks(topology)
        ):
            continue
        assumptions = ["Multihop is not enabled through a template."] if c.templates else []
        if any(s.adds_address and s.table == table for s in topology.dynamic_sources):
            assumptions.append("The peer's network is not assigned at run time.")
        yield Issue(
            f"BGP peer {peer.network_address} is not in a connected network",
            Severity.HIGH,
            f"Connection {c.name} is external and not multihop, so the peer must be directly connected.",
            (c,),
            "Correct the peer address, add the link network, or enable multihop.",
            tuple(assumptions),
        )


@rule("BGP-003", "BGP connection uses an undefined template or instance")
def undefined_template(config: RouterConfig, topology: Topology):
    templates = {t.name for t in config.bgp_templates} | {"default"}
    instances = {i.name for i in config.bgp_instances} | {"default"}
    for c in config.bgp_connections:
        if c.disabled:
            continue
        missing = [f"template {t}" for t in c.templates if t not in templates]
        if c.instance and c.instance not in instances:
            missing.append(f"instance {c.instance}")
        if missing:
            yield Issue(
                f"BGP connection {c.name} refers to missing {' and '.join(missing)}",
                Severity.MEDIUM,
                "Settings it should inherit, such as the AS number or filters, are not applied.",
                (c,),
                "Create the missing item or correct the name.",
            )
