"""Connected networks, routing tables and next-hop resolution.

Resolution rules follow MikroTik's "IP Routing" and "Policy Routing" pages:

* a gateway is looked up in `main`, also for routes in other tables, unless it is
  written as `address@table`;
* only routes whose scope is at most the route's target-scope may be used. With
  the defaults (connected 10, static 30, target 10) that means connected routes.

The documentation does not say clearly where a gateway without `@table` is
resolved for a VRF. The VRF's own table is tried first; if only `main` would
work, the result is reported as unknown.
"""

from __future__ import annotations

from dataclasses import replace

from ..model.config import RouterConfig
from ..model.entities import Route
from ..model.values import Gateway, IPAddress
from .model import (
    ConnectedNetwork,
    DynamicSource,
    Gap,
    HopStatus,
    LookupResult,
    NextHop,
    ResolvedRoute,
    State,
    Topology,
    Uplink,
)

_CONNECTED_SCOPE = 10
_MAX_ROUNDS = 16  # far deeper than any real chain of recursive routes
_PROTOCOL_MENUS = {"/routing ospf": "ospf", "/routing rip": "rip", "/routing isis": "isis"}


class Layer3:
    def __init__(self, config: RouterConfig, topology: Topology) -> None:
        self.config = config
        self.topology = topology
        #: Route index -> result of the previous round; empty means not usable yet.
        self._previous: dict[int, ResolvedRoute] = {}
        self._lookups: dict[tuple, NextHop] = {}
        self._by_table: dict[str, list[tuple[int, Route]]] = {}

    def build(self) -> None:
        self._tables()
        self._networks()
        self._dynamic_sources()
        self._routes()
        self._uplinks()

    # -- tables and networks ------------------------------------------------

    def _tables(self) -> None:
        t = self.topology
        t.tables["main"] = "main"
        for table in self.config.routing_tables:
            if not table.disabled:
                t.tables.setdefault(table.name, "table")
        for vrf in self.config.vrfs:
            if vrf.disabled:
                continue
            t.tables[vrf.name] = "vrf"
            for name in vrf.interfaces:
                # Entries may be interface lists.
                for member in t.zones[name].members if name in t.zones else (name,):
                    t.interface_tables.setdefault(member, vrf.name)

    def _networks(self) -> None:
        t = self.topology
        for address in self.config.addresses:
            name = t.master_of(address.interface) if address.interface else None
            if name != address.interface:
                t.gaps.append(
                    Gap(
                        str(address.address),
                        f"Address is on {address.interface}, a member of {name}; treated as being on {name}.",
                        address.origins[-1],
                    )
                )
            state, reason = State.ACTIVE, ""
            if address.disabled:
                state, reason = State.INACTIVE, "address is disabled"
            elif not address.complete or name not in t.interface_states:
                state, reason = State.UNKNOWN, "interface is not known"
            elif address.from_pool:
                state, reason = State.UNKNOWN, "prefix is assigned from a pool"
            elif t.interface_states[name] is not State.ACTIVE:
                state, reason = t.interface_states[name], "interface is disabled or undetermined"
            key = t.attachments.get(name) if name else None
            table = t.table_of(name) if name else "main"
            t.networks.append(ConnectedNetwork(address.connected_network, address, name, key, table, state, reason))

    def _dynamic_sources(self) -> None:
        t, c = self.topology, self.config
        add = t.dynamic_sources.append
        for client in c.dhcp_clients:
            if not client.disabled and client.interface:
                name = t.master_of(client.interface)
                default = client.add_default_route != "no"
                distance = client.default_route_distance
                add(DynamicSource("dhcp-client", t.table_of(name), 4, name, True, default, distance=distance))
        for interface in c.interfaces:
            if t.interface_states[interface.name] is State.INACTIVE:
                continue
            table = t.table_of(interface.name)
            if interface.kind.endswith("-client") and not interface.implicit:
                default, distance = interface.add_default_route, interface.default_route_distance
                add(DynamicSource("ppp-client", table, 4, interface.name, True, default, distance=distance))
            elif interface.kind == "lte":
                add(DynamicSource("lte", table, 4, interface.name, True, True))
        for network in t.networks:
            if network.address.from_pool and network.interface and not network.address.disabled:
                add(DynamicSource("pool", network.table, 6, network.interface, True))
        for connection in c.bgp_connections:
            if not connection.disabled:
                table = connection.routing_table or connection.vrf or "main"
                for family in (4, 6):
                    add(DynamicSource("bgp", table, family, adds_default_route=True, adds_any_route=True))
        for prefix, kind in _PROTOCOL_MENUS.items():
            if any(menu.startswith(prefix) for menu in c.unmodelled_menus):
                for family in (4, 6):
                    add(DynamicSource(kind, "main", family, adds_default_route=True, adds_any_route=True))
        # Remote-access users and overlay networks bring addresses we cannot see.
        for menu, kind in (("/ppp secret", "ppp-server"), ("/zerotier", "zerotier")):
            if any(m.startswith(menu) for m in c.unmodelled_menus):
                add(DynamicSource(kind, adds_address=True))
        if "/ipv6 dhcp-client" in c.unmodelled_menus:
            add(DynamicSource("dhcpv6-client", "main", 6, adds_address=True, adds_default_route=True))
        t.dynamic_sources[:] = dict.fromkeys(t.dynamic_sources)

    # -- routes -------------------------------------------------------------

    def _routes(self) -> None:
        """Resolve all routes by repeated rounds.

        Recursive next hops depend on other routes. Starting with "nothing is
        resolved" and repeating until stable handles chains in any order, and a
        route can never justify itself.
        """
        routes = self.config.routes
        for index, route in enumerate(routes):
            if not route.disabled:
                self._by_table.setdefault(route.routing_table, []).append((index, route))
        changed: set[int] = set()
        for _ in range(_MAX_ROUNDS):
            self._lookups.clear()
            current = {i: self._resolve_route(route) for i, route in enumerate(routes)}
            changed = {i for i, item in current.items() if item != self._previous.get(i)}
            self._previous = current
            if not changed:
                break
        for index in range(len(routes)):
            item = self._previous[index]
            if index in changed:
                item = replace(item, state=State.UNKNOWN, reason="next hops depend on each other")
            self.topology.routes.append(item)

    def _resolve_route(self, route: Route) -> ResolvedRoute:
        hops = tuple(self._next_hop(g, route) for g in route.gateways)
        if route.disabled:
            state, reason = State.INACTIVE, "route is disabled"
        elif not route.complete:
            state, reason = State.UNKNOWN, "route could not be read completely"
        elif route.routing_table not in self.topology.tables:
            state, reason = State.INACTIVE, f"routing table '{route.routing_table}' is not defined"
        elif route.blackhole or any(h.usable for h in hops):
            state, reason = State.ACTIVE, ""
        elif any(h.status is HopStatus.UNKNOWN for h in hops):
            state, reason = State.UNKNOWN, "next hop cannot be determined"
        else:
            state, reason = State.INACTIVE, "no usable next hop"
        return ResolvedRoute(route, hops, state, reason)

    def _next_hop(self, gateway: Gateway, route: Route) -> NextHop:
        t = self.topology
        if gateway.interface:
            if gateway.interface in t.tables:  # a VRF's own interface
                return NextHop(gateway, HopStatus.DIRECT, gateway.interface)
            state = t.interface_states.get(gateway.interface, State.UNKNOWN)
            status = {State.ACTIVE: HopStatus.DIRECT, State.INACTIVE: HopStatus.UNREACHABLE}.get(state, HopStatus.UNKNOWN)
            reason = {State.INACTIVE: "interface is disabled", State.UNKNOWN: "interface is not known"}.get(state, "")
            return NextHop(gateway, status, t.master_of(gateway.interface), reason)
        assert gateway.address is not None
        if gateway.address.version == 6 and gateway.address.is_link_local:
            return NextHop(gateway, HopStatus.UNREACHABLE, None, "link-local gateway without an interface")

        own_vrf = t.tables.get(route.routing_table) == "vrf"
        table = gateway.table or (route.routing_table if own_vrf else "main")
        hop = self._resolve(gateway, table, route.target_scope)
        if own_vrf and not gateway.table and hop.status is HopStatus.UNREACHABLE:
            if self._resolve(gateway, "main", route.target_scope).usable:
                return NextHop(gateway, HopStatus.UNKNOWN, None, "only reachable in table main; '@main' is not given")
        return hop

    def _resolve(self, gateway: Gateway, table: str, target_scope: int) -> NextHop:
        key = (gateway, table, target_scope)
        if key not in self._lookups:
            self._lookups[key] = self._look_up_gateway(gateway, table, target_scope)
        return self._lookups[key]

    def _look_up_gateway(self, gateway: Gateway, table: str, target_scope: int) -> NextHop:
        t, address = self.topology, gateway.address
        if table not in t.tables:
            return NextHop(gateway, HopStatus.UNREACHABLE, None, f"routing table '{table}' is not defined")
        networks = [n for n in t.networks_in(table) if n.state is not State.INACTIVE]
        if any(n.address.address.ip == address and n.state is State.ACTIVE for n in networks):
            return NextHop(gateway, HopStatus.SELF, None, "gateway is an address of this router")

        # (prefix length, preference, item): longest first, connected before static.
        matches: list[tuple[int, int, ConnectedNetwork | ResolvedRoute]] = []
        if target_scope >= _CONNECTED_SCOPE:
            for network in networks:
                if _contains(network.prefix, address):
                    matches.append((network.prefix.prefixlen, 2 if network.state is State.ACTIVE else 1, network))
        for index, route in self._by_table.get(table, ()):
            item = self._previous.get(index)
            if route.scope <= target_scope and item and item.state is not State.INACTIVE:
                if _contains(route.destination, address):
                    matches.append((route.destination.prefixlen, -route.distance, item))
        if matches:
            match = max(matches, key=lambda m: m[:2])[2]
            if isinstance(match, ConnectedNetwork):
                if match.state is State.ACTIVE:
                    return NextHop(gateway, HopStatus.DIRECT, match.interface)
                return NextHop(gateway, HopStatus.UNKNOWN, match.interface, match.reason)
            destination = match.route.destination
            if match.state is State.UNKNOWN:
                return NextHop(gateway, HopStatus.UNKNOWN, None, f"depends on the route to {destination}")
            if match.route.blackhole:
                return NextHop(gateway, HopStatus.UNREACHABLE, None, f"inside blackhole {destination}")
            interface = next(h.interface for h in match.hops if h.usable)
            return NextHop(gateway, HopStatus.RECURSIVE, interface, f"via {destination}")

        for source in t.dynamic_sources:
            learned = source.adds_address or (source.adds_any_route and target_scope > _CONNECTED_SCOPE)
            if learned and source.table == table and source.family == address.version:
                return NextHop(gateway, HopStatus.UNKNOWN, None, f"may be reachable through a {source.kind} at run time")
        return NextHop(gateway, HopStatus.UNREACHABLE, None, f"not in any connected network of table {table}")

    def _uplinks(self) -> None:
        found: dict[tuple[str, str], Uplink] = {}
        for item in self.topology.routes:
            if item.route.destination.prefixlen or item.state is State.INACTIVE:
                continue
            for hop in item.hops:
                if hop.interface and hop.status in (HopStatus.DIRECT, HopStatus.RECURSIVE, HopStatus.UNKNOWN):
                    key = (hop.interface, item.route.routing_table)
                    if key not in found or (hop.usable and not found[key].certain):
                        found[key] = Uplink(*key, "static", hop.usable)
        for source in self.topology.dynamic_sources:
            if source.interface and source.adds_default_route:
                key = (source.interface, source.table)
                found.setdefault(key, Uplink(*key, source.kind, False))
        self.topology.uplinks = list(found.values())


def _contains(prefix, address: IPAddress) -> bool:
    return prefix.version == address.version and address in prefix


def lookup(topology: Topology, destination: IPAddress, table: str) -> LookupResult:
    """Longest prefix first, then lowest distance. Connected routes have distance 0."""
    networks = [n for n in topology.networks_in(table) if n.state is not State.INACTIVE]
    for network in networks:
        if network.address.address.ip == destination and not network.address.from_pool:
            return LookupResult("local", network.state is State.ACTIVE, network)

    candidates: list[tuple[tuple[int, int], ConnectedNetwork | ResolvedRoute]] = [
        ((-n.prefix.prefixlen, 0), n) for n in networks if _contains(n.prefix, destination)
    ]
    for item in topology.routes:
        route = item.route
        if route.routing_table == table and item.state is not State.INACTIVE and _contains(route.destination, destination):
            candidates.append(((-route.destination.prefixlen, route.distance), item))

    active = [c for c in candidates if c[1].state is State.ACTIVE]
    best = min((rank for rank, _ in active), default=None)
    reasons = [
        "an entry whose state is unknown could be preferred"
        for rank, item in candidates
        if item.state is State.UNKNOWN and (best is None or rank <= best)
    ]
    for source in topology.dynamic_sources:
        if source.table != table or source.family != destination.version:
            continue
        # A run-time default route or interface subnet matters only when nothing
        # more specific is configured; a routing protocol can add any prefix.
        if source.adds_any_route or ((source.adds_address or source.adds_default_route) and (best is None or best[0] == 0)):
            reasons.append(f"{source.kind} may add a better route")
    reasons = list(dict.fromkeys(reasons))
    if best is None:
        return LookupResult("none", not reasons, reasons=tuple(reasons))

    winners = [item for rank, item in active if rank == best]
    for winner in winners:
        if isinstance(winner, ConnectedNetwork):
            return LookupResult("connected", not reasons, winner, reasons=tuple(reasons))
    kind = "blackhole" if all(w.route.blackhole for w in winners) else "route"
    return LookupResult(kind, not reasons, routes=tuple(winners), reasons=tuple(reasons))
