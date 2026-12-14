"""DHCP settings that contradict the addressing plan."""

from __future__ import annotations

from collections import defaultdict

from ..model.config import RouterConfig
from ..model.entities import DhcpServer, IpPool
from ..model.findings import Severity
from ..topology import State, Topology
from .engine import Issue, rule
from .rules_addressing import is_host, live_networks, undecided


def _active_servers(config: RouterConfig, topology: Topology) -> list[DhcpServer]:
    return [
        s
        for s in config.dhcp_servers
        if not s.disabled and s.interface and topology.interface_states.get(s.interface) is not State.INACTIVE
    ]


def _pools(config: RouterConfig, server: DhcpServer) -> list[IpPool]:
    """The pool of a server followed by its `next-pool` chain."""
    by_name = {p.name: p for p in config.pools}
    chain: list[IpPool] = []
    name = server.address_pool
    while name in by_name and by_name[name] not in chain:
        chain.append(by_name[name])
        name = chain[-1].next_pool
    return chain


def _label(server: DhcpServer) -> str:
    return f"DHCP server {server.name or 'on ' + str(server.interface)}"


@rule("DHCP-001", "DHCP pool does not match the subnet of its interface")
def pool_outside_subnet(config: RouterConfig, topology: Topology):
    for server in _active_servers(config, topology):
        if server.relay:
            continue  # serves remote subnets by design
        networks = [n for n in live_networks(topology) if n.interface == topology.master_of(server.interface)]
        networks = [n for n in networks if not is_host(n.prefix) and n.prefix.version == 4]
        if not networks:
            continue  # DHCP-002
        for pool in _pools(config, server):
            outside = [
                r for r in pool.ranges if not any(r.start in n.prefix and r.end in n.prefix for n in networks)
            ]
            if outside:
                subnets = ", ".join(str(n.prefix) for n in networks)
                yield Issue(
                    f"Pool {pool.name} is outside the subnet of {server.interface}",
                    Severity.HIGH,
                    f"{_label(server)} hands out {', '.join(map(str, outside))}, but {server.interface} is in {subnets}. "
                    "Clients with such an address cannot reach the router.",
                    (server, pool, *(n.address for n in networks)),
                    "Correct the pool range or the interface address.",
                    undecided(*networks),
                )


@rule("DHCP-002", "DHCP server cannot run on its interface")
def server_without_address(config: RouterConfig, topology: Topology):
    addressed = {n.interface for n in live_networks(topology) if n.prefix.version == 4}
    runtime = {s.interface for s in topology.dynamic_sources if s.adds_address}
    for server in _active_servers(config, topology):
        if server.interface in topology.masters:
            yield Issue(
                f"{_label(server)} is on slave port {server.interface}",
                Severity.HIGH,
                f"{server.interface} is a member of {topology.masters[server.interface]}. "
                "RouterOS does not run a DHCP server on a slave interface.",
                (server,),
                f"Move the server to {topology.master_of(server.interface)}.",
            )
        elif server.interface not in addressed and server.interface not in runtime:
            yield Issue(
                f"{_label(server)} has no address to serve from",
                Severity.HIGH,
                f"{server.interface} has no active IPv4 address, so the server cannot answer clients.",
                (server,),
                f"Add an address to {server.interface} or remove the server.",
                () if config.interface(server.interface) else (f"{server.interface} does not get an address at run time.",),
            )


@rule("DHCP-003", "DHCP server uses a pool that does not exist")
def missing_pool(config: RouterConfig, topology: Topology):
    names = {p.name for p in config.pools}
    for server in _active_servers(config, topology):
        pool = server.address_pool
        if pool and pool not in names and pool not in ("static-only", "unknown"):
            yield Issue(
                f"{_label(server)} refers to missing pool {pool}",
                Severity.HIGH,
                f"No pool named {pool} is defined, so clients get no address.",
                (server,),
                "Create the pool or select an existing one.",
            )


@rule("DHCP-004", "DHCP network settings are missing or inconsistent")
def network_settings(config: RouterConfig, topology: Topology):
    live = live_networks(topology)
    own = {n.address.address.ip for n in live}
    active = [n for n in config.dhcp_networks if not n.disabled]
    for item in active:
        outside = [g for g in item.gateways if g not in item.address]
        if outside:
            yield Issue(
                f"DHCP gateway {outside[0]} is outside {item.address}",
                Severity.MEDIUM,
                f"Clients in {item.address} are told to use {outside[0]}, which they cannot reach directly.",
                (item,),
                "Set a gateway inside the client subnet.",
            )
        elif item.gateways and not own & set(item.gateways) and any(n.prefix.overlaps(item.address) for n in live if n.prefix.version == 4):
            yield Issue(
                f"DHCP gateway {item.gateways[0]} is not this router",
                Severity.MEDIUM,
                f"Clients in {item.address} use {item.gateways[0]} as gateway, but this router does not have that address.",
                (item, *(n.address for n in live if n.prefix.version == 4 and n.prefix.overlaps(item.address))),
                "Use the router's own address, unless another gateway is intended.",
                ("No other device in the subnet is meant to be the gateway.",),
            )
    for server in _active_servers(config, topology):
        for pool in _pools(config, server):
            # A range outside every subnet is DHCP-001; do not report it twice.
            relevant = [r for r in pool.ranges if server.relay or any(r.start in n.prefix for n in live)]
            uncovered = [r for r in relevant if not any(r.start in n.address for n in active)]
            if uncovered:
                yield Issue(
                    f"No DHCP network entry covers pool {pool.name}",
                    Severity.MEDIUM,
                    f"/ip dhcp-server network has no entry for {uncovered[0]}, so clients get no gateway or DNS server.",
                    (server, pool),
                    "Add a network entry with the gateway and DNS server for this range.",
                )


@rule("DHCP-005", "Conflicting DHCP reservations")
def reservations(config: RouterConfig, topology: Topology):
    leases = defaultdict(list)
    for lease in config.dhcp_leases:
        if lease.address and not lease.disabled:
            leases[lease.address].append(lease)
    router = {n.address.address.ip: n for n in live_networks(topology)}
    for address, items in leases.items():
        if len({i.mac_address for i in items}) > 1:
            yield Issue(
                f"{address} is reserved for {len(items)} clients",
                Severity.MEDIUM,
                "Several static leases assign the same address to different MAC addresses.",
                tuple(items),
                "Give each client its own address.",
            )
        if n := router.get(address):
            yield Issue(
                f"{address} is reserved for a client but belongs to the router",
                Severity.HIGH,
                f"A static lease hands out {address}, which the router uses on {n.interface}.",
                (*items, n.address),
                "Change the reservation.",
                undecided(n),
            )
    done = set()
    for server in _active_servers(config, topology):
        for pool in _pools(config, server):
            for address, n in router.items():
                if (pool.name, address) not in done and any(address in r for r in pool.ranges):
                    done.add((pool.name, address))
                    yield Issue(
                        f"Pool {pool.name} contains the router address {address}",
                        Severity.LOW,
                        f"The pool range includes {address}, which the router uses on {n.interface}.",
                        (pool, n.address),
                        "Exclude the router address from the pool.",
                        ("The server does not notice the conflict before offering the address.", *undecided(n)),
                    )
