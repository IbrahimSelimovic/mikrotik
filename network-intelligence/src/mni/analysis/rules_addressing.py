"""Overlapping subnets and address conflicts."""

from __future__ import annotations

from collections import defaultdict

from ..model.config import RouterConfig
from ..model.findings import Severity
from ..topology import ConnectedNetwork, State, Topology
from .engine import Issue, rule


def live_networks(topology: Topology) -> list[ConnectedNetwork]:
    """Networks that exist, or may exist, at run time with a known prefix."""
    return [n for n in topology.networks if n.state is not State.INACTIVE and not n.address.from_pool]


def undecided(*networks: ConnectedNetwork) -> tuple[str, ...]:
    """Assumptions needed because the state of a network is not known."""
    return tuple(f"{n.address.address} is in use ({n.reason})." for n in networks if n.state is State.UNKNOWN)


def is_host(prefix) -> bool:
    return prefix.prefixlen == prefix.max_prefixlen


def _is_vrrp(config: RouterConfig, name: str | None) -> bool:
    interface = config.interface(name) if name else None
    return interface is not None and interface.kind == "vrrp"


@rule("ADDR-001", "Overlapping subnets on different interfaces")
def overlapping_subnets(config: RouterConfig, topology: Topology):
    groups: dict[tuple, list[ConnectedNetwork]] = defaultdict(list)
    for n in live_networks(topology):
        # Host prefixes inside a larger subnet are normal (loopbacks, VRRP, tunnels).
        if not is_host(n.prefix) and not _is_vrrp(config, n.interface):
            groups[n.table, n.prefix, n.interface].append(n)
    ordered = sorted(
        groups, key=lambda k: (k[0], k[1].version, int(k[1].network_address), k[1].prefixlen, k[2] or "")
    )
    enclosing: list[tuple] = []  # prefixes that may still contain the next one
    for key in ordered:
        table, prefix, interface = key
        while enclosing and not (
            enclosing[-1][0] == table and enclosing[-1][1].version == prefix.version and prefix.subnet_of(enclosing[-1][1])
        ):
            enclosing.pop()
        for other in enclosing:
            if other[2] == interface:
                continue
            mine, theirs = groups[key], groups[other]
            here, there = interface or "an unknown interface", other[2] or "an unknown interface"
            if {n.address.address.ip for n in mine} & {n.address.address.ip for n in theirs}:
                continue  # reported as a duplicate address
            if prefix == other[1]:
                effect = "The router uses only one of the two interfaces to reach a given host in this subnet."
            else:
                effect = f"Traffic for {prefix} always leaves through {here}, so hosts in that range on {there} cannot be reached."
            yield Issue(
                f"Subnets overlap: {other[1]} and {prefix}",
                Severity.HIGH,
                f"{other[1]} is configured on {there} and {prefix} on {here}. {effect}",
                tuple(n.address for n in theirs + mine),
                "Renumber one of the networks so that each interface has its own range.",
                undecided(*theirs, *mine),
            )
        enclosing.append(key)


@rule("ADDR-002", "Same IP address configured more than once")
def duplicate_address(config: RouterConfig, topology: Topology):
    groups: dict[tuple, list[ConnectedNetwork]] = defaultdict(list)
    for n in live_networks(topology):
        # A VRRP address may legitimately equal the interface address of its owner.
        if not _is_vrrp(config, n.interface):
            groups[n.table, n.address.address.ip].append(n)
    for (_, address), networks in groups.items():
        if len(networks) < 2 or address.is_link_local:
            continue
        where = ", ".join(f"{n.address.interface or 'an unknown interface'} ({n.address.address})" for n in networks)
        yield Issue(
            f"Address {address} is configured {len(networks)} times",
            Severity.HIGH,
            f"The same address is assigned on: {where}.",
            tuple(n.address for n in networks),
            "Keep the address on one interface only.",
            undecided(*networks),
        )


@rule("ADDR-003", "Network or broadcast address used as a host address")
def unusable_address(config: RouterConfig, topology: Topology):
    for n in live_networks(topology):
        own = n.address.address
        if own.version == 6 or own.network.prefixlen >= 31:
            continue
        for kind, special in (("network", own.network.network_address), ("broadcast", own.network.broadcast_address)):
            if own.ip == special:
                yield Issue(
                    f"{own} is a {kind} address",
                    Severity.HIGH,
                    f"{own.ip} is the {kind} address of {own.network}; hosts cannot use it to reach the router.",
                    (n.address,),
                    "Use a host address from the subnet, or correct the prefix length.",
                    undecided(n),
                )


@rule("ADDR-004", "IP address on a bridge or bond member")
def address_on_slave(config: RouterConfig, topology: Topology):
    for n in live_networks(topology):
        name = n.address.interface
        if name and name in topology.masters:
            yield Issue(
                f"Address {n.address.address} is on slave port {name}",
                Severity.MEDIUM,
                f"{name} is a member of {topology.masters[name]}. Layer 3 settings belong on the master interface; "
                "on a member port they do not work reliably.",
                (n.address,),
                f"Move the address to {n.interface}, or take {name} out of {topology.masters[name]}.",
            )


@rule("ADDR-005", "Enabled address on a disabled interface")
def address_on_disabled_interface(config: RouterConfig, topology: Topology):
    for n in topology.networks:
        if n.state is State.INACTIVE and not n.address.disabled and n.interface:
            yield Issue(
                f"Network {n.prefix} is down",
                Severity.LOW,
                f"{n.address.address} is enabled, but {n.interface} or an interface below it is disabled.",
                (n.address,),
                "Disable or remove the address as well if the interface is retired.",
            )
