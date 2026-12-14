"""Test traffic from and to the internet, based on the packet simulator."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, replace

from ..model.config import RouterConfig
from ..model.entities import Entity, IpAddress
from ..model.values import AddressRange, IPAddress
from ..simulate import Packet, SimulationError, SimulationResult, Simulator
from ..topology import State, Topology, build_topology

#: Ordinary public addresses standing for "somebody on the internet".
_PROBES = {
    4: ("1.2.3.4", "45.67.89.10", "93.184.216.34", "151.101.1.1", "185.60.216.35", "200.1.2.3"),
    6: ("2a00:1450::77", "2606:4700::77", "2400:cb00::77"),
}
_NOT_PUBLIC = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8", "fc00::/7", "fe80::/10")
]
CGNAT = ipaddress.ip_network("100.64.0.0/10")
#: Stands for an address the provider assigns at run time.
_PLACEHOLDER = ipaddress.ip_interface("198.18.255.254/32")


def is_private(address: IPAddress) -> bool:
    """Private, shared or local: not reachable from the internet without help."""
    return any(address.version == n.version and address in n for n in [*_NOT_PUBLIC, CGNAT])


@dataclass(frozen=True, slots=True)
class Door:
    """An interface facing the internet."""

    interface: str
    address: IPAddress
    known: bool  # False: the provider assigns the address
    evidence: tuple[Entity, ...]

    @property
    def assumptions(self) -> tuple[str, ...]:
        """What must hold for internet traffic to arrive here at all."""
        if not self.known:
            return (f"{self.interface} gets a public address, or the provider passes incoming connections on.",)
        if is_private(self.address):
            return (f"The network behind {self.interface} passes connections from outside on to {self.address}.",)
        return ()


class Perimeter:
    def __init__(self, config: RouterConfig, topology: Topology) -> None:
        self.config, self.topology = config, topology
        self.rules = {r.origins[-1]: r for r in config.firewall_rules if r.origins}
        self._probe: dict[int, IPAddress] = {}
        extra: list[IpAddress] = []
        self.doors: dict[int, list[Door]] = {4: self._doors(extra), 6: self._doors6()}
        if extra:
            config = replace(config, addresses=[*config.addresses, *extra])
            topology = build_topology(config)
        self.simulator = Simulator(config, topology)

    # -- doors --------------------------------------------------------------

    def _own(self, interface: str, version: int) -> list[IpAddress]:
        return [
            n.address
            for n in self.topology.networks
            if n.interface == interface and n.state is State.ACTIVE and n.prefix.version == version
        ]

    def _doors(self, extra: list[IpAddress]) -> list[Door]:
        doors: dict[str, Door] = {}
        assigned = {s.interface for s in self.topology.dynamic_sources if s.adds_address and s.family == 4}
        for uplink in self.topology.uplinks:
            name = uplink.interface
            interface = self.config.interface(name)
            if name in doors or interface is None or interface.kind == "wireguard":
                continue
            own = self._own(name, 4)
            # A default route in another table may just be policy routing inside the
            # network; it counts only if the interface has a public address.
            if uplink.table != "main" and not any(not is_private(a.address.ip) for a in own):
                continue
            clients = tuple(c for c in self.config.dhcp_clients if c.interface == name and not c.disabled)
            if own:
                best = min(own, key=lambda a: is_private(a.address.ip))
                doors[name] = Door(name, best.address.ip, True, (best,))
            elif name in assigned:
                evidence = clients or ((interface,) if interface.origins else ())
                doors[name] = Door(name, _PLACEHOLDER.ip, False, evidence)
                extra.append(IpAddress(address=_PLACEHOLDER, interface=name))
        return list(doors.values())

    def _doors6(self) -> list[Door]:
        result = self.topology.lookup(self.probe(6))
        names = {h.interface for r in result.routes for h in r.hops if h.usable and h.interface}
        doors = []
        for name in sorted(names):
            own = [a for a in self._own(name, 6) if not is_private(a.address.ip) and not a.from_pool]
            if own:
                doors.append(Door(name, own[0].address.ip, True, (own[0],)))
        return doors

    # -- probes -------------------------------------------------------------

    def probe(self, version: int) -> IPAddress:
        """A public address the configuration says nothing about."""
        if version not in self._probe:
            ranges = [e.address for e in self.config.address_lists if e.address and e.address.start.version == version]
            for rule in self.config.firewall_rules:
                for key in ("src-address", "dst-address"):
                    matcher = rule.matchers.get(key)
                    if matcher and isinstance(matcher.value, AddressRange) and matcher.value.start.version == version:
                        ranges.append(matcher.value)
            candidates = [ipaddress.ip_address(p) for p in _PROBES[version]]
            hits = {c: sum(c in r for r in ranges) for c in candidates}
            self._probe[version] = min(candidates, key=hits.__getitem__)
        return self._probe[version]

    def run(self, packet: Packet) -> SimulationResult | None:
        try:
            return self.simulator.run(packet)
        except SimulationError:
            return None

    def from_internet(self, door: Door, dst: IPAddress, **kw) -> SimulationResult | None:
        kw = {"src_port": 50000, **kw}
        return self.run(Packet(self.probe(dst.version), dst, in_interface=door.interface, **kw))

    def inner_networks(self, version: int):
        """Connected networks that are not uplinks, with a host to test."""
        outside = {u.interface for u in self.topology.uplinks} | {d.interface for d in self.doors[version]}
        for n in self.topology.networks:
            if n.state is not State.ACTIVE or n.prefix.version != version or n.interface in outside:
                continue
            if n.prefix.prefixlen > (30 if version == 4 else 126) or n.address.from_pool:
                continue
            own = n.address.address.ip
            first = n.prefix.network_address + 1
            yield n, first if first != own else first + 1

    # -- evidence -----------------------------------------------------------

    def acting_rules(self, result: SimulationResult) -> tuple[Entity, ...]:
        """Firewall rules that acted on the packet, in order."""
        return tuple(self.rules[s.origin] for s in result.path.steps if s.origin in self.rules)

    @staticmethod
    def assumptions(*results: SimulationResult) -> tuple[str, ...]:
        # The engine adds its own remark about unreadable parts of the export.
        texts = [c for r in results for c in r.conditions if not c.startswith("The parts of the export")]
        return tuple(dict.fromkeys(texts))
