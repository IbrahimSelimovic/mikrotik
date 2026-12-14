"""Does a firewall rule match? Answers True, False or None (cannot be known)."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, fields, replace
from operator import attrgetter

from ..model.config import RouterConfig
from ..model.entities import FirewallRule
from ..model.values import AddressRange, IPAddress, Matcher
from ..topology import State, Topology
from .model import Step

_PROTOCOLS = {
    "icmp": 1, "igmp": 2, "ipencap": 4, "ipip": 4, "tcp": 6, "egp": 8, "udp": 17, "dccp": 33, "ipv6-encap": 41,
    "rsvp": 46, "gre": 47, "ipsec-esp": 50, "ipsec-ah": 51, "icmpv6": 58, "ospf": 89, "pim": 103, "vrrp": 112,
    "l2tp": 115, "sctp": 132, "udp-lite": 136,
}  # fmt: skip
_WITH_PORTS = {6, 17, 33, 132, 136}
_PPP_KINDS = {"pppoe-client", "pppoe-server", "l2tp-client", "l2tp-server", "pptp-client", "pptp-server",
              "sstp-client", "sstp-server", "ovpn-client", "ovpn-server", "ppp-client"}  # fmt: skip
_KIND_GROUPS = {
    "all-ethernet": {"ethernet"},
    "all-vlan": {"vlan"},
    "all-wireless": {"wireless", "wifi", "wifiwave2"},
    "all-ppp": _PPP_KINDS,
}
#: Remarks RouterOS adds to rules that cannot take effect right now.
_INACTIVE_NOTES = ("not ready", "not possible", "inactive")


def protocol_number(name: str) -> int | None:
    return int(name) if name.isdecimal() else _PROTOCOLS.get(name)


@dataclass(frozen=True, slots=True)
class Flow:
    """The packet in transit: everything that rules can see or change."""

    src: IPAddress
    dst: IPAddress
    protocol: int
    src_port: int | None
    dst_port: int | None
    icmp_type: int | None
    icmp_code: int | None
    state: str
    in_interface: str | None = None
    in_port: str | None = None  # bridge port, if known
    out_interface: str | None = None
    connection_mark: str | None = "no-mark"  # None: unknown
    packet_mark: str = "no-mark"
    routing_mark: str | None = None
    dst_natted: bool = False
    added: frozenset[tuple[str, IPAddress]] = frozenset()  # by add-*-to-address-list
    new_src: str = ""
    new_dst: str = ""
    new_src_port: int | None = None
    # Not part of the packet:
    steps: tuple[Step, ...] = ()
    assumptions: tuple[str, ...] = ()

    def identity(self) -> tuple:
        """Two flows with the same identity behave the same from here on."""
        return _IDENTITY(self)

    def step(self, stage: str, text: str, rule: FirewallRule | None = None) -> "Flow":
        origin = rule.origins[0] if rule and rule.origins else None
        return replace(self, steps=(*self.steps, Step(stage, text, origin)))

    def assume(self, text: str) -> "Flow":
        return replace(self, assumptions=(*self.assumptions, text))


_IDENTITY = attrgetter(*(f.name for f in fields(Flow) if f.name not in ("steps", "assumptions")))


class RuleMatcher:
    def __init__(self, config: RouterConfig, topology: Topology) -> None:
        self.topology = topology
        self.interfaces = {i.name: i for i in config.interfaces}
        self.local = {
            n.address.address.ip: n for n in topology.networks if n.state is not State.INACTIVE and not n.address.from_pool
        }
        self.broadcasts = {
            n.prefix.broadcast_address for n in topology.networks if n.prefix.version == 4 and n.prefix.prefixlen < 31
        } | {ipaddress.ip_address("255.255.255.255")}
        self.lists: dict[tuple[int, str], list] = {}
        for entry in config.address_lists:
            if entry.list and not entry.disabled:
                self.lists.setdefault((entry.family, entry.list), []).append(entry)
        #: Lists that rules fill while the router runs.
        self.filled = {
            (r.family, r.parameters.get("address-list"))
            for r in config.firewall_rules
            if not r.disabled and r.action.startswith("add-")
        }
        self.ipsec = any(m.startswith(("/ip ipsec policy", "/ip ipsec identity", "/ip ipsec peer")) for m in config.unmodelled_menus)

    def match(self, rule: FirewallRule, flow: Flow) -> tuple[bool | None, str]:
        """Return the result and, if it is None, what could not be decided."""
        unknown = []
        for name, matcher in rule.matchers.items():
            result = self._one(name, matcher, flow, rule.family)
            if result is False:
                return False, ""
            if result is None:
                unknown.append(name)
        unknown += rule.unmodelled
        if not rule.complete and not unknown:
            unknown.append("a damaged property")
        if any(text in note for note in rule.export_notes for text in _INACTIVE_NOTES):
            unknown.append("a remark that the rule is inactive")
        return (None, ", ".join(unknown)) if unknown else (True, "")

    def _one(self, name: str, matcher: Matcher, flow: Flow, family: int) -> bool | None:
        if not matcher.known:
            return None
        result = self._positive(name, matcher.value, flow, family)
        return result if result is None or not matcher.negated else not result

    def _positive(self, name: str, value, flow: Flow, family: int) -> bool | None:
        match name:
            case "src-address":
                return flow.src in value
            case "dst-address":
                return flow.dst in value
            case "src-address-list":
                return self._in_list(value, flow.src, flow, family)
            case "dst-address-list":
                return self._in_list(value, flow.dst, flow, family)
            case "src-address-type":
                return self._address_type(value, flow.src)
            case "dst-address-type":
                return self._address_type(value, flow.dst)
            case "protocol":
                number = protocol_number(value)
                return None if number is None else number == flow.protocol
            case "src-port":
                return self._port(value, flow, flow.src_port)
            case "dst-port":
                return self._port(value, flow, flow.dst_port)
            case "port":
                results = {self._port(value, flow, p) for p in (flow.src_port, flow.dst_port)}
                return True if True in results else None if None in results else False
            case "icmp-options":
                return self._icmp(value, flow)
            case "connection-state":
                return flow.state in value
            case "connection-nat-state":
                if flow.state == "untracked":
                    return False
                if flow.state != "new":
                    return None  # decided when the connection started
                return flow.dst_natted if value == {"dstnat"} else False if value == {"srcnat"} else None
            case "in-interface":
                return self._interface(value, flow.in_interface)
            case "out-interface":
                return self._interface(value, flow.out_interface)
            case "in-interface-list":
                return self._interface_list(value, flow.in_interface)
            case "out-interface-list":
                return self._interface_list(value, flow.out_interface)
            case "in-bridge-port":
                return flow.in_port == value if flow.in_port else None
            case "connection-mark":
                return None if flow.connection_mark is None else flow.connection_mark == value
            case "packet-mark":
                return flow.packet_mark == value
            case "routing-mark":
                return (flow.routing_mark or "no-mark") == value
            case "ipsec-policy":
                direction, _, policy = value.partition(",")
                return None if self.ipsec else policy == "none"
            case "tcp-flags":
                return self._tcp_flags(value, flow)
            case "fragment":
                return value != "yes"  # simulated packets are whole
        return None  # rate limits, time, content, PCC, DSCP, MAC, ...

    def _in_list(self, name: str, address: IPAddress, flow: Flow, family: int) -> bool | None:
        if (name, address) in flow.added:
            return True
        entries = self.lists.get((family, name), [])
        if any(e.address and address in e.address and e.complete for e in entries):
            return True
        # Names resolve at run time; rules, scripts and users add entries that are
        # not exported. An empty list usually means exactly that.
        open_ended = not entries or (family, name) in self.filled or any(e.address is None or not e.complete for e in entries)
        return None if open_ended else False

    def _address_type(self, wanted: frozenset[str], address: IPAddress) -> bool | None:
        if not wanted <= {"local", "unicast", "broadcast", "multicast"}:
            return None
        if address in self.local:
            actual = "local"
        elif address.is_multicast:
            actual = "multicast"
        else:
            actual = "broadcast" if address in self.broadcasts else "unicast"
        return actual in wanted

    @staticmethod
    def _port(ranges, flow: Flow, port: int | None) -> bool | None:
        if flow.protocol not in _WITH_PORTS:
            return False
        if port is None:
            return None
        return any(port in r for r in ranges)

    @staticmethod
    def _icmp(value: str, flow: Flow) -> bool | None:
        if flow.protocol not in (1, 58):
            return False
        if flow.icmp_type is None:
            return None
        kind, _, codes = value.partition(":")
        try:
            if int(kind) != flow.icmp_type:
                return False
            if not codes:
                return True
            first, _, last = codes.partition("-")
            low, high = int(first), int(last or first)
        except ValueError:
            return None
        if (low, high) == (0, 255):
            return True
        return None if flow.icmp_code is None else low <= flow.icmp_code <= high

    def _interface(self, wanted: str, actual: str | None) -> bool | None:
        if actual is None:
            return False  # e.g. out-interface before routing
        if wanted == "all":
            return True
        if wanted in _KIND_GROUPS:
            interface = self.interfaces.get(actual)
            return None if interface is None else interface.kind in _KIND_GROUPS[wanted]
        return wanted == actual

    def _interface_list(self, name: str, actual: str | None) -> bool | None:
        if actual is None:
            return False
        zone = self.topology.zones.get(name)
        if zone is None:
            return None
        return True if actual in zone.members else False if zone.complete else None

    @staticmethod
    def _tcp_flags(value: str, flow: Flow) -> bool | None:
        if flow.protocol != 6:
            return False
        if flow.state != "new":
            return None
        # The first packet of a TCP connection carries SYN and nothing else.
        return all((flag.lstrip("!") == "syn") != flag.startswith("!") for flag in value.split(","))


def single_address(target: AddressRange | None) -> IPAddress | None:
    return target.start if target and target.start == target.end else None
