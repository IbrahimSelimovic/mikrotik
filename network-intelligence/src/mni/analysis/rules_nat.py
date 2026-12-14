"""NAT mistakes and double NAT."""

from __future__ import annotations

from dataclasses import replace

from ..model.config import RouterConfig
from ..model.entities import FirewallRule
from ..model.findings import Certainty, Finding, Severity
from ..model.values import parse_address_range, parse_int_ranges
from ..simulate import Packet, Verdict
from ..topology import State, Topology
from .engine import AuditResult, Issue, rule
from .perimeter import CGNAT, Perimeter, is_private
from .rules_firewall import label

_SENSITIVE = {
    21: "FTP", 22: "SSH", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB", 1433: "SQL Server", 1521: "Oracle",
    3306: "MySQL", 3389: "Remote Desktop", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8291: "Winbox",
    9200: "Elasticsearch", 27017: "MongoDB",
}  # fmt: skip
_SOURCE_LIMITS = {"src-address", "src-address-list", "src-mac-address"}
_TRANSLATES_SOURCE = {"masquerade", "src-nat", "same", "netmap"}


def _nat_rules(config: RouterConfig, chain: str) -> list[FirewallRule]:
    return [r for r in config.rules("nat", chain) if not r.disabled]


def _target(item: FirewallRule):
    """The single address a dst-nat rule sends traffic to, if there is one."""
    try:
        found = parse_address_range(item.parameters.get("to-addresses", ""))
    except ValueError:
        return None
    return found.start if found.start == found.end else None


@rule("NAT-001", "Source NAT is not limited to the uplink")
def broad_masquerade(config: RouterConfig, topology: Topology):
    for item in _nat_rules(config, "srcnat"):
        limits = {"out-interface", "out-interface-list", "dst-address", "dst-address-list", "dst-address-type"}
        # Matching a mark or a narrow port means that somebody chose the traffic on purpose.
        chosen = {"connection-mark", "packet-mark", "routing-mark", "protocol", "ipsec-policy", "connection-nat-state"}
        if item.action not in ("masquerade", "src-nat") or (limits | chosen) & item.matchers.keys():
            continue
        some = bool({"src-address", "src-address-list"} & item.matchers.keys())
        yield Issue(
            f"{label(item)} translates traffic on every interface",
            Severity.LOW if some else Severity.MEDIUM,
            "The rule has no outgoing interface. Traffic between internal networks"
            + ("" if some else " and port-forwarded connections")
            + " also get the router's address as source, which hides the real sender from servers and logs.",
            (item,),
            "Add out-interface or out-interface-list for the uplink.",
        )


@rule("NAT-002", "Port forward to an unreachable host")
def forward_target(config: RouterConfig, topology: Topology):
    outside = {u.interface for u in topology.uplinks}
    for item in _nat_rules(config, "dstnat"):
        target = _target(item) if item.action == "dst-nat" else None
        if target is None or not is_private(target):
            continue
        if any(n.table != "main" and target in n.prefix for n in topology.networks if n.prefix.version == target.version):
            continue  # served by a VRF
        result = topology.lookup(target)
        exits = {h.interface for r in result.routes for h in r.hops if h.usable}
        default_only = result.kind == "route" and all(not r.route.destination.prefixlen for r in result.routes)
        if not (result.kind in ("none", "blackhole") or (default_only and exits <= outside)):
            continue
        where = "only the default route leads there, back to the internet" if default_only else "there is no route to it"
        yield Issue(
            f"{label(item)} forwards to unreachable host {target}",
            Severity.HIGH,
            f"{target} is in no connected network and {where}. The forward cannot work.",
            (item, *(r.route for r in result.routes)),
            "Correct the target address, or add the route to its network.",
            tuple(f"No such route appears at run time: {reason}." for reason in result.reasons),
        )


@rule("NAT-003", "Destination NAT also catches outgoing traffic")
def broad_dstnat(config: RouterConfig, topology: Topology):
    limits = {"dst-address", "dst-address-list", "dst-address-type", "in-interface", "in-interface-list",
              "connection-mark", "packet-mark", "routing-mark", *_SOURCE_LIMITS}  # fmt: skip
    for item in _nat_rules(config, "dstnat"):
        if item.action == "dst-nat" and not limits & item.matchers.keys():
            ports = item.matchers.get("dst-port")
            what = f"to port {ports.raw}" if ports else "of every kind"
            yield Issue(
                f"{label(item)} is not limited to incoming traffic",
                Severity.HIGH,
                f"It has neither a destination address nor an incoming interface, so connections {what} "
                f"from internal networks to the internet are also redirected to {item.parameters.get('to-addresses', 'the target')}.",
                (item,),
                "Add in-interface-list for the uplink, or dst-address with the public address.",
            )


@rule("NAT-004", "Port forward: blocked, or exposing a sensitive service")
def forward_result(config: RouterConfig, topology: Topology):
    perimeter = Perimeter(config, topology)
    outside = {u.interface for u in topology.uplinks}
    for item in _nat_rules(config, "dstnat"):
        if item.action != "dst-nat" or _SOURCE_LIMITS & item.matchers.keys() or _target(item) is None:
            continue
        protocol = item.matchers.get("protocol")
        ports = item.matchers.get("dst-port")
        if not protocol or not protocol.known or protocol.negated or not ports or not ports.known or ports.negated:
            continue
        for door in perimeter.doors[4]:
            wanted = item.matchers.get("dst-address")
            address = wanted.value.start if wanted and wanted.known and not wanted.negated else door.address
            result = perimeter.from_internet(door, address, protocol=protocol.value, dst_port=ports.value[0].start)
            if result is None or item not in perimeter.acting_rules(result):
                continue
            assumptions = (*door.assumptions, *perimeter.assumptions(result))
            if result.verdict is Verdict.DENY and result.path.chain == "forward":
                yield Issue(
                    f"{label(item)} is blocked by the firewall",
                    Severity.MEDIUM,
                    f"The destination is translated, but the packet is then {result.path.reason[0].lower()}{result.path.reason[1:]}",
                    perimeter.acting_rules(result),
                    "Accept connection-nat-state=dstnat in chain forward if the forward is wanted, or remove it.",
                    perimeter.assumptions(result),
                )
                break
            if result.verdict is Verdict.ALLOW and result.path.out_interface not in outside:
                names = sorted({_SENSITIVE[p] for p in _inner_ports(item) if p in _SENSITIVE})
                if names:
                    yield Issue(
                        f"{label(item)} exposes {', '.join(names)} to the internet",
                        Severity.HIGH,
                        f"Anyone can reach {', '.join(names)} on {result.path.dst}. Changing the public port does not protect it.",
                        (item, *door.evidence),
                        "Use a VPN, or limit the rule to known source addresses.",
                        assumptions,
                    )
                    break


def _inner_ports(item: FirewallRule) -> list[int]:
    """Ports as the internal host sees them (sensitive ones only for ranges)."""
    ranges = item.matchers["dst-port"].value
    if text := item.parameters.get("to-ports"):
        try:
            ranges = parse_int_ranges(text)
        except ValueError:
            return []
    return [p for r in ranges for p in (_SENSITIVE if r.end - r.start > 100 else range(r.start, r.end + 1)) if p in r]


# --- Double NAT ------------------------------------------------------------


def _translated_flow(perimeter: Perimeter, door):
    """A web request from an internal host that leaves through `door` with NAT."""
    for network, host in perimeter.inner_networks(4):
        result = perimeter.run(Packet(host, perimeter.probe(4), "tcp", 50000, 443, in_interface=network.interface))
        if result and result.verdict is Verdict.ALLOW and result.path.out_interface == door.interface:
            rules = [r for r in perimeter.acting_rules(result) if r.table == "nat" and r.action in _TRANSLATES_SOURCE]
            if rules and result.path.src != str(host):
                return network, host, result, rules[-1]
    return None


@rule("NAT-005", "Possible double NAT")
def double_nat(config: RouterConfig, topology: Topology):
    perimeter = Perimeter(config, topology)
    for door in perimeter.doors[4]:
        if not door.known or not is_private(door.address):
            continue
        flow = _translated_flow(perimeter, door)
        if flow is None:
            continue
        kind = "a carrier-grade NAT address" if door.address in CGNAT else "a private address"
        yield Issue(
            f"Double NAT behind {door.interface}",
            Severity.MEDIUM,
            f"This router translates to {door.address}, which is {kind}. It must be translated again before it reaches the "
            "internet. Port forwards from outside need the upstream device, and some VPN and voice connections fail.",
            (*door.evidence, flow[3]),
            "Ask for a public address, put the upstream device in bridge mode, or route without NAT on this router.",
            ("An upstream device translates this address to a public one.", *perimeter.assumptions(flow[2])),
        )


def double_nat_between(results: list[AuditResult]) -> list[Finding]:
    """Double NAT proven by following one flow through two routers.

    The caller states that the exports belong to one network. Two routers are taken
    as linked if one uses the other's address as gateway within the same subnet.
    """
    findings = []
    for inner in results:
        near = Perimeter(inner.config, inner.topology)
        for door in near.doors[4]:
            flow = _translated_flow(near, door) if door.known else None
            if flow is None:
                continue
            gateways = {
                h.gateway.address
                for r in inner.topology.routes
                if not r.route.destination.prefixlen and r.state is State.ACTIVE
                for h in r.hops
                if h.usable and h.interface == door.interface
            }
            for outer in results:
                link = next(
                    (
                        n
                        for n in outer.topology.networks
                        if outer is not inner
                        and n.state is State.ACTIVE
                        and n.address.address.ip in gateways
                        and n.address.address.ip != door.address
                        and door.address in n.prefix
                    ),
                    None,
                )
                if link is None:
                    continue
                far = Perimeter(outer.config, outer.topology)
                packet = Packet(door.address, near.probe(4), "tcp", 50000, 443, in_interface=link.interface)
                second = far.run(packet)
                rules = [r for r in far.acting_rules(second) if r.action in _TRANSLATES_SOURCE] if second else []
                if not rules or second.verdict is not Verdict.ALLOW or second.path.src == str(door.address):
                    continue
                assumptions = [*near.assumptions(flow[2]), *far.assumptions(second)]
                if inner.config.is_partial or outer.config.is_partial:
                    assumptions.append("The parts of the exports that could not be read do not change this.")
                names = [x.config.identity or x.config.source_name for x in (inner, outer)]
                evidence = [
                    replace(o, file=x.config.source_name)
                    for x, entities in ((inner, (*door.evidence, flow[3])), (outer, (link.address, rules[-1])))
                    for e in entities
                    for o in e.origins
                ]
                findings.append(
                    Finding(
                        rule_id="NAT-006",
                        title=f"Double NAT between {names[0]} and {names[1]}",
                        severity=Severity.MEDIUM,
                        certainty=Certainty.POTENTIAL if assumptions else Certainty.CONFIRMED,
                        description=f"A connection from {flow[1]} leaves {names[0]} as {door.address}, and {names[1]} "
                        f"translates it again to {second.path.src}.",
                        evidence=tuple(evidence),
                        recommendation=f"Turn off source NAT on {names[0]} and add a route to {flow[0].prefix} on {names[1]}.",
                        assumptions=tuple(dict.fromkeys(assumptions)),
                    )
                )
    return findings
