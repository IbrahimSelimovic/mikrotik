"""Shadowed rules, exposure to the internet and suspicious rules."""

from __future__ import annotations

from collections import defaultdict

from ..model.config import RouterConfig
from ..model.entities import FirewallRule
from ..model.findings import Severity
from ..simulate import Packet, Verdict
from ..topology import State, Topology
from .coverage import Coverage
from .engine import Issue, rule
from .perimeter import Perimeter, is_private

_DENY = {"drop", "reject", "tarpit"}
_NAT_ACTIONS = {"masquerade", "src-nat", "dst-nat", "redirect", "netmap", "same"}
_MARKS = {"mark-connection", "mark-packet", "mark-routing"}
_BUILT_IN = {"input", "forward", "output", "prerouting", "postrouting", "srcnat", "dstnat"}


def label(item: FirewallRule) -> str:
    """How a finding names a rule."""
    menu = "/ip" if item.family == 4 else "/ipv6"
    text = f"{menu} firewall {item.table} rule {item.index}"
    return f'{text} "{item.comment}"' if item.comment else text


def active_chains(config: RouterConfig) -> dict[tuple, list[FirewallRule]]:
    chains: dict[tuple, list[FirewallRule]] = defaultdict(list)
    for item in config.firewall_rules:
        if not item.disabled and item.chain:
            chains[item.family, item.table, item.chain].append(item)
    return chains


def _ends_chain(item: FirewallRule, chains: dict[tuple, list[FirewallRule]]) -> bool:
    """Whether a packet that matches never reaches the next rule."""
    if item.action in _DENY | _NAT_ACTIONS | {"accept", "return"}:
        return True
    if item.action in _MARKS:
        return item.parameters.get("passthrough") == "no"
    if item.action == "jump":
        # The target must decide every packet: no way back before a catch-all rule.
        for inner in chains.get((item.family, item.table, item.parameters.get("jump-target")), ()):
            if inner.action in ("return", "jump"):
                return False
            if not inner.matchers and inner.fully_understood and _ends_chain(inner, {}):
                return True
    return False


@rule("FW-001", "Firewall rule that can never match")
def shadowed(config: RouterConfig, topology: Topology):
    coverage = Coverage(config, topology)
    chains = active_chains(config)
    for items in chains.values():
        blockers: list[FirewallRule] = []
        for item in items:
            first = next((b for b in blockers if coverage.covers(b, item)), None)
            if first is None:
                if item.order_certain and not item.export_notes and _ends_chain(item, chains):
                    blockers.append(item)
                continue
            if item.action in _DENY and first.action == "accept":
                severity, effect = Severity.HIGH, "Traffic it should block is accepted."
            elif item.action in _DENY and first.action in _DENY or (
                item.action == first.action and item.parameters == first.parameters
            ):
                severity, effect = Severity.LOW, "It is redundant."
            else:
                severity, effect = Severity.MEDIUM, "It has no effect."
            yield Issue(
                f"{label(item)} never matches",
                severity,
                f"Every packet it describes is already handled by {label(first)} ({first.action}). {effect}",
                (first, item),
                "Move the more specific rule up, or remove it.",
            )


# --- Exposure --------------------------------------------------------------

#: name -> (port, severity if reachable from the internet, enabled by default)
_SERVICES = {
    "ftp": (21, Severity.CRITICAL, True),
    "ssh": (22, Severity.HIGH, True),
    "telnet": (23, Severity.CRITICAL, True),
    "www": (80, Severity.CRITICAL, True),
    "www-ssl": (443, Severity.HIGH, False),
    "winbox": (8291, Severity.CRITICAL, True),
    "api": (8728, Severity.CRITICAL, True),
    "api-ssl": (8729, Severity.HIGH, True),
}


def _services(config: RouterConfig, source):
    """Yield (name, protocol, port, severity, entities, stated) of running services."""
    stated = {s.name: s for s in config.services}
    for name, (port, severity, default) in _SERVICES.items():
        item = stated.get(name)
        if item is None:
            if default:
                yield name, "tcp", port, severity, (), False
        elif not item.disabled and (not item.allowed or any(source.version == a.version and source in a for a in item.allowed)):
            yield name, "tcp", item.port or port, severity, (item,), True
    for menu, key, name, protocol, port, severity in (
        ("/ip dns", "allow-remote-requests", "DNS resolver", "udp", 53, Severity.HIGH),
        ("/snmp", "enabled", "SNMP", "udp", 161, Severity.HIGH),
        ("/ip proxy", "enabled", "web proxy", "tcp", 8080, Severity.CRITICAL),
        ("/ip socks", "enabled", "SOCKS proxy", "tcp", 1080, Severity.CRITICAL),
    ):
        item = config.settings.get(menu)
        if item and item.values.get(key) == "yes":
            text = item.values.get("port", "")
            yield name, protocol, int(text) if text.isdecimal() and int(text) < 65536 else port, severity, (item,), True


@rule("FW-002", "Router services reachable from the internet")
def exposed_services(config: RouterConfig, topology: Topology):
    perimeter = Perimeter(config, topology)
    for family, doors in perimeter.doors.items():
        for door in doors:
            # Services the export mentions are certain; the others run only if the
            # factory default is "enabled", which MikroTik does not document clearly.
            reachable: dict[bool, list] = {True: [], False: []}
            for name, protocol, port, level, items, stated in _services(config, perimeter.probe(family)):
                result = perimeter.from_internet(door, door.address, protocol=protocol, dst_port=port)
                if result and result.verdict is Verdict.ALLOW and result.path.chain == "input":
                    reachable[stated].append((f"{name} ({protocol} {port})", level, items, result))
            for stated, found in reachable.items():
                if not found:
                    continue
                results = [result for *_, result in found]
                entities = [*door.evidence]
                for _, _, items, result in found:
                    entities += [*items, *perimeter.acting_rules(result)]
                over = " over IPv6" if family == 6 else ""
                yield Issue(
                    f"Internet can reach {'' if stated else 'default '}router services through {door.interface}{over}",
                    min((level for _, level, _, _ in found), key=lambda x: x.rank),
                    f"The firewall accepts new connections from any address to: {', '.join(text for text, *_ in found)}.",
                    tuple({id(x): x for x in entities if x.origins}.values()),
                    "Accept management only from trusted networks or a VPN, drop all other input, and disable unused services.",
                    (
                        *door.assumptions,
                        *(() if stated else ("These services are enabled; the export does not mention them, so they are at their default.",)),
                        *perimeter.assumptions(*results),
                    ),
                )


@rule("FW-003", "Internal networks open to the internet side")
def exposed_networks(config: RouterConfig, topology: Topology):
    perimeter = Perimeter(config, topology)
    transit = any(not c.disabled and (c.local_role or "").startswith("ebgp") for c in config.bgp_connections)
    for family, doors in perimeter.doors.items():
        for door in doors:
            open_to: dict[bool, list] = {True: [], False: []}
            for network, host in perimeter.inner_networks(family):
                result = perimeter.from_internet(door, host, dst_port=445)
                if result and result.verdict is Verdict.ALLOW and result.path.chain == "forward" and not result.path.assumptions:
                    open_to[is_private(host)].append((network, result))
            for private, items in open_to.items():
                # A BGP router is expected to pass traffic for its public networks.
                if not items or (transit and not private):
                    continue
                names = ", ".join(dict.fromkeys(str(n.prefix) for n, _ in items))
                results = [r for _, r in items]
                if private:
                    why = "Private addresses are not routed on the internet, but a device in the provider's network can send to them."
                    extra = ("The provider's network does not filter such traffic.",)
                else:
                    why = "The addresses are public, so anyone can open connections to these hosts."
                    extra = (*door.assumptions, "These hosts are not all meant to be public servers.")
                yield Issue(
                    f"No firewall protection from {door.interface} to {names}",
                    Severity.MEDIUM if private else Severity.HIGH,
                    f"New connections arriving on {door.interface} are forwarded to {names}. {why}",
                    (*door.evidence, *(n.address for n, _ in items), *(x for r in results for x in perimeter.acting_rules(r))),
                    "In chain forward, drop new connections from the uplink that are not port forwards.",
                    (*extra, *perimeter.assumptions(*results)),
                )


@rule("FW-004", "Replies are dropped")
def replies_dropped(config: RouterConfig, topology: Topology):
    perimeter = Perimeter(config, topology)
    outside = perimeter.probe(4)
    for door in perimeter.doors[4]:
        blocked = []
        for network, host in perimeter.inner_networks(4):
            request = perimeter.run(Packet(host, outside, "tcp", 50000, 443, in_interface=network.interface))
            if not request or request.verdict is not Verdict.ALLOW or request.path.out_interface != door.interface:
                continue
            reply = perimeter.from_internet(door, host, src_port=443, dst_port=50000, connection_state="established")
            if reply and reply.verdict is Verdict.DENY and reply.path.chain == "forward":
                blocked.append((network, reply))
        if blocked:
            names = ", ".join(str(n.prefix) for n, _ in blocked)
            yield Issue(
                f"Replies from {door.interface} to {names} are dropped",
                Severity.HIGH,
                "New web connections to the internet are allowed out, but packets of established connections are not let back in.",
                (*(n.address for n, _ in blocked), *(x for _, r in blocked for x in perimeter.acting_rules(r))),
                "Accept connection-state=established,related near the top of chain forward.",
                perimeter.assumptions(*(r for _, r in blocked)),
            )
        reply = perimeter.from_internet(door, door.address, src_port=443, dst_port=50000, connection_state="established")
        if reply and reply.verdict is Verdict.DENY and reply.path.chain == "input":
            yield Issue(
                f"Replies to the router itself are dropped on {door.interface}",
                Severity.MEDIUM,
                "Chain input does not accept established connections, so the router's own requests get no answer.",
                (*door.evidence, *perimeter.acting_rules(reply)),
                "Accept connection-state=established,related near the top of chain input.",
                ("No narrower rule accepts the replies the router needs.", *perimeter.assumptions(reply)),
            )


# --- Suspicious rules ------------------------------------------------------


@rule("FW-005", "Jump to a missing chain, or a chain nobody uses")
def chain_links(config: RouterConfig, topology: Topology):
    chains = active_chains(config)
    used = set()
    for items in chains.values():
        for item in items:
            if item.action != "jump":
                continue
            target = item.parameters.get("jump-target")
            used.add((item.family, item.table, target))
            if target and "$" not in target and (item.family, item.table, target) not in chains:
                yield Issue(
                    f"{label(item)} jumps to empty chain {target}",
                    Severity.MEDIUM,
                    f"No enabled rule exists in chain {target}, so the jump does nothing.",
                    (item,),
                    "Correct the chain name or add the missing rules.",
                )
    for key, items in chains.items():
        # Services such as Hotspot add their own jumps to chains with these names.
        if key[2] not in _BUILT_IN and key not in used and not key[2].startswith(("hs-", "hotspot", "pre-hs")):
            yield Issue(
                f"Chain {key[2]} in {key[1]} is never used",
                Severity.LOW,
                f"No enabled rule jumps to it, so its {len(items)} rule{'s' if len(items) > 1 else ''} never run.",
                tuple(items),
                "Add the jump, or remove the chain.",
            )


@rule("FW-006", "Rule uses an empty list")
def empty_lists(config: RouterConfig, topology: Topology):
    have = {(e.family, e.list) for e in config.address_lists if not e.disabled}
    have |= {(r.family, r.parameters.get("address-list")) for r in config.firewall_rules if r.action.startswith("add-")}
    grouped: dict[tuple, list[FirewallRule]] = defaultdict(list)
    for items in active_chains(config).values():
        for item in items:
            for key, matcher in item.matchers.items():
                if not matcher.known:
                    continue
                if key in ("src-address-list", "dst-address-list") and (item.family, matcher.value) not in have:
                    grouped["address", matcher.value, matcher.negated].append(item)
                elif key in ("in-interface-list", "out-interface-list"):
                    zone = topology.zones.get(matcher.value)
                    if matcher.value != "none" and (zone is None or (zone.complete and not zone.members)):
                        grouped["interface", matcher.value, matcher.negated].append(item)
    for (kind, name, negated), items in grouped.items():
        effect = "the condition is always true" if negated else "these rules never match"
        yield Issue(
            f"{kind.capitalize()} list {name} is empty but used by {len(items)} rule{'s' if len(items) > 1 else ''}",
            Severity.MEDIUM,
            f"The list has no enabled members, so {effect}.",
            tuple(items),
            "Add the intended members, or correct the list name.",
            ("Nothing fills the list at run time (scripts, DHCP, PPP or users).",) if kind == "address" else (),
        )


@rule("FW-007", "FastTrack bypasses other rules")
def fasttrack(config: RouterConfig, topology: Topology):
    fast = [r for r in config.rules("filter") if r.action == "fasttrack-connection" and not r.disabled]
    marks = [
        r
        for r in config.rules("mangle")
        if not r.disabled and r.action in ("mark-packet", "mark-routing") and r.chain in ("prerouting", "forward", "postrouting")
    ]
    if fast and marks and not any("connection-mark" in r.matchers for r in fast):
        yield Issue(
            "FastTrack skips mangle rules",
            Severity.MEDIUM,
            f"Fasttracked connections bypass mangle, so {len(marks)} marking rule{'s' if len(marks) > 1 else ''} "
            "see only part of the traffic. Queues or routes based on these marks become unreliable.",
            (*fast, *marks),
            "Exclude marked connections from FastTrack, for example with connection-mark=no-mark.",
            ("Traffic that needs the marks is also fasttracked.",),
        )
