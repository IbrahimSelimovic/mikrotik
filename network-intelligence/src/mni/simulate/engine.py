"""Follows one packet through the router.

Stage order is MikroTik's "Packet Flow in RouterOS":

    in:       raw prerouting, mangle prerouting, dstnat, ROUTING
    forward:  mangle forward, filter forward, mangle postrouting, srcnat
    input:    mangle input, filter input
    output:   ROUTING, raw output, mangle output, nat output, filter output,
              routing adjustment, mangle postrouting, srcnat

When a rule may or may not match, both possibilities are followed. The verdict is
certain only if all of them end the same way.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace

from ..model.config import RouterConfig
from ..model.entities import FirewallRule
from ..model.values import AddressRange, parse_address_range, parse_int_ranges
from ..topology import ConnectedNetwork, State, Topology, build_topology
from .matching import Flow, RuleMatcher, protocol_number, single_address
from .model import Packet, Path, SimulationError, SimulationResult, Verdict

_MAX_FLOWS = 64
_MAX_DEPTH = 16
_MAX_WORK = 50_000  # rule evaluations per packet; a normal one needs one per rule
_STATES = {"new", "established", "related", "invalid", "untracked"}
#: Default of `policy-rules` in /routing settings.
_POLICY_ORDER = ("mangle", "vrf-lookup", "vrf-unreach", "local", "user", "main")


@dataclass(slots=True)
class _Run:
    """State of one simulation."""

    paths: list[Path] = field(default_factory=list)
    conditions: dict[str, None] = field(default_factory=dict)
    notes: dict[str, None] = field(default_factory=dict)
    overflow: bool = False
    work: int = 0


@dataclass(slots=True)
class _Exits:
    """Flows leaving a chain: done with the table, or back to the caller."""

    accepted: list[Flow] = field(default_factory=list)
    returned: list[Flow] = field(default_factory=list)


def simulate(config: RouterConfig, packet: Packet, topology: Topology | None = None) -> SimulationResult:
    return Simulator(config, topology).run(packet)


class Simulator:
    """Reusable: build once, then run any number of packets."""

    def __init__(self, config: RouterConfig, topology: Topology | None = None) -> None:
        self.config = config
        self.topology = topology or build_topology(config)
        self.matcher = RuleMatcher(config, self.topology)
        self.chains: dict[tuple, list[FirewallRule]] = {}
        for rule in config.firewall_rules:
            if not rule.disabled and rule.chain:
                self.chains.setdefault((rule.family, rule.table, rule.chain), []).append(rule)
        self._run = _Run()

    # -- entry --------------------------------------------------------------

    def run(self, packet: Packet) -> SimulationResult:
        self._run = run = _Run()
        flow = self._start(packet)
        self._config_conditions(flow)
        if packet.from_router:
            self._output(flow)
        else:
            self._arrive(flow)

        paths = sorted(run.paths, key=lambda p: len(p.assumptions))
        verdicts = {p.verdict for p in paths}
        agreed = len(verdicts) == 1 and not run.overflow
        verdict = verdicts.pop() if agreed else Verdict.UNDETERMINED
        if not paths:  # only possible when the work limit cut every path short
            end = Path(verdict, "Not decided within the work limit.", flow.steps, (), "", flow.in_interface, None,
                       str(flow.src), str(flow.dst), flow.src_port, flow.dst_port)  # fmt: skip
            paths = [end]
        reasons: dict[str, None] = {}
        if verdict is Verdict.UNDETERMINED:
            if run.overflow:
                reasons["Too many undecided rules; not every possibility was followed."] = None
            for path in paths:
                if path.verdict is Verdict.UNDETERMINED:
                    reasons[path.reason] = None
                reasons.update(dict.fromkeys(a.rsplit(": assumed", 1)[0] for a in path.assumptions))
        return SimulationResult(packet, verdict, tuple(paths), tuple(reasons), tuple(run.conditions), tuple(run.notes))

    def _start(self, packet: Packet) -> Flow:
        if packet.src.version != packet.dst.version:
            raise SimulationError("source and destination must be of the same IP version")
        protocol = protocol_number(packet.protocol)
        if protocol is None:
            raise SimulationError(f"unknown protocol {packet.protocol!r}")
        if packet.connection_state not in _STATES:
            raise SimulationError(f"unknown connection state {packet.connection_state!r}")
        flow = Flow(
            packet.src, packet.dst, protocol, packet.src_port, packet.dst_port, packet.icmp_type, packet.icmp_code,
            packet.connection_state, connection_mark="no-mark" if packet.connection_state == "new" else None,
        )  # fmt: skip
        if packet.from_router:
            if packet.in_interface:
                raise SimulationError("a packet from the router has no arrival interface")
            return flow
        interface, port = self._arrival(packet)
        return replace(flow, in_interface=interface, in_port=port)

    def _config_conditions(self, flow: Flow) -> None:
        if self.config.is_partial:
            self._condition("The parts of the export that could not be read do not affect this packet.")
        family = "/ip" if flow.src.version == 4 else "/ipv6"
        for d in self.config.diagnostics:
            if d.code in ("unresolved-target", "script") and d.menu.startswith((f"{family} firewall", f"{family} route", "/routing")):
                self._condition(f"Commands in {d.menu} that could not be evaluated do not affect this packet.")
        for rule in self.config.firewall_rules:
            if rule.family == flow.src.version and not rule.disabled:
                if not rule.order_certain:
                    self._condition(f"Rules in {family} firewall {rule.table} are in the listed order.")
                if not rule.chain:
                    self._condition(f"{_where(rule)} has no readable chain and does not affect this packet.")

    def _condition(self, text: str) -> None:
        self._run.conditions[text] = None

    def _note(self, text: str) -> None:
        self._run.notes[text] = None

    # -- arrival ------------------------------------------------------------

    def _arrival(self, packet: Packet) -> tuple[str, str | None]:
        """The layer 3 interface a packet arrives on, and the bridge port if given."""
        t, name = self.topology, packet.in_interface
        if name is None:
            return self._guess_arrival(packet), None
        if t.interface_states.get(name) is None:
            raise SimulationError(f"interface {name!r} is not in this configuration")
        if t.interface_states[name] is State.INACTIVE:
            raise SimulationError(f"interface {name!r} is disabled")
        if name not in t.masters:
            return name, None
        # A bridge port: the packet reaches whichever interface serves its segment.
        options = [
            user
            for segment in t.segments.values()
            for member in segment.members
            if member.interface == name
            for user in segment.router_interfaces
        ]
        fitting = [o for o in options if any(n.interface == o and packet.src in n.prefix for n in self._live() if n.prefix.version == packet.src.version)]
        choice = fitting or options
        if not choice:
            if name in t.masters and t.masters[name] not in {b.name for b in self.config.bridges}:
                return t.master_of(name), None  # bond member
            raise SimulationError(f"no router interface serves the segment of port {name!r}")
        return choice[0], name

    def _live(self) -> list[ConnectedNetwork]:
        return [n for n in self.topology.networks if n.state is not State.INACTIVE and n.interface]

    def _guess_arrival(self, packet: Packet) -> str:
        found = [n for n in self._live() if n.prefix.version == packet.src.version and packet.src in n.prefix]
        if found:
            best = max(n.prefix.prefixlen for n in found)
            names = list(dict.fromkeys(n.interface for n in found if n.prefix.prefixlen == best))
        else:
            result = self.topology.lookup(packet.src)
            names = [h.interface for r in result.routes for h in r.hops if h.usable and h.interface]
            names = list(dict.fromkeys(names or [u.interface for u in self.topology.uplinks if u.table == "main"]))
        if len(names) != 1:
            hint = f" (candidates: {', '.join(names)})" if names else ""
            raise SimulationError(f"cannot tell where {packet.src} arrives; give the interface{hint}")
        self._note(f"Arrival interface {names[0]} was derived from the source address.")
        return names[0]

    def _arrive(self, flow: Flow) -> None:
        flow = flow.step("arrival", f"Received on {flow.in_interface}" + (f" (port {flow.in_port})" if flow.in_port else ""))
        for flow in self._reverse_path(flow):
            for flow in self._table("raw", "prerouting", [flow]):
                for flow in self._table("mangle", "prerouting", [flow]):
                    for flow in self._nat("dstnat", flow):
                        self._route(flow, self._routed)

    def _reverse_path(self, flow: Flow) -> Iterable[Flow]:
        mode = self._settings(flow).get("rp-filter", "no")
        if mode not in ("loose", "strict") or flow.src.version == 6:
            return [flow]
        result = self.topology.lookup(flow.src, self.topology.table_of(flow.in_interface or ""))
        if not result.certain:
            self._condition(f"Reverse path filtering ({mode}) accepts the source address.")
            return [flow]
        if result.network:
            back = {result.network.interface}
        else:
            back = {h.interface for r in result.routes for h in r.hops if h.usable}
        if result.kind == "none" or (mode == "strict" and flow.in_interface not in back):
            self._end(flow, Verdict.DENY, f"Dropped by reverse path filtering ({mode}).", "")
            return []
        return [flow]

    def _settings(self, flow: Flow) -> dict[str, str]:
        return self.config.ip_settings if flow.src.version == 4 else self.config.ipv6_settings

    # -- routing decision ---------------------------------------------------

    def _route(self, flow: Flow, then: Callable[[Flow], None]) -> None:
        """Walk the policy steps until one decides, then continue with `then`."""
        order = self.config.routing_settings.get("policy-rules")
        self._policy(flow, tuple(order.split(",")) if order else _POLICY_ORDER, then)

    def _policy(self, flow: Flow, order: tuple[str, ...], then: Callable[[Flow], None]) -> None:
        t = self.topology
        vrf = t.table_of(flow.in_interface) if flow.in_interface else "main"
        for position, name in enumerate(order):
            if name == "mangle" and flow.routing_mark:
                if self._try_table(flow, flow.routing_mark, "routing mark", then):
                    return
                self._condition(f"A packet with no route in marked table {flow.routing_mark} continues with the next policy step.")
            elif name == "vrf-lookup" and vrf != "main":
                if self._try_table(flow, vrf, "VRF", then):
                    return
            elif name == "vrf-unreach" and vrf != "main":
                self._no_route(flow, vrf)
                return
            elif name == "local":
                if self._is_local(flow, "main"):
                    then(flow.step("routing", f"{flow.dst} belongs to the router"))
                    return
            elif name == "user":
                if self._routing_rules(flow, order[position + 1 :], then):
                    return
            elif name == "main":
                if self._try_table(flow, "main", "", then):
                    return
        self._no_route(flow, "main")

    def _is_local(self, flow: Flow, table: str) -> bool:
        if flow.dst.is_multicast or flow.dst in self.matcher.broadcasts:
            return True
        network = self.matcher.local.get(flow.dst)
        return any(n.table == table and n.address.address.ip == flow.dst for n in self._live()) if network else False

    def _routing_rules(self, flow: Flow, rest: tuple[str, ...], then: Callable[[Flow], None]) -> bool:
        for rule in self.config.routing_rules:
            if rule.disabled:
                continue
            checks = (
                (rule.source, lambda p: p.version == flow.src.version and flow.src in p),
                (rule.destination, lambda p: p.version == flow.dst.version and flow.dst in p),
                (rule.interface, lambda name: name == flow.in_interface),
                (rule.routing_mark, lambda mark: mark == flow.routing_mark),
            )
            if any(wanted is not None and not test(wanted) for wanted, test in checks):
                continue
            label = f"Routing rule {rule.index}"
            if not rule.complete or rule.unmodelled:
                self._end(flow, Verdict.UNDETERMINED, f"{label} uses conditions that cannot be evaluated.", "")
                return True
            if rule.action in ("drop", "unreachable"):
                self._end(flow, Verdict.DENY, f"{label}: {rule.action}.", "")
                return True
            if rule.action not in ("lookup", "lookup-only-in-table"):
                self._end(flow, Verdict.UNDETERMINED, f"{label} has unknown action {rule.action}.", "")
                return True
            table = rule.table or "main"
            if self._try_table(flow, table, label, then):
                return True
            if rule.action == "lookup-only-in-table":
                self._no_route(flow, table)
                return True
        return False

    def _try_table(self, flow: Flow, table: str, why: str, then: Callable[[Flow], None]) -> bool:
        """Route by one table. False if it has no matching route."""
        t = self.topology
        if table not in t.tables:
            return False
        if table != "main" and self._is_local(flow, table):
            then(flow.step("routing", f"{flow.dst} belongs to the router (table {table})"))
            return True
        result = t.lookup(flow.dst, table)
        label = f"table {table}" + (f", {why}" if why else "")
        unsettled = [r for r in result.reasons if "unknown" in r]
        if unsettled:
            self._end(flow, Verdict.UNDETERMINED, f"Route to {flow.dst} ({label}) is undecided: {unsettled[0]}.", "")
            return True
        sources = [s for s in t.dynamic_sources if s.table == table and s.family == flow.dst.version]
        if result.kind == "local":
            return False  # left to the "local" policy step
        if flow.dst in self.matcher.local and table != "main":
            self._note(f"{flow.dst} is the router's own address, but {why or 'the table'} sends the packet elsewhere.")
        if result.kind == "none":
            defaults = [s for s in sources if s.adds_default_route and s.interface]
            if defaults:
                nearest = min(s.distance or 1 for s in defaults)
                for source in (s for s in defaults if (s.distance or 1) == nearest):
                    self._condition(f"{source.interface} is up and received a default route ({source.kind}).")
                    then(self._leave(flow, source.interface, f"Default route from {source.kind} ({label})"))
                return True
            if any(s.adds_any_route for s in sources):
                kinds = ", ".join(sorted({s.kind for s in sources if s.adds_any_route}))
                self._end(flow, Verdict.UNDETERMINED, f"No configured route to {flow.dst}; {kinds} may provide one.", "")
                return True
            return False
        for reason in result.reasons:
            self._condition(f"No better route to {flow.dst} exists at run time ({reason}).")
        if result.kind == "connected":
            then(self._leave(flow, result.network.interface, f"{result.network.prefix} is connected ({label})"))
            return True
        if result.kind == "blackhole":
            self._end(flow, Verdict.DENY, f"Blackhole route {result.routes[0].route.destination} ({label}).", "")
            return True
        hops = [(item.route, h) for item in result.routes for h in item.hops if h.usable and h.interface]
        exits = {h.interface: (route, h) for route, h in reversed(hops)}
        if not exits:
            self._end(flow, Verdict.UNDETERMINED, f"The exit interface for {flow.dst} is not known.", "")
            return True
        for interface, (route, hop) in exits.items():
            branch = self._leave(flow, interface, f"{route.destination} via {hop.gateway.raw} ({label})")
            if len(exits) > 1:
                branch = branch.assume(f"Load balancing over {', '.join(sorted(exits))}: assumed {interface}")
            then(branch)
        return True

    @staticmethod
    def _leave(flow: Flow, interface: str | None, text: str) -> Flow:
        return replace(flow, out_interface=interface).step("routing", f"{text}, out {interface}")

    def _no_route(self, flow: Flow, table: str) -> None:
        self._end(flow, Verdict.DENY, f"No route to {flow.dst} in table {table}.", "")

    # -- after routing ------------------------------------------------------

    def _routed(self, flow: Flow) -> None:
        if flow.out_interface is None:
            for flow in self._table("mangle", "input", [flow], "input"):
                for flow in self._table("filter", "input", [flow], "input"):
                    self._note("Whether a service listens on the router is not checked.")
                    self._end(flow, Verdict.ALLOW, "Delivered to the router.", "input")
            return
        setting = "ip-forward" if flow.src.version == 4 else "forward"
        if self._settings(flow).get(setting) == "no":
            self._end(flow, Verdict.DENY, "IP forwarding is turned off.", "forward")
            return
        neighbours = any(n.interface == flow.in_interface and flow.dst in n.prefix for n in self._live() if n.prefix.version == flow.dst.version)
        if flow.out_interface == flow.in_interface and neighbours and not flow.dst_natted:
            self._note("Source and destination are behind the same interface; such hosts usually talk directly, without the router.")
        for flow in self._table("mangle", "forward", [flow], "forward"):
            for flow in self._table("filter", "forward", [flow], "forward"):
                self._postrouting(flow, "forward")

    def _output(self, flow: Flow) -> None:
        def routed(flow: Flow) -> None:
            if flow.out_interface is None:
                self._end(flow, Verdict.ALLOW, "Stays inside the router.", "output")
                return
            mark, target = flow.routing_mark, flow.dst
            for flow in self._table("raw", "output", [flow], "output"):
                for flow in self._table("mangle", "output", [flow], "output"):
                    for flow in self._nat("output", flow, "output"):
                        for flow in self._table("filter", "output", [flow], "output"):
                            if (flow.routing_mark, flow.dst) != (mark, target):
                                again = replace(flow, out_interface=None).step("routing", "Route is looked up again")
                                self._route(again, lambda f: self._postrouting(f, "output"))
                            else:
                                self._postrouting(flow, "output")

        self._route(flow.step("origin", "Sent by the router"), routed)

    def _postrouting(self, flow: Flow, chain: str) -> None:
        for flow in self._table("mangle", "postrouting", [flow], chain):
            for flow in self._nat("srcnat", flow, chain):
                self._end(flow, Verdict.ALLOW, f"Sent out through {flow.out_interface or 'the router itself'}.", chain)

    def _end(self, flow: Flow, verdict: Verdict, reason: str, chain: str) -> None:
        self._run.paths.append(
            Path(
                verdict, reason, flow.steps, flow.assumptions, chain, flow.in_interface, flow.out_interface,
                flow.new_src or str(flow.src), flow.new_dst or str(flow.dst),
                flow.new_src_port if flow.new_src_port is not None else flow.src_port, flow.dst_port,
            )  # fmt: skip
        )

    # -- firewall tables ----------------------------------------------------

    def _nat(self, chain: str, flow: Flow, path: str = "") -> list[Flow]:
        if flow.state == "untracked":
            return [flow]
        if flow.state != "new":
            if (flow.src.version, "nat", chain) in self.chains:
                self._note("NAT rules only see new connections; an existing translation is not simulated.")
            return [flow]
        return self._table("nat", chain, [flow], path)

    def _table(self, table: str, chain: str, flows: list[Flow], path: str = "") -> list[Flow]:
        """Run a built-in chain; return the flows that get through."""
        out: list[Flow] = []
        for flow in flows:
            exits = self._chain(table, chain, [flow], path, 0)
            policy = [
                f.step(f"{table} {chain}", "No rule decides; accepted by default") if table == "filter" else f
                for f in exits.returned
            ]
            out += exits.accepted + policy
        return self._merge(out)

    def _merge(self, flows: list[Flow]) -> list[Flow]:
        """Drop duplicates, so that undecided rules without effect cost nothing."""
        if len(flows) < 2:
            return flows
        best: dict[tuple, Flow] = {}
        for flow in flows:
            key = flow.identity()
            if key not in best or len(flow.assumptions) < len(best[key].assumptions):
                best[key] = flow
        if len(best) > _MAX_FLOWS:
            self._run.overflow = True
        return list(best.values())[:_MAX_FLOWS]

    def _chain(self, table: str, chain: str, flows: list[Flow], path: str, depth: int) -> _Exits:
        exits = _Exits()
        stage = f"{table} {chain}"
        if depth > _MAX_DEPTH:
            for flow in flows:
                self._end(flow, Verdict.UNDETERMINED, f"Chains jump to each other without end at {chain}.", path)
            return exits
        if not flows:
            return exits
        for rule in self.chains.get((flows[0].src.version, table, chain), ()):
            if not flows:
                break
            self._run.work += len(flows)
            if self._run.work > _MAX_WORK:
                self._run.overflow = True
                return _Exits()
            remaining: list[Flow] = []
            for flow in flows:
                result, unknown = self.matcher.match(rule, flow)
                if result is False:
                    remaining.append(flow)
                    continue
                if result is None:
                    question = f"{_where(rule)} depends on {unknown}"
                    remaining.append(flow.assume(f"{question}: assumed not to match"))
                    flow = flow.assume(f"{question}: assumed to match")
                self._apply(rule, flow, stage, path, depth, exits, remaining)
            flows = self._merge(remaining)
        exits.returned = self._merge(exits.returned + flows)
        exits.accepted = self._merge(exits.accepted)
        return exits

    def _apply(
        self, rule: FirewallRule, flow: Flow, stage: str, path: str, depth: int, exits: _Exits, remaining: list[Flow]
    ) -> None:
        """Carry out a matching rule: put the flow where it goes next."""
        action = rule.action
        flow = flow.step(stage, _describe(rule), rule)
        if action == "accept":
            exits.accepted.append(flow)
        elif action in ("drop", "reject", "tarpit"):
            self._end(flow, Verdict.DENY, f"{'Rejected' if action == 'reject' else 'Dropped'} by {_where(rule, lower=True)}.", path)
        elif action == "return":
            exits.returned.append(flow)
        elif action == "jump":
            target = rule.parameters.get("jump-target", "")
            inner = self._chain(rule.table, target, [flow], path, depth + 1)
            exits.accepted += inner.accepted
            remaining += inner.returned
        elif action in ("log", "passthrough") or action.startswith(("sniff", "change-", "set-", "strip-", "clear-")):
            self._continue(rule, flow, exits, remaining)
        elif action == "fasttrack-connection":
            self._note("The connection is fasttracked: later packets can skip filter and mangle rules.")
            remaining.append(flow)
        elif action in ("add-src-to-address-list", "add-dst-to-address-list"):
            address = flow.src if "src" in action else flow.dst
            entry = (rule.parameters.get("address-list", ""), address)
            remaining.append(replace(flow, added=flow.added | {entry}))
        elif action == "notrack":
            remaining.append(replace(flow, state="untracked"))
        elif action in _MARKS:
            attribute, parameter = _MARKS[action]
            mark = rule.parameters.get(parameter, "")
            if not mark or "$" in mark:
                self._end(flow, Verdict.UNDETERMINED, f"{_where(rule)} sets a mark that is not known.", path)
            else:
                empty = None if attribute == "routing_mark" else "no-mark"
                self._continue(rule, replace(flow, **{attribute: empty if mark == "no-mark" else mark}), exits, remaining)
        elif rule.table == "nat":
            exits.accepted += self._translate(rule, flow, stage, path)
        else:
            self._end(flow, Verdict.UNDETERMINED, f"{_where(rule)} has action {action}, which is not simulated.", path)

    @staticmethod
    def _continue(rule: FirewallRule, flow: Flow, exits: _Exits, remaining: list[Flow]) -> None:
        stops = rule.parameters.get("passthrough") == "no"
        (exits.accepted if stops else remaining).append(flow)

    # -- address translation ------------------------------------------------

    def _translate(self, rule: FirewallRule, flow: Flow, stage: str, path: str) -> list[Flow]:
        try:
            text = rule.parameters.get("to-addresses") or rule.parameters.get("to-address")
            target = parse_address_range(text) if text else None
            ports = parse_int_ranges(rule.parameters["to-ports"]) if rule.parameters.get("to-ports") else ()
        except ValueError:
            self._end(flow, Verdict.UNDETERMINED, f"{_where(rule)} has an unreadable translation.", path)
            return []
        if rule.action in ("masquerade", "src-nat", "same") or (rule.action == "netmap" and stage.endswith("srcnat")):
            return [self._translate_source(rule, flow, stage, target, ports)]
        if rule.action in ("dst-nat", "redirect", "netmap"):
            return self._translate_destination(rule, flow, stage, path, target, ports)
        self._end(flow, Verdict.UNDETERMINED, f"{_where(rule)} has action {rule.action}, which is not simulated.", path)
        return []

    def _translate_source(self, rule: FirewallRule, flow: Flow, stage: str, target: AddressRange | None, ports) -> Flow:
        if rule.action == "netmap" and target:
            new = str(_map(flow.src, target))
        elif target:
            new = str(target)
        else:
            own = [n for n in self._live() if n.interface == flow.out_interface and n.prefix.version == flow.src.version]
            new = str(own[0].address.address.ip) if own else f"address of {flow.out_interface}"
        port = ports[0].start if len(ports) == 1 and ports[0].start == ports[0].end else flow.new_src_port
        return replace(flow, new_src=new, new_src_port=port).step(stage, f"Source becomes {new}")

    def _translate_destination(
        self, rule: FirewallRule, flow: Flow, stage: str, path: str, target: AddressRange | None, ports
    ) -> list[Flow]:
        dst = flow.dst
        if rule.action == "redirect":
            own = [n for n in self._live() if n.interface == flow.in_interface and n.prefix.version == dst.version]
            if not own:
                self._end(flow, Verdict.UNDETERMINED, f"{_where(rule)} redirects to an address that is not known.", path)
                return []
            dst = own[0].address.address.ip
        elif target and target.start.version != dst.version:
            self._end(flow, Verdict.UNDETERMINED, f"{_where(rule)} translates to another IP version.", path)
            return []
        elif target and rule.action == "netmap":
            dst = _map(dst, target)
        elif target:
            dst = single_address(target)
            if dst is None:
                self._end(flow, Verdict.UNDETERMINED, f"{_where(rule)} spreads connections over {target}.", path)
                return []
        port = flow.dst_port
        if ports:
            if len(ports) > 1 or ports[0].start != ports[0].end:
                self._end(flow, Verdict.UNDETERMINED, f"{_where(rule)} translates to a range of ports.", path)
                return []
            port = ports[0].start
        shown = f"{dst} port {port}" if port is not None else str(dst)
        return [replace(flow, dst=dst, dst_port=port, dst_natted=True).step(stage, f"Destination becomes {shown}")]


_MARKS = {
    "mark-connection": ("connection_mark", "new-connection-mark"),
    "mark-packet": ("packet_mark", "new-packet-mark"),
    "mark-routing": ("routing_mark", "new-routing-mark"),
}


def _map(address, target: AddressRange):
    """1:1 mapping: keep the host part, replace the network part."""
    size = int(target.end) - int(target.start) + 1
    return target.start + int(address) % size


def _where(rule: FirewallRule, lower: bool = False) -> str:
    text = f"{rule.table} rule on line {rule.origins[0].line}" if rule.origins else f"{rule.table} rule {rule.index}"
    return text if lower else text[0].upper() + text[1:]


def _describe(rule: FirewallRule) -> str:
    parts = [f"{k}={m.raw}" for k, m in rule.matchers.items()] + [f"{k}={v}" for k, v in rule.unmodelled.items()]
    conditions = " ".join(parts) or "any packet"
    target = f" {rule.parameters['jump-target']}" if rule.action == "jump" and "jump-target" in rule.parameters else ""
    comment = f' "{rule.comment}"' if rule.comment else ""
    return f"{rule.action}{target}{comment} ({conditions})"
