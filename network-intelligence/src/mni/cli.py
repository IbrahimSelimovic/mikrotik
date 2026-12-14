"""Command line entry point. Reads export files and prints to stdout."""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from pathlib import Path

from .analysis import AuditResult, audit, double_nat_between
from .model.config import RouterConfig
from .model.findings import Certainty, Finding, Severity
from .model.source import DiagnosticLevel
from .parser import parse_file
from .report import build_report, render_html, render_pdf
from .serialize import to_jsonable
from .simulate import Packet, SimulationError, SimulationResult, Verdict, simulate
from .topology import State, Topology, build_topology


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mni", description="Offline analysis of RouterOS v7 exports.")
    commands = parser.add_subparsers(dest="command", required=True)
    parse = commands.add_parser("parse", help="parse an export and show what was understood")
    parse.add_argument("file")
    parse.add_argument("--json", action="store_true", help="print the full model (secrets masked)")
    parse.add_argument("--strict", action="store_true", help="exit with 1 if configuration data was lost")
    topology = commands.add_parser("topology", help="show segments, networks, routes and uplinks")
    topology.add_argument("file")
    topology.add_argument("--json", action="store_true", help="print the full topology")
    topology.set_defaults(strict=False)
    check = commands.add_parser("audit", help="report problems found in the configuration")
    check.add_argument("files", nargs="+", help="one export, or several from routers of the same network")
    check.add_argument("--json", action="store_true", help="print the findings as JSON")
    check.set_defaults(strict=False)
    report = commands.add_parser("report", help="write the audit as an HTML or PDF document")
    report.add_argument("files", nargs="+", help="one export, or several from routers of the same network")
    report.add_argument("--html", type=Path, help="HTML file to write")
    report.add_argument("--pdf", type=Path, help="PDF file to write")
    report.set_defaults(strict=False, json=False)
    flow = commands.add_parser("simulate", help="show what the router does with one packet")
    flow.add_argument("file")
    flow.add_argument("--src", required=True, type=ipaddress.ip_address, help="source address")
    flow.add_argument("--dst", required=True, type=ipaddress.ip_address, help="destination address")
    flow.add_argument("--protocol", default="tcp", help="name or number (default: tcp)")
    flow.add_argument("--port", type=_port, help="destination port")
    flow.add_argument("--src-port", type=_port)
    flow.add_argument("--icmp-type", type=int, help="default: echo request")
    flow.add_argument("--in", dest="interface", help="arrival interface or port (default: from the source address)")
    flow.add_argument("--state", default="new", help="connection state (default: new)")
    flow.add_argument("--from-router", action="store_true", help="the router itself sends the packet")
    flow.add_argument("--json", action="store_true", help="print the full result")
    flow.set_defaults(strict=False)
    options = parser.parse_args(argv)

    if options.command == "report" and (problem := _bad_outputs(options)):
        parser.error(problem)
    configs = []
    for name in getattr(options, "files", None) or [options.file]:
        try:
            configs.append(parse_file(name))
        except OSError as problem:
            print(f"mni: cannot read {name}: {problem.strerror}", file=sys.stderr)
            return 2
    config = configs[0]
    if options.command == "simulate":
        try:
            result, describe = simulate(config, _packet(options)), simulation_summary
        except SimulationError as problem:
            print(f"mni: {problem}", file=sys.stderr)
            return 2
    elif options.command == "topology":
        result, describe = build_topology(config), topology_summary
    elif options.command in ("audit", "report"):
        outcomes = [audit(c) for c in configs]
        shared = double_nat_between(outcomes) if len(outcomes) > 1 else []
        if options.command == "report":
            return _write_report(options, outcomes, shared)
        if len(outcomes) == 1:
            result = outcomes[0].findings
        else:
            result = {o.config.source_name: o.findings for o in outcomes} | {"between routers": shared}
        describe = lambda _: audit_report(outcomes, shared)  # noqa: E731
    else:
        result, describe = config, summary
    print(json.dumps(to_jsonable(result), indent=2) if options.json else describe(result))
    return 1 if options.strict and config.is_partial else 0


def _bad_outputs(options: argparse.Namespace) -> str | None:
    """Refuse anything that could overwrite an export."""
    if not options.html and not options.pdf:
        return "give --html FILE, --pdf FILE or both"
    inputs = {Path(f).resolve() for f in options.files}
    for path, suffixes in ((options.html, (".html", ".htm")), (options.pdf, (".pdf",))):
        if path and (path.suffix.lower() not in suffixes or path.resolve() in inputs):
            return f"the output {path} must be a {suffixes[0]} file"
    return None


def _write_report(options: argparse.Namespace, outcomes: list[AuditResult], shared: list[Finding]) -> int:
    document = build_report(outcomes, shared)
    for path, render in ((options.html, lambda: render_html(document).encode("utf-8")), (options.pdf, lambda: render_pdf(document))):
        if path:
            try:
                path.write_bytes(render())
            except OSError as problem:
                print(f"mni: cannot write {path}: {problem.strerror}", file=sys.stderr)
                return 2
            print(f"Wrote {path}")
    return 0


def _port(text: str) -> int:
    number = int(text)
    if not 0 <= number <= 65535:
        raise ValueError
    return number


def _packet(options: argparse.Namespace) -> Packet:
    kind, code = options.icmp_type, None
    if options.protocol in ("icmp", "icmpv6") and kind is None:
        kind, code = (8 if options.protocol == "icmp" else 128), 0
    return Packet(
        src=options.src,
        dst=options.dst,
        protocol=options.protocol,
        src_port=options.src_port,
        dst_port=options.port,
        icmp_type=kind,
        icmp_code=code,
        in_interface=options.interface,
        connection_state=options.state,
        from_router=options.from_router,
    )


def simulation_summary(result: SimulationResult) -> str:
    out = [result.verdict.value.upper() + (f": {result.path.reason}" if result.verdict is not Verdict.UNDETERMINED else "")]
    out += [f"  {reason}" for reason in result.reasons]
    shown = result.paths[:1] if result.verdict is not Verdict.UNDETERMINED else result.paths[:4]
    for number, path in enumerate(shown, 1):
        out += ["", "Path:" if len(shown) == 1 else f"Possibility {number}: {path.verdict.value}. {path.reason}"]
        out += [f"  If: {a}" for a in path.assumptions] if len(shown) > 1 else []
        for step in path.steps:
            out.append(f"  {step.stage:<19}{step.text}" + (f"  [line {step.origin.line}]" if step.origin else ""))
    if len(result.paths) > len(shown):
        out += ["", f"{len(result.paths) - len(shown)} more possibilities" + (
            " with the same verdict." if result.verdict is not Verdict.UNDETERMINED else ".")]  # fmt: skip
    if result.conditions:
        out += ["", "Provided that:"] + [f"  {c}" for c in result.conditions]
    if result.notes:
        out += ["", "Notes:"] + [f"  {n}" for n in result.notes]
    return "\n".join(out)


def summary(config: RouterConfig) -> str:
    meta = config.metadata
    counts = {
        "interfaces": len(config.interfaces),
        "bridge ports / VLANs": f"{len(config.bridge_ports)} / {len(config.bridge_vlans)}",
        "addresses": len(config.addresses),
        "DHCP servers": len(config.dhcp_servers),
        "routes": len(config.routes),
        "BGP connections": len(config.bgp_connections),
        "firewall rules": len(config.firewall_rules),
        "address list entries": len(config.address_lists),
    }
    out = [
        f"{config.identity or 'unnamed router'}: RouterOS {meta.version or 'unknown'}, {meta.model or 'unknown model'}",
        *(f"  {name:<22}{count}" for name, count in counts.items()),
    ]
    if config.unmodelled_menus:
        out += ["", "Not interpreted: " + ", ".join(config.unmodelled_menus)]
    if config.unresolved:
        out += ["", "Unresolved interface references:"]
        out += [
            f"  line {u.origin.line}: {u.used_by} = {u.name}" + (" (deleted object)" if u.deleted_object else "")
            for u in config.unresolved
        ]
    if config.diagnostics:
        errors = sum(d.level is DiagnosticLevel.ERROR for d in config.diagnostics)
        out += ["", f"Parser diagnostics ({errors} errors, {len(config.diagnostics)} total):"]
        out += [
            f"  line {d.line}: {d.level.value}: {d.message}" + (f" [{d.menu}]" if d.menu else "")
            for d in config.diagnostics
        ]
    return "\n".join(out)


def topology_summary(t: Topology) -> str:
    out = ["Segments (T = tagged):"]
    for segment in t.segments.values():
        members = ", ".join(m.interface + (" T" if m.tagged else "") for m in segment.members)
        out.append(f"  {str(segment.key):<24}{members}")
    for trunk in t.trunks:
        out.append(f"  {trunk.bridge}:{trunk.vlan_ids}  trunk only: {', '.join(trunk.tagged)}")

    def status(state: State, reason: str) -> str:
        return "" if state is State.ACTIVE else f"  [{state.value}: {reason}]"

    out += ["", "Connected networks:"]
    for n in t.networks:
        table = "" if n.table == "main" else f" table {n.table}"
        out.append(f"  {str(n.prefix):<24}{n.interface or '?'}{table}{status(n.state, n.reason)}")
    out += ["", "Static routes:"]
    for item in t.routes:
        hops = [h.gateway.raw + (f" -> {h.interface}" if h.interface else f" ({h.reason})") for h in item.hops]
        target = "blackhole" if item.route.blackhole else ", ".join(hops) or "no gateway"
        table = "" if item.route.routing_table == "main" else f" table {item.route.routing_table}"
        out.append(f"  {str(item.route.destination):<24}{target}{table}{status(item.state, item.reason)}")
    if t.uplinks:
        out += ["", "Uplinks (default route):"]
        out += [f"  {u.interface} ({u.source}, table {u.table})" + ("" if u.certain else " possible") for u in t.uplinks]
    zones = [z for name, z in t.zones.items() if name not in ("all", "none", "static", "dynamic")]
    if zones:
        out += ["", "Interface lists:"]
        out += [f"  {z.name:<24}{', '.join(sorted(z.members)) or 'empty'}" for z in zones]
    if t.gaps:
        out += ["", "Not determined by the export:"]
        out += [f"  {f'line {g.origin.line}: ' if g.origin else ''}{g.subject}: {g.message}" for g in t.gaps]
    return "\n".join(out)


def audit_report(outcomes: list[AuditResult], shared: list[Finding]) -> str:
    if len(outcomes) == 1:
        return audit_summary(outcomes[0])
    parts = [f"=== {o.config.identity or 'unnamed'} ({o.config.source_name})\n{audit_summary(o)}" for o in outcomes]
    parts.append("=== Between routers\n" + _finding_list(shared))
    return "\n\n".join(parts)


def audit_summary(result: AuditResult) -> str:
    out = [_finding_list(result.findings)]
    if result.config.is_partial:
        out += ["", "Parts of the export could not be read. Run 'mni parse' for details."]
    if count := len(result.topology.gaps):
        out += ["", f"The export leaves {count} point{'' if count == 1 else 's'} open. Run 'mni topology' for details."]
    return "\n".join(out)


def _finding_list(findings: list[Finding]) -> str:
    confirmed = sum(f.certainty is Certainty.CONFIRMED for f in findings)
    out = [f"{len(findings)} finding{'' if len(findings) == 1 else 's'}: {confirmed} confirmed, {len(findings) - confirmed} potential"]
    for severity in Severity:
        for f in (f for f in findings if f.severity is severity):
            out += ["", f"{severity.value.upper()} [{f.certainty.value}] {f.title}  ({f.rule_id})", f"  {f.description}"]
            out.append("  Where: " + "; ".join(map(str, f.evidence)))
            if f.recommendation:
                out.append(f"  Advice: {f.recommendation}")
            out += [f"  Assumes: {a}" for a in f.assumptions]
    return "\n".join(out)


if __name__ == "__main__":
    sys.exit(main())
