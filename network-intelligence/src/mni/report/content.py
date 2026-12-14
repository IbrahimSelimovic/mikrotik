"""What the report says, independent of how it looks.

Both renderers show exactly these blocks, so HTML and PDF cannot disagree.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import PurePath

from ..analysis import RULES, AuditResult
from ..model.config import RouterConfig
from ..model.findings import Certainty, Finding, Severity
from ..model.source import DiagnosticLevel
from ..topology import State

_BUILT_IN_LISTS = {"all", "none", "static", "dynamic"}
_MAX_EXCERPT = 400
_MAX_EVIDENCE = 8
_MAX_DIAGRAM = 14


@dataclass(frozen=True, slots=True)
class Text:
    text: str


@dataclass(frozen=True, slots=True)
class Notice:
    """Something the reader must not miss."""

    text: str


@dataclass(frozen=True, slots=True)
class Table:
    headers: tuple[str, ...]
    rows: tuple[tuple[str, ...], ...]
    widths: tuple[int, ...]  # relative


@dataclass(frozen=True, slots=True)
class Evidence:
    where: str
    excerpt: str


@dataclass(frozen=True, slots=True)
class FindingBlock:
    finding: Finding
    evidence: tuple[Evidence, ...]
    omitted: int = 0


@dataclass(frozen=True, slots=True)
class Node:
    label: str
    detail: str
    severity: Severity | None = None


@dataclass(frozen=True, slots=True)
class Diagram:
    uplinks: tuple[Node, ...]
    router: str
    networks: tuple[Node, ...]


Block = Text | Notice | Table | FindingBlock | Diagram


@dataclass(frozen=True, slots=True)
class Section:
    title: str
    blocks: tuple[Block, ...]
    level: int = 2


@dataclass(frozen=True, slots=True)
class Report:
    title: str
    facts: tuple[tuple[str, str], ...]
    conclusion: str
    notices: tuple[str, ...]
    #: certainty -> number of findings per severity
    matrix: dict[Certainty, dict[Severity, int]] = field(default_factory=dict)
    sections: tuple[Section, ...] = ()


def build_report(
    results: list[AuditResult], shared: list[Finding] | None = None, created: datetime | None = None
) -> Report:
    """`shared` holds findings between routers (`double_nat_between`)."""
    shared = shared or []
    findings = [f for r in results for f in r.findings] + shared
    several = len(results) > 1
    names = [_name(r.config) for r in results]
    matrix = {
        c: {s: sum(f.certainty is c and f.severity is s for f in findings) for s in Severity} for c in Certainty
    }

    facts = [("Created", (created or datetime.now()).strftime("%Y-%m-%d %H:%M"))]
    for result in results:
        facts += _facts(result.config, f"{_name(result.config)}: " if several else "")
    notices = tuple(
        f"{_name(r.config)}: " * several + "parts of this export could not be read. Its findings are therefore "
        "potential at most, and other problems may have been missed. See the reading problems below."
        for r in results
        if r.config.is_partial
    )

    sections: list[Section] = []
    for result, name in zip(results, names):
        suffix = f": {name}" if several else ""
        if several:
            sections.append(Section(name, (), 1))
        sections += _finding_sections(result.findings, {"": result.config}, suffix)
        sections += _network_sections(result, suffix)
        sections += _open_sections(result, suffix)
    if several:
        sections.append(Section("Between the routers", (), 1))
        by_file = {r.config.source_name: r.config for r in results}
        sections += _finding_sections(shared, by_file, ": between routers")
    sections.append(_method())
    title = "Configuration audit: " + (names[0] if not several else f"{len(names)} routers")
    return Report(title, tuple(facts), _conclusion(findings), notices, matrix, tuple(sections))


def _name(config: RouterConfig) -> str:
    return config.identity or PurePath(config.source_name).name


def _facts(config: RouterConfig, prefix: str) -> list[tuple[str, str]]:
    # Serial number and software ID are left out: reports get passed around.
    meta = config.metadata
    facts = [
        (f"{prefix}File", PurePath(config.source_name).name),
        (f"{prefix}Device", ", ".join(x for x in (meta.model, meta.version and f"RouterOS {meta.version}") if x) or "unknown"),
    ]
    if meta.exported_at:
        facts.append((f"{prefix}Exported", meta.exported_at))
    if config.sha256:
        facts.append((f"{prefix}SHA-256", config.sha256))
    return facts


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}{'' if number == 1 else 's'}"


def _conclusion(findings: list[Finding]) -> str:
    if not findings:
        return (
            f"None of the {len(RULES)} checks found a problem. "
            "This does not prove that the configuration is secure; see what was not checked."
        )
    urgent = [f for f in findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]
    if not urgent:
        return f"No critical or high findings. {_count(len(findings), 'lesser finding')} should be reviewed."
    urgent.sort(key=lambda f: (f.severity.rank, f.certainty is Certainty.POTENTIAL))
    confirmed = sum(f.certainty is Certainty.CONFIRMED for f in urgent)
    return (
        f"{_count(len(urgent), 'critical or high finding')} need{'s' * (len(urgent) == 1)} attention first; "
        f"{confirmed} {'is' if confirmed == 1 else 'are'} confirmed. Start with: {urgent[0].title}."
    )


# --- Findings --------------------------------------------------------------


def _finding_sections(findings: list[Finding], configs: dict[str, RouterConfig], suffix: str) -> list[Section]:
    groups = (
        (Certainty.CONFIRMED, "Confirmed errors", "Provable from the export alone."),
        (Certainty.POTENTIAL, "Potential risks", "Real only if the stated assumptions hold. Check these before acting."),
    )
    out = []
    for certainty, title, intro in groups:
        chosen = [f for f in findings if f.certainty is certainty]
        blocks = [_finding_block(f, configs) for f in chosen]
        lead = Text(intro) if chosen else Text("None found.")
        out.append(Section(f"{title}{suffix}", (lead, *blocks)))
    return out


def _finding_block(finding: Finding, configs: dict[str, RouterConfig]) -> FindingBlock:
    evidence = []
    for origin in finding.evidence[:_MAX_EVIDENCE]:
        config = configs.get(origin.file)
        text = ""
        if config:
            # Excerpts are stored under the location without a file name.
            text = next((t for o, t in _at(config, origin.line) if o.menu == origin.menu), "")
        where = str(origin).replace(origin.file, PurePath(origin.file).name) if origin.file else str(origin)
        evidence.append(Evidence(where, text if len(text) <= _MAX_EXCERPT else text[:_MAX_EXCERPT] + " …"))
    return FindingBlock(finding, tuple(evidence), max(0, len(finding.evidence) - _MAX_EVIDENCE))


def _at(config: RouterConfig, line: int):
    return ((o, t) for o, t in config.excerpts.items() if o.line == line)


# --- Network ---------------------------------------------------------------


def _network_sections(result: AuditResult, suffix: str) -> list[Section]:
    t = result.topology
    blocks: list[Block] = []
    worst = _worst_by_line(result.findings)

    def severity(network) -> Severity | None:
        found = [worst[o.line] for o in network.address.origins if o.line in worst]
        return min(found, key=lambda s: s.rank, default=None)

    inner = [n for n in t.networks if n.state is not State.INACTIVE and n.interface not in {u.interface for u in t.uplinks}]
    def mark(nodes: dict, key, node: Node) -> None:
        """Several addresses may share a box; it shows the most severe finding."""
        old = nodes.get(key)
        if old is None or (node.severity and (old.severity is None or node.severity.rank < old.severity.rank)):
            nodes[key] = node

    own = {n.interface: n for n in t.networks}
    uplinks: dict = {}
    for u in t.uplinks:
        n = own.get(u.interface)
        mark(uplinks, u.interface, Node(u.interface, str(n.address.address) if n else f"address by {u.source}", severity(n) if n else None))
    boxes: dict = {}
    for n in inner:
        mark(boxes, (n.prefix, n.interface), Node(str(n.prefix), n.interface or "unknown interface", severity(n)))
    if boxes and len(boxes) <= _MAX_DIAGRAM and len(uplinks) <= _MAX_DIAGRAM:
        blocks.append(Diagram(tuple(uplinks.values()), _name(result.config), tuple(boxes.values())))
    if t.networks:
        rows = [
            (str(n.prefix), str(n.address.address.ip), n.interface or "unknown", str(n.segment or "none"), n.table, _state(n))
            for n in t.networks
        ]
        blocks.append(Table(("Network", "Router address", "Interface", "Segment", "Table", "State"), tuple(rows), (21, 18, 18, 17, 9, 17)))
    else:
        blocks.append(Text("The export contains no IP addresses."))
    sections = [Section(f"Networks{suffix}", tuple(blocks))]
    if t.routes:
        rows = []
        for item in t.routes:
            hops = [h.gateway.raw + (f" via {h.interface}" if h.interface and h.interface != h.gateway.raw else "") for h in item.hops]
            target = "blackhole" if item.route.blackhole else ", ".join(hops) or "none"
            rows.append((str(item.route.destination), target, str(item.route.distance), item.route.routing_table, _state(item)))
        table = Table(("Destination", "Gateway", "Distance", "Table", "State"), tuple(rows), (20, 34, 9, 11, 26))
        sections.append(Section(f"Static routes{suffix}", (table,)))
    zones = [z for z in t.zones.values() if z.name not in _BUILT_IN_LISTS]
    if zones:
        rows = [(z.name, ", ".join(sorted(z.members)) or "empty", "yes" if z.complete else "no") for z in zones]
        table = Table(("List", "Members", "Fully known"), tuple(rows), (20, 65, 15))
        sections.append(Section(f"Interface lists{suffix}", (table,)))
    return sections


def _state(item) -> str:
    return item.state.value + (f": {item.reason}" if item.reason else "")


def _worst_by_line(findings: list[Finding]) -> dict[int, Severity]:
    worst: dict[int, Severity] = {}
    for finding in findings:
        for origin in finding.evidence:
            if origin.menu.endswith("address") and (origin.line not in worst or finding.severity.rank < worst[origin.line].rank):
                worst[origin.line] = finding.severity
    return worst


# --- Limits ----------------------------------------------------------------


def _open_sections(result: AuditResult, suffix: str) -> list[Section]:
    out = []
    if gaps := result.topology.gaps:
        rows = tuple((f"line {g.origin.line}" if g.origin else "", g.subject, g.message) for g in gaps)
        out.append(Section(f"Not determined by the export{suffix}", (Table(("Where", "Subject", "Question"), rows, (12, 23, 65)),)))
    problems = [d for d in result.config.diagnostics if d.level is not DiagnosticLevel.INFO]
    if problems:
        rows = tuple((f"line {d.line}", d.level.value, (f"{d.menu}: " if d.menu else "") + d.message) for d in problems)
        out.append(Section(f"Reading problems{suffix}", (Table(("Where", "Level", "Problem"), rows, (12, 12, 76)),)))
    if menus := result.config.unmodelled_menus:
        text = "These menus are present but were not analysed: " + ", ".join(menus) + "."
        out.append(Section(f"Menus not analysed{suffix}", (Text(text),)))
    return out


def _method() -> Section:
    return Section(
        "How to read this report",
        (
            Text(
                "The audit is a static analysis of configuration exports. No router was contacted, and nothing was changed. "
                "Exposure findings come from simulated packets, not from real scans."
            ),
            Text(
                "Severity is the impact if a finding is true. Certainty is separate: a confirmed error can be proven from the "
                "export, a potential risk depends on the listed assumptions."
            ),
            Text(
                "Not checked: software vulnerabilities and update status, password strength, physical links, wireless security, "
                "IPsec, queues, bridge filters, switch chip settings, and reply traffic beyond basic checks."
            ),
            Text("Passwords, keys and script contents are masked. Addresses, names and comments are shown, so treat the report as confidential."),
        ),
    )
