"""Runs rules and enforces the certainty contract.

A rule reports what it sees and lists any assumptions. The engine, not the rule,
has the last word on certainty: a finding is confirmed only if it needs no
assumptions, every entity behind it was read completely, and the export as a
whole was readable.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass

from ..model.config import RouterConfig
from ..model.entities import Entity
from ..model.findings import Certainty, Finding, Severity
from ..topology import Topology, build_topology


@dataclass(frozen=True, slots=True)
class Issue:
    """What a rule yields. The engine turns it into a `Finding`."""

    title: str
    severity: Severity
    description: str
    entities: tuple[Entity, ...]
    recommendation: str = ""
    assumptions: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    summary: str
    check: Callable[[RouterConfig, Topology], Iterable[Issue]]


@dataclass(slots=True)
class AuditResult:
    config: RouterConfig
    topology: Topology
    findings: list[Finding]


RULES: dict[str, Rule] = {}


def rule(rule_id: str, summary: str):
    def register(check):
        assert rule_id not in RULES, rule_id
        RULES[rule_id] = Rule(rule_id, summary, check)
        return check

    return register


def audit(config: RouterConfig) -> AuditResult:
    topology = build_topology(config)
    findings = [f for item in RULES.values() for f in _run(item, config, topology)]
    findings.sort(key=lambda f: (f.severity.rank, f.certainty is Certainty.POTENTIAL, f.rule_id, f.evidence[0].line))
    return AuditResult(config, topology, findings)


def _run(item: Rule, config: RouterConfig, topology: Topology) -> Iterator[Finding]:
    # Commands that were seen but could not be applied leave their menu in doubt.
    doubtful = {d.menu for d in config.diagnostics if d.code in ("unresolved-target", "script")}
    for issue in item.check(config, topology):
        evidence = tuple(sorted({o for e in issue.entities for o in e.origins}, key=lambda o: (o.line, o.menu)))
        assumptions = list(issue.assumptions)
        if config.is_partial:
            assumptions.append("The parts of the export that could not be read do not change this.")
        if any(not e.complete for e in issue.entities):
            assumptions.append("The properties that could not be read on these items do not change this.")
        for menu in sorted({o.menu for o in evidence} & doubtful):
            assumptions.append(f"Commands in {menu} that could not be evaluated do not change this.")
        yield Finding(
            rule_id=item.id,
            title=issue.title,
            severity=issue.severity,
            certainty=Certainty.POTENTIAL if assumptions else Certainty.CONFIRMED,
            description=issue.description,
            evidence=evidence,
            recommendation=issue.recommendation,
            assumptions=tuple(assumptions),
        )
