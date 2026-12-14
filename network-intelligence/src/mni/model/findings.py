"""Analysis results. Produced from stage 3 on; fixed here so layers agree early."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from .source import SourceRef


class Severity(str, Enum):
    """Impact if the finding is true. Independent of how certain it is."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        """0 is the most severe. Use as a sort key."""
        return list(Severity).index(self)


class Certainty(str, Enum):
    CONFIRMED = "confirmed"  # provable from the export alone
    POTENTIAL = "potential"  # depends on facts the export does not contain


@dataclass(frozen=True, slots=True, kw_only=True)
class Finding:
    rule_id: str
    title: str
    severity: Severity
    certainty: Certainty
    description: str
    evidence: tuple[SourceRef, ...]
    recommendation: str = ""
    #: What would have to be true. Required for potential findings only.
    assumptions: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.certainty is Certainty.POTENTIAL and not self.assumptions:
            raise ValueError("a potential finding must state its assumptions")
        if self.certainty is Certainty.CONFIRMED and self.assumptions:
            raise ValueError("a confirmed finding cannot rest on assumptions")
        if self.certainty is Certainty.CONFIRMED and not self.evidence:
            raise ValueError("a confirmed finding needs evidence")
