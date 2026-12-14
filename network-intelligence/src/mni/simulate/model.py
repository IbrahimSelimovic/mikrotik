"""Input and output of the simulator."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from ..model.source import SourceRef
from ..model.values import IPAddress


class SimulationError(ValueError):
    """The question itself is incomplete or contradictory."""


class Verdict(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    UNDETERMINED = "undetermined"


@dataclass(frozen=True, slots=True)
class Packet:
    """One packet. `None` means "not specified"; rules that need it become uncertain."""

    src: IPAddress
    dst: IPAddress
    protocol: str = "tcp"
    src_port: int | None = None
    dst_port: int | None = None
    icmp_type: int | None = None
    icmp_code: int | None = None
    #: Arrival interface, or a bridge port. None: derived from the source address.
    in_interface: str | None = None
    connection_state: str = "new"
    from_router: bool = False


@dataclass(frozen=True, slots=True)
class Step:
    stage: str  # "raw prerouting", "routing", "filter forward", ...
    text: str
    origin: SourceRef | None = None


@dataclass(frozen=True, slots=True)
class Path:
    """One way the packet can go, with everything that had to hold for it."""

    verdict: Verdict
    reason: str
    steps: tuple[Step, ...]
    #: Undecided questions on which this path took one side.
    assumptions: tuple[str, ...]
    chain: str  # "input", "forward" or "output"; "" if it ended before routing
    in_interface: str | None
    out_interface: str | None
    src: str  # as it leaves; may be text such as "address of pppoe-out1"
    dst: str
    src_port: int | None
    dst_port: int | None


@dataclass(frozen=True, slots=True)
class SimulationResult:
    """`verdict` is ALLOW or DENY only if every possible path agrees."""

    packet: Packet
    verdict: Verdict
    paths: tuple[Path, ...]
    #: What could not be decided. Filled when the verdict is UNDETERMINED.
    reasons: tuple[str, ...]
    #: Facts about the outside world that the answer relies on.
    conditions: tuple[str, ...]
    notes: tuple[str, ...]

    @property
    def path(self) -> Path:
        """The path with the fewest assumptions."""
        return self.paths[0]
