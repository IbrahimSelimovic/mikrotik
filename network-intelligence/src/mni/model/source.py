"""Source locations and parser diagnostics."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


@dataclass(frozen=True, slots=True)
class SourceRef:
    """The physical lines of the export a fact came from (1-based, inclusive)."""

    line: int
    end_line: int
    menu: str = ""
    file: str = ""  # set only where several exports are compared

    def __str__(self) -> str:
        lines = f"line {self.line}" if self.line == self.end_line else f"lines {self.line}-{self.end_line}"
        lines = f"{self.file}, {lines}" if self.file else lines
        return f"{lines} ({self.menu})" if self.menu else lines


class DiagnosticLevel(str, Enum):
    INFO = "info"        # noteworthy, nothing lost
    WARNING = "warning"  # something was ignored or assumed
    ERROR = "error"      # configuration data was lost or is unusable


@dataclass(frozen=True, slots=True)
class Diagnostic:
    """A statement about how well the export was understood.

    This is not a network problem: those are `Finding`s.
    Messages never contain property values that could be secrets.
    """

    code: str
    level: DiagnosticLevel
    message: str
    line: int
    menu: str = ""


class DiagnosticLog:
    """Collects diagnostics from all parser stages."""

    def __init__(self) -> None:
        self.items: list[Diagnostic] = []

    def _add(self, level: DiagnosticLevel, code: str, message: str, line: int, menu: str) -> None:
        self.items.append(Diagnostic(code, level, message, line, menu))

    def info(self, code: str, message: str, line: int, menu: str = "") -> None:
        self._add(DiagnosticLevel.INFO, code, message, line, menu)

    def warning(self, code: str, message: str, line: int, menu: str = "") -> None:
        self._add(DiagnosticLevel.WARNING, code, message, line, menu)

    def error(self, code: str, message: str, line: int, menu: str = "") -> None:
        self._add(DiagnosticLevel.ERROR, code, message, line, menu)
