"""RouterOS export parser. Reads text or files; never contacts a router."""

from __future__ import annotations

import hashlib
from pathlib import Path

from ..model.config import RouterConfig
from ..model.source import DiagnosticLog
from .builder import MODELLED, Builder
from .commands import Command, CommandParser
from .lexer import Lexer
from .reader import decode, normalize
from .records import RecordStore

__all__ = ["parse_bytes", "parse_file", "parse_text"]


def parse_file(path: str | Path) -> RouterConfig:
    """Parse an export file. Raises only `OSError`, if it cannot be read."""
    return parse_bytes(Path(path).read_bytes(), str(path))


def parse_bytes(data: bytes, source_name: str = "<bytes>") -> RouterConfig:
    log = DiagnosticLog()
    config = _parse(decode(data, log), source_name, log)
    config.sha256 = hashlib.sha256(data).hexdigest()
    return config


def parse_text(text: str, source_name: str = "<text>") -> RouterConfig:
    return _parse(normalize(text), source_name, DiagnosticLog())


def _parse(text: str, source_name: str, log: DiagnosticLog) -> RouterConfig:
    commands = CommandParser(log)
    commands.parse(Lexer(text, log).statements())
    metadata = commands.metadata

    if not commands.commands:
        log.error("empty", "No configuration commands were found.", 1)
    elif metadata.version is None:
        log.warning("no-header", "Export header is missing; RouterOS v7 is assumed.", 1)
    elif metadata.major_version != 7:
        log.warning("version", f"Export is from RouterOS {metadata.version}; only v7 is supported.", 1)
    if text and not text.endswith("\n"):
        log.info("no-final-newline", "File does not end with a newline; its end may be missing.", text.count("\n") + 1)

    store = RecordStore(log, MODELLED)
    store.apply(commands.commands)
    config = RouterConfig(source_name=source_name, metadata=metadata)
    Builder(store, log, config).build()
    config.excerpts = {c.origin: _excerpt(c) for c in commands.commands}
    config.diagnostics = sorted(log.items, key=lambda d: d.line)
    return config


def _excerpt(command: Command) -> str:
    """The command on one line, without secrets."""
    # Imported here because `serialize` also knows the topology, which uses this package.
    from ..serialize import shown_value

    parts = [command.verb, *(a.value.text for a in command.target)]
    parts += [f"{key}={shown_value(key, value.text, value.dynamic)}" for key, value in command.properties.items()]
    return " ".join(parts)
