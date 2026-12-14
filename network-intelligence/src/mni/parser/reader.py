"""Bytes to clean text. Never raises on bad content."""

from __future__ import annotations

import re

from ..model.source import DiagnosticLog

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def decode(data: bytes, log: DiagnosticLog) -> str:
    """Decode an export. Binary input yields an empty text and an error."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16", errors="replace")
    elif b"\x00" in data:
        log.error("not-text", "File is binary (a .backup file?). Use the output of /export instead.", 1)
        return ""
    else:
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = data.decode("cp1252", errors="replace")
            log.warning("encoding", "File is not UTF-8; decoded as Windows-1252.", 1)
    return normalize(text)


def normalize(text: str) -> str:
    """Unify line endings and strip terminal escapes. Line numbers are kept."""
    text = text.removeprefix("﻿").replace("\r\n", "\n").replace("\r", "\n")
    return _ANSI.sub("", text)
