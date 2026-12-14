"""Text to statements: quoting, escapes, line wraps and damage recovery.

Wrapping rules, as written by `/export`:

* a trailing backslash continues the line, and the next line's indent is dropped;
* this happens inside quotes too (a real leading space is written as `\\_`);
* it also happens directly after `=`.

Recovery rule: damage is contained to one statement. Whatever happens, scanning
resumes at the next line, so one bad quote cannot swallow the rest of a file.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass, field

from ..model.source import DiagnosticLog

_WRAP = re.compile(r"\\[ \t]*\n[ \t]*")
#: An unindented new command after a wrap: the wrapped command was cut short.
_NEW_COMMAND = re.compile(r"(?:/[a-z]|(?:add|set)[ \t]|#)")
_KEY_AHEAD = re.compile(r"\.?[a-z][a-z0-9.-]*=")
_KEY = re.compile(r'[^\s=;"\\\[\](){}]+')
_WORD_CHUNK = re.compile(r'[^\s;"\\]+')
_STRING_CHUNK = re.compile(r'[^"\\\n]+')
_LAST_BACKSLASH = re.compile(r"\\[ \t]*\Z")
_HEX = re.compile(r"[0-9A-F]{2}")
_PROMPT = re.compile(r"\[[^\]\s@]+@[^\]\n]*\][^>\n]*>[ \t]*")
_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "_": " "}
_CLOSERS = {"[": "]", "(": ")", "{": "}"}


@dataclass(frozen=True, slots=True)
class Value:
    text: str
    #: Contains a variable or expression; `text` is source code, not a value.
    dynamic: bool = False


@dataclass(frozen=True, slots=True)
class Argument:
    """`key=value`, or a bare word / `[selector]` when `key` is None."""

    value: Value
    key: str | None = None
    selector: bool = False


@dataclass(slots=True)
class Statement:
    line: int
    end_line: int
    arguments: list[Argument] = field(default_factory=list)
    comment: str | None = None  # set for `#` lines; `arguments` is then empty
    damaged: bool = False


class Lexer:
    def __init__(self, text: str, log: DiagnosticLog) -> None:
        self.text = text
        self.log = log
        self.pos = 0
        self.damaged = False
        self._unclosed_braces = 0
        self._line_starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def line(self, pos: int | None = None) -> int:
        return bisect_right(self._line_starts, self.pos if pos is None else pos)

    def statements(self) -> list[Statement]:
        result = []
        while (statement := self._next_statement()) is not None:
            result.append(statement)
        return result

    # -- statements ---------------------------------------------------------

    def _next_statement(self) -> Statement | None:
        text = self.text
        while self.pos < len(text):
            if self._at_line_start() and (prompt := _PROMPT.match(text, self.pos)):
                self.log.info("terminal-prompt", "Terminal prompt ignored.", self.line())
                self.pos = prompt.end()
            char = text[self.pos] if self.pos < len(text) else ""
            if char == "#":
                return self._comment()
            if char and (char.isspace() or char == ";"):
                self.pos += 1
            elif char:
                break
        if self.pos >= len(text):
            return None

        self.damaged = False
        start = self.pos
        statement = Statement(self.line(), self.line())
        while (argument := self._argument()) is not None:
            statement.arguments.append(argument)
        statement.end_line = max(statement.line, self.line(max(start, self.pos - 1)))
        statement.damaged = self.damaged
        return statement

    def _at_line_start(self) -> bool:
        return self.pos == 0 or self.text[self.pos - 1] == "\n"

    def _comment(self) -> Statement:
        line = self.line()
        end = self.text.find("\n", self.pos)
        end = len(self.text) if end < 0 else end
        comment = self.text[self.pos + 1 : end].strip()
        self.pos = end
        return Statement(line, line, comment=comment)

    # -- arguments ----------------------------------------------------------

    def _argument(self) -> Argument | None:
        """Read one argument, or return None at the end of the statement."""
        text = self.text
        while True:
            if self.pos >= len(text):
                return None
            char = text[self.pos]
            if char in " \t":
                self.pos += 1
            elif char == "\\":
                if not self._wrap():
                    self._bad_character("backslash")
            elif char in "\n;":
                self.pos += 1
                return None
            elif char in "])}=":
                self._bad_character(repr(char))
            elif char.isspace() or not char.isprintable():
                self.pos += 1  # e.g. a non-breaking space or a control code
            else:
                break

        if char in _CLOSERS:
            return Argument(self._balanced(), selector=char == "[")
        if char == '"':
            return Argument(self._value())
        match = _KEY.match(text, self.pos)
        assert match  # every other character is handled above
        self.pos = match.end()
        word = match.group()
        if text[self.pos : self.pos + 1] == "=":
            self.pos += 1
            return Argument(self._value(), key=word)
        return Argument(Value(word, dynamic="$" in word))

    def _bad_character(self, what: str) -> None:
        self.log.warning("stray-character", f"Unexpected {what} ignored.", self.line())
        self.damaged = True
        self.pos += 1

    def _wrap(self) -> bool:
        """Consume a line wrap at `pos`. False if the backslash is not one."""
        match = _WRAP.match(self.text, self.pos)
        if not match:
            if not _LAST_BACKSLASH.match(self.text, self.pos):
                return False
            self._cut_short("File ends in the middle of a wrapped line.")
            self.pos = len(self.text)
            return True
        indented = self.text[match.end() - 1] != "\n"
        rest = self.text[match.end() : match.end() + 1]
        if rest in ("", "\n") or (not indented and _NEW_COMMAND.match(self.text, match.end())):
            self._cut_short("Wrapped line has no continuation; the command may be truncated.")
            self.pos = self.text.index("\n", self.pos)  # the newline now ends the statement
            return True
        self.pos = match.end()
        return True

    def _cut_short(self, message: str) -> None:
        self.log.error("truncated", message, self.line())
        self.damaged = True

    # -- values -------------------------------------------------------------

    def _value(self) -> Value:
        """Read a value: any run of words, quoted strings and escapes."""
        text = self.text
        while text[self.pos : self.pos + 1] == "\\" and _WRAP.match(text, self.pos):
            self._wrap()  # on damage this stops at a newline, which ends the loop
        if text[self.pos : self.pos + 1] in _CLOSERS and self.pos < len(text):
            return self._balanced()

        out = bytearray()
        dynamic = False
        while self.pos < len(text):
            char = text[self.pos]
            if char == '"':
                dynamic |= self._string(out)
            elif char == "\\":
                if wrap := _WRAP.match(text, self.pos):
                    if _KEY_AHEAD.match(text, wrap.end()):
                        # `a=1\` + newline + `b=2`: hand-written, the space is missing.
                        break
                    self._wrap()
                elif self.pos + 1 >= len(text):
                    self._wrap()
                else:
                    self._escape(out)
            elif match := _WORD_CHUNK.match(text, self.pos):
                chunk = match.group()
                dynamic |= "$" in chunk
                out += chunk.encode("utf-8", "replace")
                self.pos = match.end()
            else:
                break
        return Value(_to_text(out), dynamic)

    def _string(self, out: bytearray) -> bool:
        """Read a quoted string into `out`; return whether it uses variables."""
        text = self.text
        start_line = self.line()
        dynamic = False
        self.pos += 1
        while self.pos < len(text):
            char = text[self.pos]
            if char == '"':
                self.pos += 1
                return dynamic
            if char == "\n":
                break
            if char == "\\":
                if wrap := _WRAP.match(text, self.pos):
                    indented = text[wrap.end() - 1] != "\n"
                    if not indented and _NEW_COMMAND.match(text, wrap.end()):
                        self.pos = text.index("\n", self.pos)
                        break
                    self.pos = wrap.end()
                elif self.pos + 1 >= len(text):
                    self.pos += 1
                else:
                    self._escape(out)
            else:
                match = _STRING_CHUNK.match(text, self.pos)
                assert match
                dynamic |= "$" in match.group()
                out += match.group().encode("utf-8", "replace")
                self.pos = match.end()
        self.log.error("unterminated-string", "Quoted value is never closed; cut at the line end.", start_line)
        self.damaged = True
        return dynamic

    def _escape(self, out: bytearray) -> None:
        r"""Decode `\"`, `\_`, `\n` or a `\C4` byte. Multi-byte UTF-8 spans several."""
        if hexa := _HEX.match(self.text, self.pos + 1):
            out.append(int(hexa.group(), 16))
            self.pos = hexa.end()
            return
        char = self.text[self.pos + 1]
        if char == "\n":  # unreachable for wraps; guards line accounting
            self.pos += 1
            return
        out += _ESCAPES.get(char, char).encode("utf-8", "replace")
        self.pos += 2

    def _balanced(self) -> Value:
        """Read `[...]`, `(...)` or `{...}` as source text. It is never evaluated."""
        text = self.text
        start = self.pos
        # Each unclosed brace costs a scan to the end of the file. After a few of
        # them the file is clearly damaged, so stop looking beyond the line.
        multiline = text[start] == "{" and self._unclosed_braces < 10
        stack: list[str] = []
        pos = start
        while pos < len(text):
            char = text[pos]
            if char == "\\":
                wrap = _WRAP.match(text, pos)
                pos = wrap.end() if wrap else pos + 2
                continue
            if char == '"':
                pos += 1
                while pos < len(text) and text[pos] != '"':
                    pos += 2 if text[pos] == "\\" else 1
            elif char in _CLOSERS:
                stack.append(_CLOSERS[char])
            elif char in "])}":
                if char != stack[-1]:
                    break
                stack.pop()
                if not stack:
                    self.pos = pos + 1
                    return Value(_WRAP.sub("", text[start : self.pos]), dynamic=True)
            elif char == "\n" and not multiline:
                break
            pos += 1
        self._unclosed_braces += text[start] == "{"
        self.log.error("unbalanced-bracket", f"'{text[start]}' is never closed; cut at the line end.", self.line())
        self.damaged = True
        end = text.find("\n", start)
        self.pos = len(text) if end < 0 else end
        return Value(text[start : self.pos], dynamic=True)


def _to_text(data: bytearray) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")
