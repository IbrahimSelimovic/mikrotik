"""Statements to commands: menu context, verb, target and property names."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..model.config import ExportMetadata
from ..model.source import DiagnosticLog, SourceRef
from .lexer import Argument, Statement, Value

Menu = tuple[str, ...]

#: Verbs that change configuration. Everything else in an export is noise.
_CONFIG_VERBS = {"add", "set", "remove", "unset", "enable", "disable", "move"}
_IGNORED_VERBS = {"print", "export", "import", "find", "get", "edit", "comment", "reset", "run", "monitor", "quit"}
_VERBS = _CONFIG_VERBS | _IGNORED_VERBS

#: Top-level menus, used to tell a relative menu path from a line of garbage.
_ROOTS = set(
    "app caps-man certificate console container disk file interface ip ipv6 iot log mpls "
    "partitions port ppp queue radius rose-storage routing snmp special-login system task tool "
    "tr069-client user user-manager zerotier".split()
)

_HEADER = re.compile(r"(?:(?P<when>.+?) )?by RouterOS (?P<version>\S+)")
_HEADER_FIELDS = {"model": "model", "serial number": "serial_number", "software id": "software_id"}


@dataclass(slots=True)
class Command:
    """One configuration command, e.g. `/ip address add address=...`."""

    menu: Menu
    verb: str
    properties: dict[str, Value]
    target: list[Argument] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)  # `!key` in verbose exports
    origin: SourceRef = SourceRef(0, 0)
    notes: tuple[str, ...] = ()
    damaged: bool = False


def menu_name(menu: Menu) -> str:
    return "/" + " ".join(menu)


class CommandParser:
    def __init__(self, log: DiagnosticLog) -> None:
        self.log = log
        self.metadata = ExportMetadata()
        self.menu: Menu = ()
        self.commands: list[Command] = []
        self._notes: list[str] = []

    def parse(self, statements: list[Statement]) -> list[Command]:
        for statement in statements:
            if statement.comment is not None:
                self._comment(statement.comment, statement.line)
            elif statement.arguments:
                self._statement(statement)
        return self.commands

    # -- comments -----------------------------------------------------------

    def _comment(self, text: str, line: int) -> None:
        if text.startswith("error exporting"):
            self.log.error("export-error", "RouterOS failed to export a section; its content is missing.", line)
        elif not self.menu and not self.commands:
            self._header(text)
        elif text:
            # e.g. "ether2 not ready", written above the item it describes.
            self._notes.append(text)

    def _header(self, text: str) -> None:
        if match := _HEADER.search(text):
            self.metadata.exported_at = match["when"]
            self.metadata.version = match["version"]
            return
        key, equals, value = text.partition("=")
        if equals and (attribute := _HEADER_FIELDS.get(key.strip())):
            setattr(self.metadata, attribute, value.strip() or None)

    # -- commands -----------------------------------------------------------

    def _statement(self, statement: Statement) -> None:
        words, rest = self._leading_words(statement.arguments)
        first = words[0] if words else ""
        line = statement.line

        if first.startswith((":", "$")) or statement.arguments[0].value.text.startswith(("{", "(")):
            self.log.warning("script", "Script command is not evaluated.", line, menu_name(self.menu))
            return
        if not words:
            self.log.error("no-command", "No command word; line ignored.", line, menu_name(self.menu))
            return

        split = next((i for i, w in enumerate(words) if w in _VERBS), len(words))
        menu = self._resolve_menu(words[:split])
        if menu is None:
            self.log.error("unrecognized", "Line is not a RouterOS command; ignored.", line, menu_name(self.menu))
            return

        if split == len(words):
            if rest:
                self.log.error("no-command", "Properties without add or set; line ignored.", line, menu_name(menu))
            else:
                self.menu = menu
                self._notes.clear()
            return

        verb = words[split]
        if verb in _IGNORED_VERBS:
            self.log.info("ignored-command", f"'{verb}' does not change configuration; ignored.", line)
            return
        if not menu:
            self.log.error("no-menu", f"'{verb}' appears before any menu path; ignored.", line)
            return

        # Put the words after the verb back in front of the remaining arguments.
        consumed = self._arguments_up_to(statement.arguments, split)
        self.commands.append(self._command(menu, verb, statement.arguments[consumed:], statement))

    @staticmethod
    def _split_path(text: str) -> list[str]:
        if text.startswith("/"):
            return ["/"] + [p for p in text.split("/") if p]
        # A slash in a relative word is a path only before the verb; harmless here.
        return [p for p in text.split("/") if p] or [text]

    def _leading_words(self, arguments: list[Argument]) -> tuple[list[str], list[Argument]]:
        words: list[str] = []
        for i, argument in enumerate(arguments):
            if argument.key is not None or argument.selector or argument.value.text[:1] in "({":
                return words, arguments[i:]
            words += self._split_path(argument.value.text) if argument.value.text else []
        return words, []

    def _arguments_up_to(self, arguments: list[Argument], index: int) -> int:
        """How many arguments cover `words[: index + 1]`."""
        seen = 0
        for i, argument in enumerate(arguments):
            seen += len(self._split_path(argument.value.text)) if argument.value.text else 0
            if seen > index:
                return i + 1
        return len(arguments)

    def _resolve_menu(self, words: list[str]) -> Menu | None:
        if not words:
            return self.menu
        if words[0] == "/":
            return tuple(words[1:])
        menu = list(self.menu)
        while words and words[0] == "..":
            menu = menu[:-1]
            words = words[1:]
        if not words:
            return tuple(menu)
        if not all(re.fullmatch(r"[a-z0-9][a-z0-9-]*", w) for w in words):
            return None
        # Relative paths are only trusted from a short context (`/ip` + `address`)
        # or when they start at a known root; otherwise a garbage line would
        # redirect every following `add` to a menu that does not exist.
        if not menu:
            return tuple(words) if words[0] in _ROOTS else None
        if len(menu) == 1 and menu[0] in _ROOTS:
            return tuple(menu + words)
        return None

    def _command(self, menu: Menu, verb: str, arguments: list[Argument], statement: Statement) -> Command:
        name = menu_name(menu)
        command = Command(
            menu,
            verb,
            {},
            origin=SourceRef(statement.line, statement.end_line, name),
            notes=tuple(self._notes),
            damaged=statement.damaged,
        )
        self._notes.clear()
        prefix = ""
        for argument in arguments:
            key = argument.key
            text = argument.value.text
            if key is None:
                if text.startswith("!") and len(text) > 1:
                    key, _ = self._expand(text[1:], prefix, statement.line, name)
                    command.removed.append(key)
                elif verb != "add" and not command.properties:
                    command.target.append(argument)
                elif re.fullmatch(r"\.?[a-z][a-z0-9.-]*", text):
                    # A flag, such as `add blackhole dst-address=...`.
                    key, prefix = self._expand(text, prefix, statement.line, name)
                    command.properties[key] = Value("yes")
                else:
                    self.log.warning("stray-text", "Unexpected text between properties ignored.", statement.line, name)
                    command.damaged = True
                continue
            key, prefix = self._expand(key, prefix, statement.line, name)
            if key in command.properties:
                self.log.warning("duplicate-property", f"'{key}' is given twice; the last one is used.", statement.line, name)
            command.properties[key] = argument.value
        if "numbers" in command.properties and verb != "add":
            command.target.append(Argument(command.properties.pop("numbers")))
        return command

    def _expand(self, key: str, prefix: str, line: int, name: str) -> tuple[str, str]:
        """Resolve the v7 shorthand `remote.address=... .as=...` to `remote.as`."""
        if key.startswith("."):
            if not prefix:
                self.log.warning("orphan-property", f"'{key}' has no preceding group.", line, name)
                return key, prefix
            return prefix + key, prefix
        group, dot, _ = key.rpartition(".")
        return key, group if dot else prefix
