"""Commands to records: the item state the commands would leave behind.

This is bookkeeping over plain dictionaries. Nothing is executed, and anything
that would need a live router to resolve is reported instead of guessed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..model.source import DiagnosticLog, SourceRef
from .commands import Command, Menu, menu_name
from .lexer import Value

#: Menus whose items exist from the factory, so `set` may name unseen items.
_PREPOPULATED: set[Menu] = {
    ("interface", "ethernet"),
    ("interface", "lte"),
    ("interface", "wifi"),
    ("interface", "wifiwave2"),
    ("interface", "wireless"),
    ("interface", "list"),
    ("routing", "table"),
    ("ip", "service"),
    ("routing", "bgp", "template"),
}

_CONDITION = re.compile(
    r'\s*(?:(?:and|&&)\s+)?(?P<key>[a-z][a-z0-9.-]*)\s*=\s*(?:"(?P<quoted>(?:[^"\\]|\\.)*)"|(?P<plain>[^\s"\]=$()\[]+))'
)


@dataclass(slots=True)
class Record:
    menu: Menu
    properties: dict[str, Value]
    origins: list[SourceRef]
    notes: list[str] = field(default_factory=list)
    damaged: bool = False
    order_certain: bool = True


class RecordStore:
    def __init__(self, log: DiagnosticLog, modelled: set[Menu]) -> None:
        self.log = log
        self.modelled = modelled
        self.items: dict[Menu, list[Record]] = {}
        self.settings: dict[Menu, Record] = {}  # menus with one unnamed item

    def apply(self, commands: list[Command]) -> None:
        for command in commands:
            if command.verb == "add":
                self._add(command)
            elif command.verb == "set" and not command.target:
                record = self.settings.setdefault(command.menu, Record(command.menu, {}, []))
                self._update(record, command)
            else:
                self._change(command)

    def get(self, *menu: str) -> list[Record]:
        return self.items.get(menu, [])

    def _add(self, command: Command) -> None:
        properties = dict(command.properties)
        position = properties.pop("place-before", None)
        record = Record(command.menu, properties, [command.origin], list(command.notes), command.damaged)
        items = self.items.setdefault(command.menu, [])
        if position is None:
            items.append(record)
        elif position.text.isdecimal() and int(position.text) < len(items):
            items.insert(int(position.text), record)
        else:
            items.append(record)
            self._order_unknown(command, items)

    def _change(self, command: Command) -> None:
        items = self.items.setdefault(command.menu, [])
        if command.verb == "move":
            self._order_unknown(command, items)
            return
        selected = self._select(command, items)
        if selected is None:
            if command.menu in self.modelled:
                self.log.warning(
                    "unresolved-target",
                    f"Cannot tell which item '{command.verb}' refers to; command not applied.",
                    command.origin.line,
                    menu_name(command.menu),
                )
            return
        for record in selected:
            if command.verb == "remove":
                items.remove(record)
            elif command.verb in ("enable", "disable"):
                record.properties["disabled"] = Value("yes" if command.verb == "disable" else "no")
                record.origins.append(command.origin)
            elif command.verb == "unset":
                for key in command.properties:
                    record.properties.pop(key, None)
                record.origins.append(command.origin)
            else:
                self._update(record, command)

    @staticmethod
    def _update(record: Record, command: Command) -> None:
        record.properties.update(command.properties)
        for key in command.removed:
            record.properties.pop(key, None)
        record.origins.append(command.origin)
        record.notes += command.notes
        record.damaged |= command.damaged

    def _order_unknown(self, command: Command, items: list[Record]) -> None:
        for record in items:
            record.order_certain = False
        if command.menu in self.modelled:
            self.log.warning(
                "order-unknown", "Item order cannot be determined exactly.", command.origin.line, menu_name(command.menu)
            )

    def _select(self, command: Command, items: list[Record]) -> list[Record] | None:
        """Items a target refers to; None if that cannot be determined."""
        if len(command.target) != 1:
            return None
        target = command.target[0]
        if target.selector:
            conditions = _parse_find(target.value.text)
            if conditions is None:
                return None
            found = [r for r in items if _matches(r, conditions)]
            if found or not conditions:
                return found
        elif target.value.dynamic:
            return None
        else:
            text = target.value.text
            if text.isdecimal():
                # Numbers count items we may not see in prepopulated menus.
                if command.menu in _PREPOPULATED or int(text) >= len(items):
                    return None
                return [items[int(text)]]
            conditions = {"name": text}
            found = [r for r in items if _matches(r, conditions)]
            if found:
                return found

        # Not seen so far: a factory item mentioned for the first time.
        unmodelled = command.menu not in self.modelled
        if command.verb == "remove" or not (command.menu in _PREPOPULATED or unmodelled):
            return None
        record = Record(command.menu, {k: Value(v) for k, v in conditions.items() if k != "default"}, [])
        if conditions.get("default") == "yes":
            record.properties["name"] = Value("default")
        if "name" in conditions and command.menu[0] == "interface" and command.menu != ("interface", "list"):
            # `set ether1 name=WAN`: remember which port this was.
            record.properties["default-name"] = Value(conditions["name"])
        items.append(record)
        return [record]


def _parse_find(text: str) -> dict[str, str] | None:
    """Decode `[ find name=x and disabled=no ]`. None if it is more complex."""
    body = text.strip()[1:-1].strip() if text.rstrip().endswith("]") else ""
    match = re.match(r"find(?:\s+where)?(?=\s|$)", body)
    if not match:
        return None
    conditions = {}
    pos = match.end()
    while body[pos:].strip():
        condition = _CONDITION.match(body, pos)
        if not condition:
            return None
        quoted = condition["quoted"]
        if quoted is not None and ("$" in quoted or "\\" in quoted):
            return None
        conditions[condition["key"]] = quoted if quoted is not None else condition["plain"]
        pos = condition.end()
    return conditions


_IMPLIED = {"disabled": "no"}


def _matches(record: Record, conditions: dict[str, str]) -> bool:
    for key, wanted in conditions.items():
        if key == "default":
            actual = "yes" if record.properties.get("name") == Value("default") else "no"
        elif key in record.properties:
            actual = record.properties[key].text
        elif key == "name" and "default-name" in record.properties:
            actual = record.properties["default-name"].text
        else:
            actual = _IMPLIED.get(key)
        if actual != wanted:
            return False
    return True
