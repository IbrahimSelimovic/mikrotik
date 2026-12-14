"""Does one firewall rule match everything another one matches?

`covers(a, b)` is True only if it is provable. What a rule matches is bounded from
both sides: for `a` the smallest set it is sure to match, for `b` the largest set it
could match. An address list that rules or scripts may extend therefore still counts
with its known entries on the `a` side, but as "anything" on the `b` side.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..model.config import RouterConfig
from ..model.entities import FirewallRule
from ..model.values import AddressRange, Matcher
from ..topology import Topology

Intervals = tuple[tuple[int, int], ...]

#: Conditions that hold only some of the time, even for identical packets.
_VARIABLE = {
    "limit", "dst-limit", "nth", "random", "time", "psd", "connection-limit", "connection-bytes", "connection-rate",
    "per-connection-classifier", "content", "tls-host", "layer7-protocol",
}  # fmt: skip
_PORTS = ("src-port", "dst-port", "port", "packet-size")
_NAMED_SETS = ("connection-state", "src-address-type", "dst-address-type")


@dataclass(frozen=True, slots=True)
class NameSet:
    """A set of names, or everything except them."""

    names: frozenset[str] = frozenset()
    complement: bool = True  # the default is "anything"

    def within(self, other: "NameSet") -> bool:
        if self.complement:
            return other.complement and other.names <= self.names
        return not self.names & other.names if other.complement else self.names <= other.names

    def intersect(self, other: "NameSet") -> "NameSet":
        if self.complement and other.complement:
            return NameSet(self.names | other.names)
        if self.complement:
            return NameSet(other.names - self.names, False)
        if other.complement:
            return NameSet(self.names - other.names, False)
        return NameSet(self.names & other.names, False)


_ANYTHING = NameSet()
_NOTHING = NameSet(frozenset(), False)


def _normal(parts) -> Intervals:
    out: list[tuple[int, int]] = []
    for low, high in sorted(parts):
        if out and low <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], high))
        else:
            out.append((low, high))
    return tuple(out)


def _invert(parts: Intervals, top: int) -> Intervals:
    out, start = [], 0
    for low, high in parts:
        if low > start:
            out.append((start, low - 1))
        start = high + 1
    if start <= top:
        out.append((start, top))
    return tuple(out)


def _intersect(a: Intervals, b: Intervals) -> Intervals:
    return _normal((max(x[0], y[0]), min(x[1], y[1])) for x in a for y in b if max(x[0], y[0]) <= min(x[1], y[1]))


def _within(a: Intervals, b: Intervals) -> bool:
    return all(any(low >= x and high <= y for x, y in b) for low, high in a)


class Coverage:
    def __init__(self, config: RouterConfig, topology: Topology) -> None:
        self.topology = topology
        self.entries: dict[tuple[int, str], list] = {}
        for entry in config.address_lists:
            if entry.list and not entry.disabled:
                self.entries.setdefault((entry.family, entry.list), []).append(entry)
        self.filled = {
            (r.family, r.parameters.get("address-list")) for r in config.firewall_rules if r.action.startswith("add-")
        }
        self._cache: dict[tuple, object] = {}

    def covers(self, a: FirewallRule, b: FirewallRule) -> bool:
        if not a.fully_understood or _VARIABLE & a.matchers.keys():
            return False
        done: set[str] = set()
        for side in ("src", "dst"):
            keys = {f"{side}-address", f"{side}-address-list"}
            done |= keys
            if keys & a.matchers.keys() and not _same(a, b, keys):
                if not _within(self._addresses(b, side, True), self._addresses(a, side, False)):
                    return False
        for side in ("in", "out"):
            keys = {f"{side}-interface", f"{side}-interface-list"}
            done |= keys
            if keys & a.matchers.keys() and not _same(a, b, keys):
                if not self._interfaces(b, side, True).within(self._interfaces(a, side, False)):
                    return False
        for key, matcher in a.matchers.items():
            other = b.matchers.get(key)
            if key in done or (other and other.raw == matcher.raw):
                continue
            if other is None or not other.known:
                return False
            if key in _PORTS:
                if not _within(_ports(other), _ports(matcher)):
                    return False
            elif key in _NAMED_SETS or key == "protocol":
                if not _names(other).within(_names(matcher)):
                    return False
            else:
                return False
        return True

    def _addresses(self, rule: FirewallRule, side: str, upper: bool) -> Intervals:
        top = 2 ** (32 if rule.family == 4 else 128) - 1
        result: Intervals = ((0, top),)
        if direct := rule.matchers.get(f"{side}-address"):
            if isinstance(direct.value, AddressRange):
                part = ((int(direct.value.start), int(direct.value.end)),)
                result = _invert(part, top) if direct.negated else part
            elif not upper:
                return ()
        if listed := rule.matchers.get(f"{side}-address-list"):
            key = (rule.family, listed.value)
            if key not in self._cache:
                entries = self.entries.get(key, [])
                known = _normal((int(x.address.start), int(x.address.end)) for x in entries if x.address)
                is_open = not entries or key in self.filled or any(x.address is None for x in entries)
                self._cache[key] = (known, is_open)
            part, is_open = self._cache[key]
            if is_open and upper != listed.negated:
                part = ((0, top),)  # the list may hold anything
            result = _intersect(result, _invert(part, top) if listed.negated else part)
        return result

    def _interfaces(self, rule: FirewallRule, side: str, upper: bool) -> NameSet:
        result = _ANYTHING
        for key in (f"{side}-interface", f"{side}-interface-list"):
            matcher = rule.matchers.get(key)
            if matcher is None:
                continue
            name = matcher.value
            unknown = _ANYTHING if upper else _NOTHING
            if not matcher.known:
                part = unknown
            elif name == "all":
                part = _NOTHING if matcher.negated else _ANYTHING
            elif key.endswith("list"):
                zone = self.topology.zones.get(name)
                # An incomplete list is only a lower bound.
                if zone is None or (not zone.complete and upper != matcher.negated):
                    part = unknown
                else:
                    part = NameSet(zone.members, matcher.negated)
            elif name.startswith("all-"):
                part = unknown
            else:
                part = NameSet(frozenset({name}), matcher.negated)
            result = result.intersect(part)
        return result


def _same(a: FirewallRule, b: FirewallRule, keys: set[str]) -> bool:
    """`b` repeats every condition of `a` literally."""
    return all(k not in a.matchers or (k in b.matchers and b.matchers[k].raw == a.matchers[k].raw) for k in keys)


def _ports(matcher: Matcher) -> Intervals:
    parts = _normal((r.start, r.end) for r in matcher.value)
    return _invert(parts, 65535) if matcher.negated else parts


def _names(matcher: Matcher) -> NameSet:
    value = matcher.value
    return NameSet(frozenset({value}) if isinstance(value, str) else value, matcher.negated)
