"""Interface lists. Order per MikroTik: include, then exclude, then static members."""

from __future__ import annotations

from ..model.config import RouterConfig
from .model import Gap, Topology, Zone


def build_zones(config: RouterConfig, topology: Topology) -> None:
    everything = frozenset(i.name for i in config.interfaces)
    topology.zones.update(
        all=Zone("all", everything),
        none=Zone("none", frozenset()),
        static=Zone("static", everything),
        dynamic=Zone("dynamic", frozenset(), complete=False),
    )
    lists = {item.name: item for item in config.interface_lists if item.name not in topology.zones}
    static: dict[str, set[str]] = {}
    damaged = set()
    for member in config.interface_list_members:
        if member.list is None or member.interface is None:
            if member.list:
                damaged.add(member.list)
        elif not member.disabled:
            static.setdefault(member.list, set()).add(member.interface)

    def resolve(name: str, above: frozenset[str]) -> Zone:
        if name in topology.zones:
            return topology.zones[name]
        item = lists.get(name)
        if item is None or name in above:
            problem = "Interface list is not defined." if item is None else "Interface lists include each other."
            topology.gaps.append(Gap(name, problem))
            return Zone(name, frozenset(static.get(name, ())), complete=False)
        included = [resolve(n, above | {name}) for n in item.include]
        excluded = [resolve(n, above | {name}) for n in item.exclude]
        members = {n for zone in included for n in zone.members}
        members -= {n for zone in excluded for n in zone.members}
        members |= static.get(name, set())
        complete = item.complete and name not in damaged and all(z.complete for z in included + excluded)
        zone = Zone(name, frozenset(members), complete)
        if not above:
            topology.zones[name] = zone
        return zone

    for name in [*lists, *static]:
        topology.zones[name] = resolve(name, frozenset())
