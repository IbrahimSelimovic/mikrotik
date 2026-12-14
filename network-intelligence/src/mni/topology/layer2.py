"""Interface stacking and broadcast domains.

VLAN rules follow MikroTik's "Bridge VLAN Table" documentation:

* with `vlan-filtering=no` a bridge is one domain and passes tags untouched;
* with `vlan-filtering=yes` a port joins the VLAN of its `pvid` automatically,
  unless it only admits tagged frames. The bridge interface has a pvid as well;
* `frame-types` has no effect while `ingress-filtering` is off;
* since 7.16 a VLAN interface on a bridge adds the bridge as a tagged member.
"""

from __future__ import annotations

from ..model.config import RouterConfig
from ..model.entities import Bridge, BridgePort, VlanInterface
from .model import Gap, Segment, SegmentKey, SegmentMember, State, Topology, TrunkRange

#: Kinds that share the broadcast domain of the interface below them.
_SHARES_PARENT = {"vrrp", "macvlan"}


def _tagged_only(item: Bridge | BridgePort) -> bool:
    return item.frame_types == "admit-only-vlan-tagged" and item.ingress_filtering


class Layer2:
    def __init__(self, config: RouterConfig, topology: Topology) -> None:
        self.config = config
        self.topology = topology
        self.interfaces = {i.name: i for i in config.interfaces}
        self.ports: dict[str, dict[str, BridgePort]] = {}  # bridge -> port -> settings
        self._members: dict[SegmentKey, dict[tuple[str, bool], SegmentMember]] = {}

    def build(self) -> None:
        self._masters()
        for name in self.interfaces:
            self.topology.interface_states[name] = self._state(name, frozenset())
        for bridge in self.config.bridges:
            if self._up(bridge.name):
                (self._filtering_bridge if bridge.vlan_filtering else self._plain_bridge)(bridge)
        for interface in self.config.interfaces:
            self._attach(interface.name)
        self._finish()

    def _gap(self, subject: str, message: str, entity=None) -> None:
        origin = entity.origins[-1] if entity is not None and entity.origins else None
        self.topology.gaps.append(Gap(subject, message, origin))

    def _up(self, name: str) -> bool:
        return self.topology.interface_states.get(name) is not State.INACTIVE

    # -- stacking -----------------------------------------------------------

    def _masters(self) -> None:
        masters = self.topology.masters
        for bond in self.config.bondings:
            if not bond.disabled:
                for slave in bond.slaves:
                    self._enslave(slave, bond.name, bond)
        # Single ports first: RouterOS lets them take precedence over list entries.
        lists = {item.name for item in self.config.interface_lists}
        for from_list in (False, True):
            for port in self.config.bridge_ports:
                if port.disabled or not port.bridge or not port.interface or (port.interface in lists) != from_list:
                    continue
                if from_list:
                    zone = self.topology.zones[port.interface]
                    names = sorted(n for n in zone.members if n not in masters and n != port.bridge)
                else:
                    names = [port.interface]
                for name in names:
                    if self._enslave(name, port.bridge, port):
                        self.ports.setdefault(port.bridge, {})[name] = port

    def _enslave(self, name: str, master: str, entity) -> bool:
        current = self.topology.masters.get(name)
        if current is not None:
            self._gap(name, f"Assigned to both {current} and {master}; {current} is used.", entity)
            return False
        self.topology.masters[name] = master
        return True

    def _state(self, name: str, above: frozenset[str]) -> State:
        """An interface is down if it, or everything it depends on, is disabled."""
        interface = self.interfaces.get(name)
        if interface is None or name in above:
            return State.UNKNOWN
        if interface.disabled:
            return State.INACTIVE
        above |= {name}
        if interface.parent:
            return self._state(interface.parent, above)
        if slaves := getattr(interface, "slaves", ()):
            if all(self._state(s, above) is State.INACTIVE for s in slaves):
                return State.INACTIVE
        return State.ACTIVE

    # -- bridges ------------------------------------------------------------

    def _join(self, key: SegmentKey, interface: str, tagged: bool, source: str) -> None:
        self._members.setdefault(key, {}).setdefault((interface, tagged), SegmentMember(interface, tagged, source))

    def _active_ports(self, bridge: Bridge) -> dict[str, BridgePort]:
        return {n: p for n, p in self.ports.get(bridge.name, {}).items() if n in self.interfaces and self._up(n)}

    def _vlans_on(self, name: str) -> list[VlanInterface]:
        return [x for x in self.config.vlans if x.parent == name and x.vlan_id and not x.disabled]

    def _plain_bridge(self, bridge: Bridge) -> None:
        keys = [(SegmentKey(bridge.name), False, "port")]
        keys += [(SegmentKey(bridge.name, x.vlan_id), True, "transparent") for x in self._vlans_on(bridge.name)]
        for key, tagged, source in keys:
            self._join(key, bridge.name, tagged, "bridge")
            for port in self._active_ports(bridge):
                self._join(key, port, tagged, source)

    def _filtering_bridge(self, bridge: Bridge) -> None:
        name, ports = bridge.name, self._active_ports(bridge)
        entries = [x for x in self.config.bridge_vlans if x.bridge == name and not x.disabled]
        wanted = {x.vlan_id for x in self._vlans_on(name)}
        for port, settings in ports.items():
            if not _tagged_only(settings):
                wanted.add(settings.pvid)
                self._join(SegmentKey(name, settings.pvid), port, False, "pvid")
        if not _tagged_only(bridge):
            wanted.add(bridge.pvid)
            self._join(SegmentKey(name, bridge.pvid), name, False, "pvid")

        # Wide trunk ranges would create thousands of identical segments, so only
        # VLANs this router names individually or uses locally get one.
        for entry in entries:
            for vlan_range in entry.vlan_ids:
                if vlan_range.start == vlan_range.end or entry.untagged:
                    wanted.update(range(vlan_range.start, vlan_range.end + 1))
                else:
                    self.topology.trunks.append(TrunkRange(name, vlan_range, entry.tagged))
        listed: set[int] = set()
        for entry in entries:
            for vlan_id in wanted:
                if any(vlan_id in r for r in entry.vlan_ids):
                    listed.add(vlan_id)
                    for names, tagged in ((entry.tagged, True), (entry.untagged, False)):
                        for member in names:
                            if member == name or member in ports:
                                self._join(SegmentKey(name, vlan_id), member, tagged, "static")

        for vlan in self._vlans_on(name):
            key = SegmentKey(name, vlan.vlan_id)
            if (name, True) in self._members.get(key, {}):
                continue
            automatic = self.config.metadata.at_least(7, 16)
            if automatic is not False:
                self._join(key, name, True, "vlan-interface")
            if automatic is None:
                self._gap(vlan.name, "Bridge is tagged for this VLAN only on RouterOS 7.16+; version unknown.", vlan)
            elif automatic and vlan.vlan_id in listed:
                self._gap(vlan.name, "VLAN is configured by hand without the bridge; assumed to be added by 7.16+.", vlan)

    # -- attachment ---------------------------------------------------------

    def _attach(self, name: str) -> SegmentKey | None:
        attachments = self.topology.attachments
        if name in attachments:
            return attachments[name]
        attachments[name] = None  # also ends a loop of interfaces stacked on each other
        if not self._up(name):
            return None
        attachments[name] = key = self._segment_key(name)
        return key

    def _segment_key(self, name: str) -> SegmentKey | None:
        interface = self.interfaces.get(name)
        if interface is None:
            return None
        if name in self.topology.masters:
            return self._attach(self.topology.master_of(name))
        if isinstance(interface, Bridge):
            if not interface.vlan_filtering:
                return SegmentKey(name)
            return None if _tagged_only(interface) else SegmentKey(name, interface.pvid)
        if interface.kind in _SHARES_PARENT and interface.parent:
            return self._attach(interface.parent)
        if isinstance(interface, VlanInterface):
            if not interface.parent or interface.vlan_id is None:
                return None
            key = SegmentKey(interface.parent, interface.vlan_id)
            parent = self.interfaces.get(interface.parent)
            if isinstance(parent, Bridge):
                # Without the bridge as a member the router cannot reach the VLAN.
                return key if (parent.name, True) in self._members.get(key, {}) else None
            if interface.parent in self.topology.masters:
                self._gap(name, f"VLAN interface sits on {interface.parent}, which is a slave port.", interface)
            self._join(key, interface.parent, True, "port")
            return key
        key = SegmentKey(name)
        self._join(key, name, False, "port")
        return key

    def _finish(self) -> None:
        users: dict[SegmentKey, list[str]] = {}
        for name, key in self.topology.attachments.items():
            if key is not None and name not in self.topology.masters:
                users.setdefault(key, []).append(name)
        for key in sorted(self._members, key=lambda k: (k.base, k.vlan_id or 0)):
            members = sorted(self._members[key].values(), key=lambda m: (m.tagged, m.interface))
            self.topology.segments[key] = Segment(key, tuple(members), tuple(users.get(key, ())))
