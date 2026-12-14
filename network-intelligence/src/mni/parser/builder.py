"""Records to the typed `RouterConfig`.

Failure policy: a property that cannot be decoded is reported and left unset, and
its entity is marked incomplete. An entity is only dropped when it is meaningless
without that property (an address without an address). Firewall rules are never
dropped, because a missing rule would change the meaning of those after it.
"""

from __future__ import annotations

import re
from typing import Any, Callable, TypeVar

from ..model import entities as e
from ..model import values as v
from ..model.config import RouterConfig, UnresolvedReference
from ..model.source import DiagnosticLog
from .commands import Menu, menu_name
from .lexer import Value
from .records import Record, RecordStore

T = TypeVar("T")

#: `/interface <menu>` items that are interfaces themselves.
INTERFACE_KINDS = (
    "6to4 bonding bridge eoip eoipv6 ethernet gre gre6 ipip ipipv6 l2tp-client l2tp-server lte "
    "macsec macvlan ovpn-client ovpn-server pppoe-client pppoe-server pptp-client pptp-server "
    "sstp-client sstp-server veth vlan vpls vrrp vxlan wifi wifiwave2 wireguard wireless"
).split()

#: Kinds whose `interface` property names the interface underneath.
_STACKED_KINDS = {"vlan", "vrrp", "macvlan", "macsec", "pppoe-client"}

_SETTINGS = {
    ("ip", "settings"): lambda c: c.ip_settings,
    ("ipv6", "settings"): lambda c: c.ipv6_settings,
    ("routing", "settings"): lambda c: c.routing_settings,
}

_SERVICE_SETTINGS = {("ip", "dns"), ("snmp",), ("ip", "proxy"), ("ip", "socks")}

FIREWALL_TABLES = ("raw", "mangle", "nat", "filter")

_FIREWALL_MENUS = [(f, "firewall", t) for f in ("ip", "ipv6") for t in FIREWALL_TABLES + ("address-list",)]

MODELLED: set[Menu] = {
    *(("interface", kind) for kind in INTERFACE_KINDS),
    ("interface", "bridge", "port"),
    ("interface", "bridge", "vlan"),
    ("interface", "list"),
    ("interface", "list", "member"),
    ("interface", "wireguard", "peers"),
    ("ip", "address"),
    ("ipv6", "address"),
    ("ip", "pool"),
    ("ip", "dhcp-server"),
    ("ip", "dhcp-server", "network"),
    ("ip", "dhcp-server", "lease"),
    ("ip", "dhcp-client"),
    ("ip", "route"),
    ("ipv6", "route"),
    ("ip", "vrf"),
    ("ip", "service"),
    ("routing", "table"),
    ("routing", "rule"),
    ("routing", "bgp", "connection"),
    ("routing", "bgp", "template"),
    ("routing", "bgp", "instance"),
    *_FIREWALL_MENUS,
}

_LEGACY_MENUS = {
    ("routing", "bgp", "peer"),
    ("routing", "bgp", "network"),
    ("routing", "bgp", "aggregate"),
    ("ip", "route", "rule"),
    ("ip", "route", "vrf"),
}

_FACTORY_PORT = re.compile(
    r"(ether|combo|sfp|sfpplus|sfp-sfpplus|sfp28-|qsfp28-|qsfpplus|qsfp|wlan|wifi|lte|ppp-out)\d+(-\d+)?|lo"
)

#: Names that interface matchers accept without any such interface existing.
_INTERFACE_WORDS = {"all", "none", "dynamic", "static", "all-ethernet", "all-ppp", "all-vlan", "all-wireless"}

_ADDRESS_MATCHERS = {"src-address", "dst-address"}
_PORT_MATCHERS = {"src-port", "dst-port", "port", "packet-size"}
_SET_MATCHERS = {"connection-state", "connection-nat-state", "src-address-type", "dst-address-type"}
_NAME_MATCHERS = {
    "in-interface", "out-interface", "in-interface-list", "out-interface-list", "in-bridge-port", "out-bridge-port",
    "in-bridge-port-list", "out-bridge-port-list", "src-address-list", "dst-address-list", "protocol",
    "src-mac-address", "connection-mark", "packet-mark", "routing-mark", "routing-table", "connection-type",
    "ipsec-policy", "icmp-options", "dscp", "layer7-protocol", "content", "tls-host", "hotspot", "priority",
    "ingress-priority", "ipv4-options", "headers", "hop-limit", "ttl", "tcp-mss", "connection-bytes",
    "connection-rate", "connection-limit", "limit", "dst-limit", "nth", "random", "time", "psd",
    "per-connection-classifier", "fragment", "tcp-flags", "realm",
}  # fmt: skip
#: A leading `!` here belongs to the first list element, not to the matcher.
_ELEMENT_NEGATION = {"tcp-flags"}
_ACTION_PARAMETERS = {
    "to-addresses", "to-address", "to-ports", "jump-target", "reject-with", "address-list", "address-list-timeout",
    "log", "log-prefix", "passthrough", "new-connection-mark", "new-packet-mark", "new-routing-mark", "new-dscp",
    "new-mss", "new-ttl", "new-hop-limit", "new-priority", "route-dst", "sniff-target", "sniff-target-port",
    "randomise-ports", "same-not-by-dst", "hw-offload",
}  # fmt: skip

_COMMON = {"disabled", "comment", "copy-from"}


class Reader:
    """Typed access to one record, remembering what was read and what failed."""

    def __init__(self, record: Record, log: DiagnosticLog) -> None:
        self.record = record
        self.log = log
        self.used = set(_COMMON)
        self.complete = not record.damaged
        self.line = record.origins[-1].line if record.origins else 0
        self.menu = menu_name(record.menu)

    def fail(self, code: str, message: str) -> None:
        self.complete = False
        self.log.error(code, message, self.line, self.menu)

    def raw(self, key: str) -> Value | None:
        self.used.add(key)
        return self.record.properties.get(key)

    def get(self, key: str, decode: Callable[[str], T], default: Any = None) -> T | Any:
        """Decode a property. Unset gives `default`.

        Unusable gives None, () or "unknown" to match the type of `default`, so
        a guess is never mistaken for a value. Numbers and flags fall back to the
        default, and `complete` becomes False in every case.
        """
        value = self.raw(key)
        if value is None or (value.text == "" and not value.dynamic):
            return default
        failed: Any = None
        if isinstance(default, (bool, int, tuple)):
            failed = default
        elif isinstance(default, str):
            failed = "unknown"
        if value.dynamic:
            self.fail("dynamic-value", f"'{key}' depends on a script expression and is unknown.")
            return failed
        try:
            return decode(value.text)
        except ValueError as problem:
            # ipaddress errors repeat the input; that is fine, these are never secrets.
            self.fail("bad-value", f"'{key}' is not usable: {problem}.")
            return failed

    def text(self, key: str, default: str | None = None) -> Any:
        return self.get(key, str, default)

    def flag(self, key: str, default: bool = False) -> bool:
        return self.get(key, v.parse_bool, default)

    def number(self, key: str, default: int | None = None, low: int = 0, high: int = 2**32 - 1) -> Any:
        return self.get(key, lambda text: v.parse_int(text, low, high), default)

    def names(self, key: str) -> tuple[str, ...]:
        return self.get(key, v.parse_list, ())

    def require(self, key: str, decode: Callable[[str], T] = str) -> T | None:
        value = self.raw(key)
        if value is None or (value.text == "" and not value.dynamic):
            self.fail("missing-property", f"Required property '{key}' is missing.")
            return None
        return self.get(key, decode)

    def common(self) -> dict[str, Any]:
        """Fields of `Entity`. Call last, when everything else has been read."""
        disabled = self.flag("disabled")
        comment = self.record.properties.get("comment")
        return {
            "origins": tuple(self.record.origins),
            "disabled": disabled,
            "comment": comment.text if comment else None,
            "complete": self.complete,
            "unmodelled": {k: val.text for k, val in self.record.properties.items() if k not in self.used},
            "export_notes": tuple(self.record.notes),
        }


class Builder:
    def __init__(self, store: RecordStore, log: DiagnosticLog, config: RouterConfig) -> None:
        self.store = store
        self.log = log
        self.config = config

    def build(self) -> RouterConfig:
        self._interfaces()
        self._addressing()
        self._routing()
        self._bgp()
        for family in (4, 6):
            for table in FIREWALL_TABLES:
                self._firewall(family, table)
            self._address_lists(family)
        self._system()
        self._resolve_interfaces()
        self._menus()
        return self.config

    def _read(self, *menu: str) -> list[Reader]:
        return [Reader(record, self.log) for record in self.store.get(*menu)]

    # -- interfaces ---------------------------------------------------------

    def _interfaces(self) -> None:
        for kind in INTERFACE_KINDS:
            for r in self._read("interface", kind):
                default_name = r.text("default-name")
                name = r.text("name") or default_name
                if not name:
                    # Unnamed items get a name from the router; we cannot know it.
                    r.fail("missing-property", "Interface has no name; ignored.")
                    continue
                self.config.interfaces.append(self._interface(r, kind, name, default_name))

        c = self.config
        for r in self._read("interface", "bridge", "port"):
            c.bridge_ports.append(
                e.BridgePort(
                    bridge=r.require("bridge"),
                    interface=r.require("interface"),
                    pvid=r.number("pvid", 1, 1, 4094),
                    frame_types=r.text("frame-types", "admit-all"),
                    ingress_filtering=r.flag("ingress-filtering", True),
                    **r.common(),
                )
            )
        for r in self._read("interface", "bridge", "vlan"):
            c.bridge_vlans.append(
                e.BridgeVlan(
                    bridge=r.require("bridge"),
                    vlan_ids=r.require("vlan-ids", lambda t: v.parse_int_ranges(t, 1, 4094)) or (),
                    tagged=r.names("tagged"),
                    untagged=r.names("untagged"),
                    **r.common(),
                )
            )
        for r in self._read("interface", "list"):
            if name := r.require("name"):
                include, exclude = r.names("include"), r.names("exclude")
                c.interface_lists.append(e.InterfaceList(name=name, include=include, exclude=exclude, **r.common()))
        for r in self._read("interface", "list", "member"):
            c.interface_list_members.append(
                e.InterfaceListMember(list=r.require("list"), interface=r.require("interface"), **r.common())
            )
        for r in self._read("interface", "wireguard", "peers"):
            c.wireguard_peers.append(
                e.WireGuardPeer(
                    interface=r.require("interface"),
                    allowed_addresses=r.get(
                        "allowed-address", lambda t: tuple(v.parse_network(p) for p in v.parse_list(t)), ()
                    ),
                    endpoint_address=r.text("endpoint-address"),
                    **r.common(),
                )
            )

    @staticmethod
    def _interface(r: Reader, kind: str, name: str, default_name: str | None) -> e.Interface:
        mtu = r.get("mtu", lambda t: None if t == "auto" else v.parse_int(t, 0, 65535))
        base = dict(name=name, kind=kind, default_name=default_name, mtu=mtu, mac_address=r.text("mac-address"))
        if kind in _STACKED_KINDS:
            base["parent"] = r.require("interface")
        if kind.endswith("-client"):
            base["add_default_route"] = r.flag("add-default-route")
            base["default_route_distance"] = r.number("default-route-distance", 1, 0, 255)
        if kind == "bridge":
            filtering, pvid = r.flag("vlan-filtering"), r.number("pvid", 1, 1, 4094)
            mode = r.text("protocol-mode", "rstp")
            frames, ingress = r.text("frame-types", "admit-all"), r.flag("ingress-filtering", True)
            return e.Bridge(
                **base,
                vlan_filtering=filtering,
                pvid=pvid,
                protocol_mode=mode,
                frame_types=frames,
                ingress_filtering=ingress,
                **r.common(),
            )
        if kind == "vlan":
            vlan_id = r.require("vlan-id", lambda t: v.parse_int(t, 1, 4094))
            return e.VlanInterface(**base, vlan_id=vlan_id, **r.common())
        if kind == "bonding":
            slaves, mode = r.names("slaves"), r.text("mode", "balance-rr")
            return e.Bonding(**base, slaves=slaves, mode=mode, **r.common())
        return e.Interface(**base, **r.common())

    # -- addressing ---------------------------------------------------------

    def _addressing(self) -> None:
        c = self.config
        for family in ("ip", "ipv6"):
            version = 4 if family == "ip" else 6
            for r in self._read(family, "address"):
                address = r.require("address", _of_version(v.parse_interface_address, version))
                interface = r.require("interface")
                if address is None:
                    continue
                network = r.get("network", v.parse_address)
                pool = r.text("from-pool")
                c.addresses.append(
                    e.IpAddress(address=address, interface=interface, network=network, from_pool=pool, **r.common())
                )
        for r in self._read("ip", "pool"):
            if name := r.require("name"):
                ranges = r.require("ranges", v.parse_address_ranges) or ()
                c.pools.append(e.IpPool(name=name, ranges=ranges, next_pool=r.text("next-pool"), **r.common()))
        for r in self._read("ip", "dhcp-server"):
            c.dhcp_servers.append(
                e.DhcpServer(
                    name=r.text("name"),
                    interface=r.require("interface"),
                    address_pool=r.text("address-pool"),
                    relay=r.get("relay", v.parse_address),
                    **r.common(),
                )
            )
        for r in self._read("ip", "dhcp-server", "network"):
            network = r.require("address", v.parse_network)
            gateways = r.get("gateway", _addresses, ())
            servers = r.get("dns-server", _addresses, ())
            if network is not None:
                c.dhcp_networks.append(
                    e.DhcpNetwork(address=network, gateways=gateways, dns_servers=servers, **r.common())
                )
        for r in self._read("ip", "dhcp-server", "lease"):
            c.dhcp_leases.append(
                e.DhcpLease(
                    address=r.get("address", _lease_address),
                    mac_address=r.text("mac-address"),
                    server=r.text("server"),
                    **r.common(),
                )
            )
        for r in self._read("ip", "dhcp-client"):
            c.dhcp_clients.append(
                e.DhcpClient(
                    interface=r.require("interface"),
                    add_default_route=r.text("add-default-route", "yes"),
                    default_route_distance=r.number("default-route-distance", 1, 0, 255),
                    **r.common(),
                )
            )

    # -- routing ------------------------------------------------------------

    def _routing(self) -> None:
        c = self.config
        for family, default in (("ip", "0.0.0.0/0"), ("ipv6", "::/0")):
            version = 4 if family == "ip" else 6
            for r in self._read(family, "route"):
                destination = r.get(
                    "dst-address", _of_version(v.parse_network, version), v.parse_network(default)
                )
                if destination is None:
                    continue
                table = r.text("routing-table", "main")
                if mark := r.text("routing-mark"):
                    table = mark
                    self.log.warning("legacy-syntax", "'routing-mark' is v6 syntax; read as the table.", r.line, r.menu)
                kind = r.text("type")
                gateways = r.get("gateway", lambda t: tuple(v.parse_gateway(p) for p in v.parse_list(t)), ())
                blackhole = r.flag("blackhole") or kind in ("blackhole", "unreachable", "prohibit")
                if not gateways and not blackhole and r.complete:
                    r.fail("missing-property", "Route has neither a gateway nor 'blackhole'.")
                c.routes.append(
                    e.Route(
                        destination=destination,
                        gateways=gateways,
                        distance=r.number("distance", 1, 0, 255),
                        routing_table=table,
                        blackhole=blackhole,
                        check_gateway=r.text("check-gateway"),
                        preferred_source=r.get("pref-src", v.parse_address),
                        scope=r.number("scope", 30, 0, 255),
                        target_scope=r.number("target-scope", 10, 0, 255),
                        **r.common(),
                    )
                )
        for r in self._read("routing", "table"):
            if name := r.require("name"):
                # Exported as a bare `fib`, which carries no yes/no value.
                c.routing_tables.append(e.RoutingTable(name=name, fib=r.raw("fib") is not None, **r.common()))
        for index, r in enumerate(self._read("routing", "rule")):
            c.routing_rules.append(
                e.RoutingRule(
                    index=index,
                    action=r.text("action", "lookup"),
                    table=r.text("table"),
                    source=r.get("src-address", v.parse_network),
                    destination=r.get("dst-address", v.parse_network),
                    interface=r.text("interface"),
                    routing_mark=r.text("routing-mark"),
                    **r.common(),
                )
            )
        for r in self._read("ip", "vrf"):
            if name := r.require("name"):
                c.vrfs.append(e.Vrf(name=name, interfaces=r.names("interfaces"), **r.common()))

    def _bgp(self) -> None:
        c = self.config
        for r in self._read("routing", "bgp", "instance"):
            if name := r.require("name"):
                local_as, router_id, vrf = r.get("as", v.parse_asn), r.text("router-id"), r.text("vrf")
                c.bgp_instances.append(
                    e.BgpInstance(name=name, local_as=local_as, router_id=router_id, vrf=vrf, **r.common())
                )
        for r in self._read("routing", "bgp", "template"):
            c.bgp_templates.append(e.BgpTemplate(**self._bgp_settings(r), **r.common()))
        for r in self._read("routing", "bgp", "connection"):
            settings = self._bgp_settings(r)
            c.bgp_connections.append(
                e.BgpConnection(
                    **settings,
                    instance=r.text("instance"),
                    local_address=r.text("local.address"),
                    local_role=r.require("local.role"),
                    remote_address=r.require("remote.address", v.parse_network),
                    remote_as=r.get("remote.as", v.parse_asn),
                    **r.common(),
                )
            )

    @staticmethod
    def _bgp_settings(r: Reader) -> dict[str, Any]:
        return dict(
            name=r.text("name"),
            local_as=r.get("as", v.parse_asn),
            router_id=r.text("router-id"),
            templates=r.names("templates"),
            routing_table=r.text("routing-table"),
            vrf=r.text("vrf"),
            input_filter=r.text("input.filter"),
            output_filter=r.text("output.filter-chain"),
            output_network=r.text("output.network"),
            redistribute=r.names("output.redistribute"),
        )

    # -- firewall -----------------------------------------------------------

    def _firewall(self, family: int, table: str) -> None:
        menu = "ip" if family == 4 else "ipv6"
        for index, r in enumerate(self._read(menu, "firewall", table)):
            matchers, parameters = {}, {}
            for key in r.record.properties:
                if key in _ACTION_PARAMETERS:
                    parameters[key] = r.raw(key).text
                elif (matcher := self._matcher(r, key, family)) is not None:
                    matchers[key] = matcher
            rule = e.FirewallRule(
                family=family,
                table=table,
                index=index,
                chain=r.require("chain"),
                action=r.text("action", "accept"),
                matchers=matchers,
                parameters=parameters,
                order_certain=r.record.order_certain,
                **r.common(),
            )
            self.config.firewall_rules.append(rule)

    @staticmethod
    def _matcher(r: Reader, key: str, family: int) -> v.Matcher | None:
        """Decode a match condition; None if `key` is not a known matcher."""
        decode: Callable[[str], Any]
        if key in _ADDRESS_MATCHERS:
            decode = _of_version(v.parse_address_range, family)
        elif key in _PORT_MATCHERS:
            decode = v.parse_int_ranges
        elif key in _SET_MATCHERS:
            decode = lambda text: frozenset(v.parse_list(text))  # noqa: E731
        elif key in _NAME_MATCHERS:
            decode = str
        else:
            return None
        raw = r.raw(key)
        assert raw is not None
        negated = raw.text.startswith("!") and key not in _ELEMENT_NEGATION
        body = raw.text[1:] if negated else raw.text
        if raw.dynamic:
            r.fail("dynamic-value", f"'{key}' depends on a script expression and is unknown.")
            return v.Matcher(raw.text, None, False)
        try:
            if not body:
                raise ValueError("value is empty")
            return v.Matcher(raw.text, decode(body), negated)
        except ValueError as problem:
            r.fail("bad-value", f"'{key}' is not usable: {problem}.")
            return v.Matcher(raw.text, None, negated)

    def _address_lists(self, family: int) -> None:
        for r in self._read("ip" if family == 4 else "ipv6", "firewall", "address-list"):
            text = r.require("address")
            address, domain = None, None
            if text:
                try:
                    address = _of_version(v.parse_address_range, family)(text)
                except ValueError as problem:
                    if re.fullmatch(r"(?=.*[a-zA-Z])[\w-]+(\.[\w-]+)*\.?", text):
                        domain = text
                    else:
                        r.fail("bad-value", f"'address' is not usable: {problem}.")
            name, timeout = r.require("list"), r.raw("timeout") is not None
            self.config.address_lists.append(
                e.AddressListEntry(
                    family=family, list=name, address=address, domain=domain, dynamic_timeout=timeout, **r.common()
                )
            )

    # -- whole-config steps -------------------------------------------------

    def _system(self) -> None:
        identity = self.store.settings.get(("system", "identity"))
        if identity and (name := identity.properties.get("name")):
            self.config.identity = name.text
        for menu in _SERVICE_SETTINGS:
            if record := self.store.settings.get(menu):
                r = Reader(record, self.log)
                values = {k: val.text for k, val in record.properties.items()}
                self.config.settings[r.menu] = e.Settings(values=values, origins=tuple(record.origins), complete=r.complete)
        for r in self._read("ip", "service"):
            if name := r.require("name"):
                port = r.number("port", None, 1, 65535)
                # Newer releases call the property `available-from`.
                key = "available-from" if "available-from" in r.record.properties else "address"
                allowed = r.get(key, lambda t: tuple(v.parse_network(p) for p in v.parse_list(t)), ())
                self.config.services.append(e.IpService(name=name, port=port, allowed=allowed, **r.common()))
        for (menu, _), target in _SETTINGS.items():
            if record := self.store.settings.get((menu, "settings")):
                target(self.config).update({k: val.text for k, val in record.properties.items()})

    def _resolve_interfaces(self) -> None:
        """Classify every interface reference as declared, implicit or unresolved."""
        c = self.config
        known = {i.name for i in c.interfaces} | _INTERFACE_WORDS | {vrf.name for vrf in c.vrfs}
        renamed = {i.default_name for i in c.interfaces if i.default_name and i.default_name != i.name}
        for name, used_by, entity in self._interface_references():
            if name is None or name in known or name.startswith("<"):
                continue  # `<pppoe-user>` style names are created at run time
            if _FACTORY_PORT.fullmatch(name) and name not in renamed:
                kind = "loopback" if name == "lo" else "ethernet"
                for prefix, other in (("wlan", "wireless"), ("wifi", "wifi"), ("lte", "lte"), ("ppp", "ppp-client")):
                    kind = other if name.startswith(prefix) else kind
                c.interfaces.append(e.Interface(name=name, kind=kind, default_name=name, implicit=True))
                known.add(name)
                continue
            deleted = re.fullmatch(r"\*[0-9A-F]+", name) is not None
            c.unresolved.append(UnresolvedReference(name, used_by, entity.origins[-1], deleted))

    def _interface_references(self):
        c = self.config
        lists = {item.name for item in c.interface_lists}
        for interface in list(c.interfaces):
            if interface.parent:
                yield interface.parent, f"/interface {interface.kind} interface", interface
        for bond in c.bondings:
            for slave in bond.slaves:
                yield slave, "/interface bonding slaves", bond
        for port in c.bridge_ports:
            yield port.bridge, "/interface bridge port bridge", port
            if port.interface not in lists:  # a port entry may name a whole list
                yield port.interface, "/interface bridge port interface", port
        for entry in c.bridge_vlans:
            yield entry.bridge, "/interface bridge vlan bridge", entry
            for name in entry.tagged:
                yield name, "/interface bridge vlan tagged", entry
            for name in entry.untagged:
                yield name, "/interface bridge vlan untagged", entry
        for member in c.interface_list_members:
            yield member.interface, "/interface list member interface", member
        for peer in c.wireguard_peers:
            yield peer.interface, "/interface wireguard peers interface", peer
        for address in c.addresses:
            menu = "/ip" if address.address.version == 4 else "/ipv6"
            yield address.interface, f"{menu} address interface", address
        for server in c.dhcp_servers:
            yield server.interface, "/ip dhcp-server interface", server
        for client in c.dhcp_clients:
            yield client.interface, "/ip dhcp-client interface", client
        for vrf in c.vrfs:
            for name in vrf.interfaces:
                if name not in lists:
                    yield name, "/ip vrf interfaces", vrf
        for rule in c.routing_rules:
            yield rule.interface, "/routing rule interface", rule
        for route in c.routes:
            menu = "/ip" if route.destination.version == 4 else "/ipv6"
            for gateway in route.gateways:
                yield gateway.interface, f"{menu} route gateway", route
        for rule in c.firewall_rules:
            menu = "/ip" if rule.family == 4 else "/ipv6"
            for key in ("in-interface", "out-interface", "in-bridge-port", "out-bridge-port"):
                matcher = rule.matchers.get(key)
                if matcher and matcher.known:
                    yield matcher.value, f"{menu} firewall {rule.table} {key}", rule

    def _menus(self) -> None:
        seen = {menu for menu, items in self.store.items.items() if items} | set(self.store.settings)
        self.config.unmodelled_menus = sorted(menu_name(m) for m in seen - MODELLED - {("system", "identity")} - set(_SETTINGS) - _SERVICE_SETTINGS)
        for menu in sorted(seen & _LEGACY_MENUS):
            source = (self.store.items.get(menu) or [self.store.settings.get(menu)])[0]
            self.log.warning(
                "legacy-syntax",
                "RouterOS v6 menu; its content is not analysed.",
                source.origins[0].line if source and source.origins else 1,
                menu_name(menu),
            )


def _addresses(text: str) -> tuple[v.IPAddress, ...]:
    return tuple(v.parse_address(part) for part in v.parse_list(text))


def _lease_address(text: str) -> v.IPAddress | None:
    """A lease may name a pool instead of an address."""
    return None if re.match(r"[a-zA-Z]", text) and ":" not in text else v.parse_address(text)


def _of_version(decode: Callable[[str], Any], version: int) -> Callable[[str], Any]:
    """Wrap a decoder so that it rejects the other address family."""

    def checked(text: str) -> Any:
        value = decode(text)
        actual = value.start.version if isinstance(value, v.AddressRange) else value.version
        if actual != version:
            raise ValueError(f"expected IPv{version}")
        return value

    return checked
