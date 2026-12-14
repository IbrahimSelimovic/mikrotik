"""Segments, zones, connected networks and route resolution."""

import ipaddress
import time
import unittest

from . import EXAMPLES
from mni import parse_file, parse_text
from mni.topology import HopStatus, SegmentKey, State, build_topology

BRIDGE = "/interface bridge add name=br vlan-filtering=yes\n"


def topo(text, version="7.15"):
    return build_topology(parse_text(f"# 2026-01-01 00:00:00 by RouterOS {version}\n{text}"))


def members(topology, base, vlan_id=None):
    segment = topology.segments.get(SegmentKey(base, vlan_id))
    return segment and {m.interface + ("/T" if m.tagged else "") for m in segment.members}


def ip(text):
    return ipaddress.ip_address(text)


class Segments(unittest.TestCase):
    def test_plain_bridge_is_one_domain_and_passes_tags(self):
        t = topo(
            "/interface bridge add name=br\n/interface bridge port\nadd bridge=br interface=ether1\n"
            "add bridge=br interface=ether2 pvid=20\nadd bridge=br interface=ether3 disabled=yes\n"
            "/interface vlan add interface=br name=v5 vlan-id=5\n"
        )
        self.assertEqual(members(t, "br"), {"br", "ether1", "ether2"})
        self.assertEqual(members(t, "br", 5), {"br/T", "ether1/T", "ether2/T"})

    def test_pvid_membership(self):
        t = topo(
            BRIDGE + "/interface bridge port\nadd bridge=br interface=ether1 pvid=10\n"
            "add bridge=br interface=ether2 pvid=10 frame-types=admit-only-vlan-tagged\n"
            "add bridge=br interface=ether3 pvid=10 frame-types=admit-only-vlan-tagged ingress-filtering=no\n"
            "/interface bridge vlan add bridge=br vlan-ids=10 tagged=ether2\n"
        )
        # Tagged-only keeps ether2 out, but has no effect without ingress filtering.
        self.assertEqual(members(t, "br", 10), {"ether1", "ether3", "ether2/T"})
        self.assertEqual(members(t, "br", 1), {"br"})

    def test_tagged_only_bridge_has_no_untagged_segment(self):
        t = topo("/interface bridge add name=br vlan-filtering=yes frame-types=admit-only-vlan-tagged\n")
        self.assertIsNone(t.segment_of("br"))

    def test_vlan_interface_needs_the_bridge_as_member(self):
        text = BRIDGE + "/interface vlan add interface=br name=v10 vlan-id=10\n"
        self.assertIsNone(topo(text, "7.15.3").segment_of("v10"))
        t = topo(text, "7.16")  # added automatically from here on
        self.assertEqual((members(t, "br", 10), t.gaps), ({"br/T"}, []))
        by_hand = text + "/interface bridge vlan add bridge=br vlan-ids=10 tagged=ether1\n"
        self.assertEqual([g.subject for g in topo(by_hand, "7.16").gaps], ["v10"])

    def test_trunk_ranges_do_not_explode(self):
        t = topo(
            BRIDGE + "/interface bridge port add bridge=br interface=ether1\n"
            "/interface bridge vlan add bridge=br vlan-ids=2-4094 tagged=br,ether1\n"
            "/interface vlan add interface=br name=v7 vlan-id=7\n"
        )
        self.assertEqual(len(t.segments), 2)
        self.assertEqual(members(t, "br", 7), {"br/T", "ether1/T"})
        self.assertEqual(str(t.trunks[0].vlan_ids), "2-4094")

    def test_bond_in_bridge_and_qinq(self):
        t = topo(
            "/interface bridge add name=br\n/interface bonding add name=bond slaves=ether1,ether2\n"
            "/interface bridge port add bridge=br interface=bond\n"
            "/interface vlan\nadd interface=ether5 name=s vlan-id=100\nadd interface=s name=c vlan-id=7\n"
        )
        self.assertEqual(t.master_of("ether1"), "br")
        self.assertEqual(members(t, "br"), {"br", "bond"})
        self.assertEqual(str(t.segment_of("c").key), "s:7")

    def test_vrrp_shares_the_parent_segment(self):
        t = topo("/interface vrrp add interface=ether1 name=vr\n/ip address add address=10.0.0.1/24 interface=ether1\n")
        self.assertIs(t.segment_of("vr"), t.segment_of("ether1"))

    def test_disabled_parent_takes_vlan_down(self):
        t = topo(
            "/interface ethernet set [ find default-name=ether1 ] disabled=yes\n"
            "/interface vlan add interface=ether1 name=v vlan-id=5\n/ip address add address=10.0.0.1/24 interface=v\n"
        )
        self.assertIs(t.networks[0].state, State.INACTIVE)

    def test_port_from_interface_list(self):
        t = topo(
            "/interface bridge add name=br\n/interface list add name=P\n/interface list member add interface=ether3 list=P\n"
            "/interface bridge port add bridge=br interface=P\n"
        )
        self.assertEqual((members(t, "br"), t.gaps), ({"br", "ether3"}, []))

    def test_loops_and_double_membership_do_not_hang(self):
        t = topo(
            "/interface vlan\nadd interface=b name=a vlan-id=1\nadd interface=a name=b vlan-id=2\n"
            "/interface bridge\nadd name=x\nadd name=y\n/interface bridge port\n"
            "add bridge=x interface=y\nadd bridge=y interface=x\nadd bridge=y interface=ether1\nadd bridge=x interface=ether1\n"
        )
        self.assertEqual(t.masters["ether1"], "y")
        self.assertIn("ether1", [g.subject for g in t.gaps])


class Zones(unittest.TestCase):
    def test_include_exclude_static_order(self):
        t = topo(
            "/interface list\nadd name=A\nadd name=B\nadd include=A exclude=B name=C\nadd include=nope name=D\n"
            "/interface list member\nadd list=A interface=ether1\nadd list=A interface=ether2\nadd list=A interface=ether3\n"
            "add list=B interface=ether1\nadd list=B interface=ether2\nadd list=C interface=ether2\n"
        )
        # ether2 is excluded, then added back as a static member.
        self.assertEqual(t.zones["C"].members, {"ether2", "ether3"})
        self.assertFalse(t.zones["D"].complete)
        self.assertEqual(t.zones_of("ether1"), {"A", "B", "all", "static"})

    def test_include_loop(self):
        t = topo("/interface list\nadd name=A include=B\nadd name=B include=A\n")
        self.assertFalse(t.zones["A"].complete or t.zones["B"].complete)


class Routes(unittest.TestCase):
    BASE = "/ip address add address=10.0.0.1/24 interface=ether1\n"

    def hops(self, text):
        return [(h.status, h.interface) for h in topo(self.BASE + text).routes[-1].hops]

    def test_hop_status(self):
        cases = {
            "gateway=10.0.0.2": (HopStatus.DIRECT, "ether1"),
            "gateway=ether2": (HopStatus.DIRECT, "ether2"),
            "gateway=10.0.0.1": (HopStatus.SELF, None),
            "gateway=10.9.9.9": (HopStatus.UNREACHABLE, None),
            "gateway=10.9.9.9%ether1": (HopStatus.DIRECT, "ether1"),
            "gateway=vlan77": (HopStatus.UNKNOWN, "vlan77"),
        }
        for text, expected in cases.items():
            with self.subTest(text):
                self.assertEqual(self.hops(f"/ip route add {text}\n"), [expected])

    def test_recursive_needs_matching_scope(self):
        for order in (1, -1):
            for target, expected in (("target-scope=30", HopStatus.RECURSIVE), ("", HopStatus.UNREACHABLE)):
                lines = ["add dst-address=8.8.8.8/32 gateway=10.0.0.2", f"add dst-address=10.50.0.0/16 gateway=8.8.8.8 {target}"]
                t = topo(self.BASE + "/ip route\n" + "\n".join(lines[::order]) + "\n")
                route = next(r for r in t.routes if r.route.destination.prefixlen == 16)
                self.assertIs(route.hops[0].status, expected, (order, target))

    def test_mutually_dependent_routes_never_become_active(self):
        t = topo(
            "/ip route\nadd dst-address=10.1.0.0/16 gateway=10.2.0.1 scope=10\nadd dst-address=10.2.0.0/16 gateway=10.1.0.1 scope=10\n"
        )
        self.assertEqual([r.state for r in t.routes], [State.INACTIVE] * 2)

    def test_tables(self):
        t = topo(
            self.BASE + "/routing table add fib name=isp2\n/ip route\nadd gateway=10.0.0.2 routing-table=isp2\n"
            "add gateway=10.0.0.2 routing-table=missing\nadd gateway=10.0.0.2@isp2 dst-address=10.5.0.0/16\n"
        )
        # A plain table resolves its gateways in main.
        self.assertEqual([r.state for r in t.routes], [State.ACTIVE, State.INACTIVE, State.INACTIVE])
        self.assertIn("not defined", t.routes[1].reason)

    def test_vrf(self):
        t = topo(
            "/interface list add name=CUST\n/interface list member add interface=ether2 list=CUST\n/ip vrf add interfaces=CUST name=c1\n"
            "/ip address\nadd address=10.0.0.1/24 interface=ether1\nadd address=10.0.0.1/24 interface=ether2\nadd address=10.7.0.1/24 interface=ether1\n"
            "/ip route\nadd gateway=10.0.0.9 routing-table=c1\nadd gateway=10.7.0.9 routing-table=c1\nadd gateway=10.7.0.9@main routing-table=c1\n"
        )
        self.assertEqual([n.table for n in t.networks], ["main", "c1", "main"])
        self.assertEqual([(r.hops[0].status, r.hops[0].interface) for r in t.routes],
                         [(HopStatus.DIRECT, "ether2"), (HopStatus.UNKNOWN, None), (HopStatus.DIRECT, "ether1")])  # fmt: skip

    def test_dhcp_uplink_makes_results_uncertain(self):
        t = topo(self.BASE + "/ip dhcp-client add interface=ether8\n/ip route add dst-address=10.3.0.0/16 gateway=100.64.0.1\n")
        self.assertIs(t.routes[0].hops[0].status, HopStatus.UNKNOWN)
        self.assertEqual([(u.interface, u.source, u.certain) for u in t.uplinks], [("ether8", "dhcp-client", False)])

    def test_long_chain_and_many_routes_stay_fast(self):
        routes = "".join(f"add dst-address=10.{i >> 8}.{i & 255}.0/24 gateway=10.0.0.{i % 250 + 2} scope=10\n" for i in range(5000))
        looping = "".join(f"add dst-address=0.0.0.0/{i % 8} gateway=99.0.0.{i} scope=10\n" for i in range(200))
        started = time.perf_counter()
        topo(self.BASE + "/ip route\n" + routes + looping)
        self.assertLess(time.perf_counter() - started, 15)


class Lookup(unittest.TestCase):
    def test_selection(self):
        t = topo(
            "/ip address\nadd address=10.0.0.1/24 interface=ether1\nadd address=10.1.0.1/24 interface=ether2\n/ip route\n"
            "add gateway=10.0.0.2\nadd gateway=10.1.0.2 distance=5\nadd dst-address=10.9.0.0/16 gateway=10.0.0.2,10.1.0.2\n"
            "add dst-address=10.9.9.0/24 blackhole\nadd dst-address=10.9.8.0/24 gateway=172.31.0.1\n"
        )
        cases = {"10.0.0.1": "local", "10.0.0.7": "connected", "1.1.1.1": "route", "10.9.9.1": "blackhole", "10.9.8.1": "route"}
        for address, kind in cases.items():
            result = t.lookup(ip(address))
            self.assertEqual((result.kind, result.certain), (kind, True), address)
        self.assertEqual(t.lookup(ip("1.1.1.1")).routes[0].route.distance, 1)
        # The /24 with a dead gateway is skipped in favour of the /16.
        self.assertEqual(t.lookup(ip("10.9.8.1")).routes[0].route.destination.prefixlen, 16)

    def test_no_route_is_certain_only_without_dynamic_sources(self):
        text = "/ip address add address=10.0.0.1/24 interface=ether1\n"
        self.assertEqual((topo(text).lookup(ip("1.1.1.1")).kind, topo(text).lookup(ip("1.1.1.1")).certain), ("none", True))
        with_dhcp = topo(text + "/ip dhcp-client add interface=ether2\n")
        self.assertFalse(with_dhcp.lookup(ip("1.1.1.1")).certain)
        self.assertTrue(with_dhcp.lookup(ip("10.0.0.5")).certain)


class ExampleTopologies(unittest.TestCase):
    def test_office(self):
        t = build_topology(parse_file(EXAMPLES / "office_clean.rsc"))
        self.assertEqual(members(t, "bridge", 10), {"bridge/T", "ether2/T", "ether3", "ether4"})
        self.assertEqual(t.zones["MGMT"].members, {"vlan99-mgmt", "wg-remote"})
        self.assertEqual([(u.interface, u.certain) for u in t.uplinks], [("ether1-wan", True)])
        self.assertEqual(t.gaps, [])

    def test_branch_planted_faults_are_visible(self):
        t = build_topology(parse_file(EXAMPLES / "branch_problems.rsc"))
        by_destination = {str(r.route.destination): r for r in t.routes}
        self.assertIs(by_destination["10.99.0.0/16"].hops[0].status, HopStatus.UNREACHABLE)
        self.assertIn("not defined", by_destination["10.98.0.0/16"].reason)
        self.assertEqual([n.interface for n in t.networks].count("bridge-lan"), 2)
        self.assertNotIn("*B", members(t, "bridge-lab"))
        self.assertEqual(sorted(g.subject for g in t.gaps), ["*B", "192.168.1.1/24"])

    def test_edge(self):
        t = build_topology(parse_file(EXAMPLES / "edge_bgp.rsc"))
        self.assertEqual({r.state for r in t.routes}, {State.ACTIVE})
        # BGP could always install something more specific.
        self.assertFalse(t.lookup(ip("203.0.113.1")).certain)
        self.assertEqual(t.lookup(ip("192.0.2.200")).kind, "blackhole")
