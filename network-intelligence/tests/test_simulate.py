"""Packet flow: known outcomes, NAT, policy routing, and honest uncertainty."""

import contextlib
import io
import json
import random
import time
import unittest
from ipaddress import ip_address as ip

from . import EXAMPLES
from mni import parse_bytes, parse_file, parse_text
from mni.cli import main
from mni.simulate import Packet, SimulationError, Simulator, Verdict, simulate

ALLOW, DENY, UNDETERMINED = Verdict.ALLOW, Verdict.DENY, Verdict.UNDETERMINED

NET = (
    "/ip address\nadd address=10.0.0.1/24 interface=ether2\nadd address=192.0.2.2/24 interface=ether1\n"
    "/ip route add gateway=192.0.2.1\n"
)


def run(text, src="10.0.0.5", dst="8.8.8.8", port=443, **kw):
    config = parse_text("# 2026-01-01 00:00:00 by RouterOS 7.15\n" + NET + text)
    return simulate(config, Packet(ip(src), ip(dst), dst_port=port, **kw))


def filters(*rules):
    return "/ip firewall filter\n" + "".join(f"add {r}\n" for r in rules)


class Basics(unittest.TestCase):
    def test_default_is_accept(self):
        r = run("")
        self.assertEqual((r.verdict, r.path.chain, r.path.in_interface, r.path.out_interface), (ALLOW, "forward", "ether2", "ether1"))
        self.assertEqual((r.conditions, r.reasons), ((), ()))

    def test_first_match_wins(self):
        rules = ["chain=forward action=drop dst-port=443 protocol=tcp", "chain=forward action=accept"]
        self.assertEqual((run(filters(*rules)).verdict, run(filters(*rules[::-1])).verdict), (DENY, ALLOW))
        self.assertEqual(run(filters(*rules), port=80).verdict, ALLOW)
        self.assertEqual(run(filters(rules[0] + " disabled=yes")).verdict, ALLOW)

    def test_input_and_forward_are_separate(self):
        text = filters("chain=input action=drop")
        self.assertEqual((run(text).verdict, run(text, dst="10.0.0.1").verdict), (ALLOW, DENY))
        # Any of the router's addresses is local, whichever side it is on.
        self.assertEqual(run(text, dst="192.0.2.2").path.chain, "input")

    def test_matchers(self):
        cases = {
            "src-address=10.0.0.0/24": True,
            "src-address=!10.0.0.0/24": False,
            "dst-port=80,400-500 protocol=tcp": True,
            "dst-port=443 protocol=udp": False,
            "protocol=6": True,
            "in-interface=ether2 out-interface=ether1": True,
            "out-interface=!ether1": False,
            "connection-state=new": True,
            "connection-state=established,related": False,
            "dst-address-type=!local": True,
            "connection-nat-state=!dstnat": True,
            "tcp-flags=syn,!ack protocol=tcp": True,
            "tcp-flags=fin,syn protocol=tcp": False,
            "ipsec-policy=in,ipsec": False,
            "in-interface=all-ethernet": True,
        }
        for matcher, expected in cases.items():
            r = run(filters(f"chain=forward action=drop {matcher}"))
            self.assertEqual(r.verdict, DENY if expected else ALLOW, matcher)

    def test_icmp(self):
        text = filters("chain=input action=accept protocol=icmp icmp-options=8:0-255", "chain=input action=drop")
        for kind, verdict in ((8, ALLOW), (5, DENY), (None, UNDETERMINED)):
            self.assertEqual(run(text, dst="10.0.0.1", port=None, protocol="icmp", icmp_type=kind).verdict, verdict)

    def test_jump_and_return(self):
        text = filters(
            "chain=forward action=jump jump-target=web",
            "chain=forward action=drop",
            "chain=web action=return src-address=10.0.0.9",
            "chain=web action=accept dst-port=443 protocol=tcp",
        )
        self.assertEqual(run(text).verdict, ALLOW)
        self.assertEqual((run(text, port=80).verdict, run(text, src="10.0.0.9").verdict), (DENY, DENY))

    def test_endless_jump_is_contained(self):
        text = filters("chain=forward action=jump jump-target=a", "chain=a action=jump jump-target=b", "chain=b action=jump jump-target=a")
        self.assertEqual(run(text).verdict, UNDETERMINED)

    def test_raw(self):
        self.assertEqual(run("/ip firewall raw add chain=prerouting action=drop src-address=10.0.0.5\n").verdict, DENY)
        text = "/ip firewall raw add chain=prerouting action=notrack\n/ip firewall nat add chain=srcnat action=masquerade\n"
        r = run(text + filters("chain=forward action=accept connection-state=untracked", "chain=forward action=drop"))
        self.assertEqual((r.verdict, r.path.src), (ALLOW, "10.0.0.5"))  # untracked: no NAT

    def test_list_filled_by_an_earlier_rule(self):
        text = filters("chain=forward action=add-src-to-address-list address-list=seen", "chain=forward action=drop src-address-list=seen")
        self.assertEqual(run(text).verdict, DENY)

    def test_ip_forward_and_rp_filter(self):
        self.assertEqual(run("/ip settings set ip-forward=no\n").verdict, DENY)
        strict = "/ip settings set rp-filter=strict\n"
        self.assertEqual(run(strict).verdict, ALLOW)
        self.assertEqual(run(strict, src="172.16.0.1", in_interface="ether2").verdict, DENY)


class Nat(unittest.TestCase):
    def test_masquerade(self):
        self.assertEqual(run("/ip firewall nat add chain=srcnat action=masquerade out-interface=ether1\n").path.src, "192.0.2.2")

    def test_port_forward_passes_filter_with_new_destination(self):
        nat = "/ip firewall nat add chain=dstnat action=dst-nat dst-port=8080 protocol=tcp to-addresses=10.0.0.9 to-ports=80\n"
        text = nat + filters("chain=forward action=accept connection-nat-state=dstnat dst-address=10.0.0.9 dst-port=80 protocol=tcp",
                             "chain=forward action=drop")  # fmt: skip
        r = run(text, src="198.51.100.7", dst="192.0.2.2", port=8080)
        self.assertEqual((r.verdict, r.path.dst, r.path.dst_port, r.path.out_interface), (ALLOW, "10.0.0.9", 80, "ether2"))
        self.assertEqual(run(text, src="198.51.100.7", dst="192.0.2.2", port=81).path.chain, "input")

    def test_redirect_and_netmap(self):
        r = run("/ip firewall nat add chain=dstnat action=redirect to-ports=53 dst-port=53 protocol=udp\n", port=53, protocol="udp")
        self.assertEqual((r.path.chain, r.path.dst), ("input", "10.0.0.1"))
        r = run("/ip firewall nat add chain=dstnat action=netmap dst-address=10.9.0.0/24 to-addresses=10.0.0.0/24\n", dst="10.9.0.77")
        self.assertEqual(r.path.dst, "10.0.0.77")

    def test_nat_is_skipped_for_existing_connections(self):
        r = run("/ip firewall nat add chain=srcnat action=masquerade\n", connection_state="established")
        self.assertEqual(r.path.src, "10.0.0.5")
        self.assertTrue(any("new connections" in n for n in r.notes))

    def test_server_pool_is_undetermined(self):
        r = run("/ip firewall nat add chain=dstnat action=dst-nat to-addresses=10.0.0.8-10.0.0.9\n")
        self.assertEqual(r.verdict, UNDETERMINED)


class Routing(unittest.TestCase):
    ISP2 = (
        "/routing table add fib name=isp2\n/ip address add address=198.51.100.2/24 interface=ether3\n"
        "/ip route add gateway=198.51.100.1 routing-table=isp2\n"
    )
    MARK = "/ip firewall mangle add chain=prerouting action=mark-routing new-routing-mark=isp2 src-address=10.0.0.0/24 {}\n"

    def test_no_route_and_blackhole(self):
        self.assertEqual(run("/ip route add dst-address=8.0.0.0/8 blackhole\n").verdict, DENY)
        config = parse_text("/ip address add address=10.0.0.1/24 interface=ether2\n")
        self.assertIn("No route", simulate(config, Packet(ip("10.0.0.5"), ip("8.8.8.8"))).path.reason)

    def test_mark_routing(self):
        self.assertEqual(run(self.ISP2 + self.MARK.format("")).path.out_interface, "ether3")
        self.assertEqual(run(self.ISP2).path.out_interface, "ether1")

    def test_mark_overrides_local_delivery(self):
        """Documented v7 trap: by default marks are evaluated before local addresses."""
        r = run(self.ISP2 + self.MARK.format(""), dst="10.0.0.1")
        self.assertEqual((r.path.chain, r.path.out_interface), ("forward", "ether3"))
        self.assertTrue(any("own address" in n for n in r.notes))
        self.assertEqual(run(self.ISP2 + self.MARK.format("dst-address-type=!local"), dst="10.0.0.1").path.chain, "input")
        reordered = "/routing settings set policy-rules=vrf-lookup,vrf-unreach,local,user,mangle,main\n"
        self.assertEqual(run(self.ISP2 + self.MARK.format("") + reordered, dst="10.0.0.1").path.chain, "input")

    def test_routing_rules(self):
        rule = "/routing rule add action={} src-address=10.0.0.0/24 table=isp2\n"
        self.assertEqual(run(self.ISP2 + rule.format("lookup")).path.out_interface, "ether3")
        empty = "/routing table add fib name=isp2\n"
        self.assertEqual(run(empty + rule.format("lookup")).path.out_interface, "ether1")
        self.assertEqual(run(empty + rule.format("lookup-only-in-table")).verdict, DENY)
        self.assertEqual(run("/routing rule add action=drop src-address=10.0.0.0/24\n").verdict, DENY)

    def test_vrf_is_isolated(self):
        vrf = "/ip vrf add interfaces=ether7 name=c1\n/ip address add address=10.7.0.1/24 interface=ether7\n"
        self.assertEqual(run(vrf, src="10.7.0.5").verdict, DENY)
        self.assertEqual(run(vrf, src="10.7.0.5", dst="10.7.0.1").path.chain, "input")

    def test_dhcp_uplink_is_a_stated_condition(self):
        config = parse_text("/ip address add address=10.0.0.1/24 interface=ether2\n/ip dhcp-client add interface=ether1\n"
                            "/ip firewall nat add chain=srcnat action=masquerade\n")  # fmt: skip
        r = simulate(config, Packet(ip("10.0.0.5"), ip("8.8.8.8")))
        self.assertEqual((r.verdict, r.path.out_interface, r.path.src), (ALLOW, "ether1", "address of ether1"))
        self.assertIn("dhcp-client", r.conditions[0])

    def test_load_balancing_follows_every_exit(self):
        text = "/ip address add address=198.51.100.2/24 interface=ether3\n/ip route add gateway=198.51.100.1\n"
        self.assertEqual({p.out_interface for p in run(text).paths}, {"ether1", "ether3"})
        self.assertEqual(run(text).verdict, ALLOW)
        self.assertEqual(run(text + filters("chain=forward action=drop out-interface=ether3")).verdict, UNDETERMINED)

    def test_output(self):
        text = filters("chain=output action=drop protocol=udp")
        for protocol, verdict in (("udp", DENY), ("tcp", ALLOW)):
            r = run(text, src="192.0.2.2", protocol=protocol, from_router=True)
            self.assertEqual((r.verdict, r.path.chain), (verdict, "output"))
        mark = "/ip firewall mangle add chain=output action=mark-routing new-routing-mark=isp2\n"
        self.assertEqual(run(self.ISP2 + mark, src="192.0.2.2", from_router=True).path.out_interface, "ether3")


class Uncertainty(unittest.TestCase):
    def test_undecidable_rule(self):
        limit = "chain=forward action=accept limit=10,5:packet"
        r = run(filters(limit, "chain=forward action=drop"))
        self.assertEqual({p.verdict for p in r.paths}, {ALLOW, DENY})
        self.assertEqual(r.verdict, UNDETERMINED)
        self.assertIn("limit", r.reasons[0])

    def test_undecidable_rule_without_influence(self):
        self.assertEqual(run(filters("chain=forward action=accept limit=10,5:packet", "chain=forward action=accept")).verdict, ALLOW)

    def test_definite_mismatch_beats_unknown_matcher(self):
        self.assertEqual(run(filters("chain=forward action=drop limit=1,1:packet protocol=udp")).verdict, ALLOW)

    def test_unknown_inputs(self):
        for rule in (
            "src-port=1000-2000 protocol=tcp",  # port not given
            "src-address-list=blocked",  # list with no exported entries
            "src-address=10.0.0.0/33",  # damaged
            "future-matcher=1",
        ):
            self.assertEqual(run(filters(f"chain=forward action=drop {rule}")).verdict, UNDETERMINED, rule)

    def test_address_lists(self):
        entries = "/ip firewall address-list\nadd address=10.0.0.0/25 list=a\nadd address=example.com list=b\n"
        rule = filters("chain=forward action=drop src-address-list={}")
        self.assertEqual(run(entries + rule.format("a")).verdict, DENY)
        self.assertEqual(run(entries + rule.format("a"), src="10.0.0.200").verdict, ALLOW)
        self.assertEqual(run(entries + rule.format("b")).verdict, UNDETERMINED)

    def test_damaged_export_is_a_condition(self):
        self.assertIn("could not be read", run("/ip pool add name=x ranges=oops\n").conditions[0])

    def test_many_undecided_rules_stay_fast(self):
        marks = "".join(f"add chain=prerouting action=mark-packet new-packet-mark=m{i} nth=2,1 passthrough=yes\n" for i in range(300))
        conns = "".join(f"add chain=forward action=mark-connection new-connection-mark=c{i} nth=2,1 passthrough=yes\n" for i in range(300))
        started = time.perf_counter()
        r = run("/ip firewall mangle\n" + marks + conns + filters(*["chain=forward action=drop random=10"] * 300))
        self.assertEqual(r.verdict, UNDETERMINED)
        self.assertLess(time.perf_counter() - started, 20)


class Robustness(unittest.TestCase):
    def test_corrupted_exports_never_crash(self):
        rng = random.Random(3)
        sources = [p.read_bytes() for p in sorted(EXAMPLES.glob("*.rsc"))]
        flows = [("10.10.10.50", "1.1.1.1"), ("192.168.1.5", "10.99.0.1"), ("8.8.8.8", "100.72.14.3"), ("2001:db8::9", "2001:db8::1")]
        finished = 0
        for _ in range(600):
            data = bytearray(rng.choice(sources))
            for _ in range(rng.randint(1, 10)):
                at = rng.randrange(len(data))
                if rng.random() < 0.5:
                    data[at] = rng.choice(b'"\\\n[]{}=;$!/,-*@9a')
                else:
                    del data[at : at + rng.randint(1, 50)]
            simulator = Simulator(parse_bytes(bytes(data)))
            for src, dst in flows:
                with contextlib.suppress(SimulationError):
                    simulator.run(Packet(ip(src), ip(dst), dst_port=3389))
                    finished += 1
        self.assertGreater(finished, 500)


class Arrival(unittest.TestCase):
    def test_errors(self):
        for kw in (dict(in_interface="nope"), dict(protocol="nope"), dict(dst="::1"), dict(connection_state="odd")):
            with self.assertRaises(SimulationError, msg=kw):
                run("", **kw)

    def test_bridge_port_leads_to_vlan_interface(self):
        s = Simulator(parse_file(EXAMPLES / "office_clean.rsc"))
        r = s.run(Packet(ip("10.10.99.5"), ip("10.10.99.1"), dst_port=22, in_interface="ether5"))
        self.assertEqual((r.path.in_interface, r.verdict), ("vlan99-mgmt", ALLOW))


class Examples(unittest.TestCase):
    def test_office_policy(self):
        s = Simulator(parse_file(EXAMPLES / "office_clean.rsc"))
        cases = [
            ("10.10.10.50", "1.1.1.1", 443, ALLOW),  # staff to internet
            ("10.10.20.50", "1.1.1.1", 443, ALLOW),  # guest to internet
            ("10.10.20.50", "10.10.10.20", 445, DENY),  # guest to staff
            ("10.10.10.50", "10.10.10.1", 22, DENY),  # staff to router SSH
            ("10.10.90.2", "10.10.10.1", 22, ALLOW),  # VPN admin to router SSH
            ("1.1.1.1", "203.0.113.10", 22, DENY),  # internet to router
        ]
        for src, dst, port, verdict in cases:
            r = s.run(Packet(ip(src), ip(dst), dst_port=port))
            self.assertEqual((r.verdict, r.conditions), (verdict, ()), (src, dst, port))

    def test_branch_faults(self):
        s = Simulator(parse_file(EXAMPLES / "branch_problems.rsc"))
        shadowed = s.run(Packet(ip("192.168.1.50"), ip("192.168.1.1"), dst_port=22))
        self.assertEqual(shadowed.verdict, ALLOW)  # the drop rule after it never matches
        self.assertIn("allow all from LAN", shadowed.path.steps[-1].text)
        forward = s.run(Packet(ip("8.8.8.8"), ip("100.72.14.3"), dst_port=3389))
        self.assertEqual((forward.path.dst, forward.path.out_interface), ("192.168.77.10", "WAN1"))  # leaves again

    def test_edge_spoofing(self):
        s = Simulator(parse_file(EXAMPLES / "edge_bgp.rsc"))
        r = s.run(Packet(ip("192.0.2.5"), ip("192.0.2.1"), in_interface="sfp1-transit-a"))
        self.assertEqual((r.verdict, r.path.steps[-1].stage), (DENY, "raw prerouting"))
        r = s.run(Packet(ip("2001:db8::5"), ip("2001:db8:ffff::2"), in_interface="sfp1-transit-a"))
        self.assertEqual(r.verdict, DENY)

    def test_cli(self):
        def call(*extra):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main(["simulate", str(EXAMPLES / "office_clean.rsc"), "--dst", "1.1.1.1", *extra])
            return code, out.getvalue(), err.getvalue()

        code, out, _ = call("--src", "10.10.10.50", "--port", "443")
        self.assertEqual((code, out.splitlines()[0]), (0, "ALLOW: Sent out through ether1-wan."))
        self.assertEqual(json.loads(call("--src", "10.10.10.50", "--protocol", "icmp", "--json")[1])["verdict"], "allow")
        self.assertEqual(call("--src", "10.10.10.50", "--in", "nope")[0], 2)
