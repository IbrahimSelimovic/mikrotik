"""Firewall and NAT rules: coverage, exposure, suspicious rules, double NAT."""

import contextlib
import io
import json
import unittest

from . import EXAMPLES
from mni import parse_file, parse_text
from mni.analysis import audit, double_nat_between
from mni.analysis.coverage import Coverage
from mni.cli import main
from mni.model import Certainty, Severity
from mni.topology import build_topology

NET = (
    "/ip address\nadd address=10.0.0.1/24 interface=ether2\nadd address=10.1.0.1/24 interface=ether3\n"
    "add address={} interface=ether1\n/ip route add gateway={}\n"
)
PUBLIC = NET.format("203.0.113.2/24", "203.0.113.1")
BEHIND = NET.format("192.168.7.2/24", "192.168.7.1")
LISTS = "/interface list\nadd name=WAN\nadd name=LAN\n/interface list member\nadd interface=ether1 list=WAN\nadd interface=ether2 list=LAN\nadd interface=ether3 list=LAN\n"
GUARD = (
    "/ip firewall filter\nadd chain=input action=accept connection-state=established,related\n"
    "add chain=input action=drop in-interface=ether1\nadd chain=forward action=accept connection-state=established,related\n"
    "add chain=forward action=drop in-interface=ether1 connection-nat-state=!dstnat\n"
)
NAT = "/ip firewall nat add chain=srcnat action=masquerade out-interface=ether1\n"
SAFE = PUBLIC + LISTS + GUARD + NAT


def findings(text):
    return audit(parse_text("# 2026-01-01 00:00:00 by RouterOS 7.15\n" + text)).findings


def pick(text, rule_id):
    return [f for f in findings(text) if f.rule_id == rule_id]


class CoverageTest(unittest.TestCase):
    SETUP = (
        LISTS + "/ip firewall address-list\nadd list=small address=10.0.0.0/25\nadd list=small address=10.0.0.128/25\n"
        "add list=dns address=example.com\n/ip firewall filter\n"
    )

    def covers(self, a, b):
        c = parse_text(self.SETUP + f"add chain=forward action=accept {a}\nadd chain=forward action=drop {b}\n")
        return Coverage(c, build_topology(c)).covers(*c.firewall_rules)

    def test_covered(self):
        for a, b in [
            ("", "dst-port=1 protocol=tcp"),
            ("src-address=10.0.0.0/8", "src-address=10.1.0.0/16 protocol=tcp"),
            ("src-address=!10.0.0.0/8", "src-address=192.168.0.0/16"),
            ("src-address=!10.1.0.0/16", "src-address=!10.0.0.0/8"),
            ("src-address-list=small", "src-address=10.0.0.64-10.0.0.200"),  # two entries together
            ("src-address=10.0.0.0/16", "src-address-list=small"),
            ("dst-port=1-100 protocol=tcp", "dst-port=22,80 protocol=tcp"),
            ("dst-port=!22 protocol=tcp", "dst-port=23-30 protocol=tcp"),
            ("in-interface-list=LAN", "in-interface=ether2"),
            ("in-interface=!ether1", "in-interface-list=LAN"),
            ("in-interface-list=!WAN", "in-interface=ether3"),
            ("connection-state=new,established", "connection-state=new"),
            ("protocol=tcp", "protocol=tcp limit=1,1:packet future=1"),  # extras only narrow b
            ("src-address-list=dns", "src-address-list=dns dst-port=1 protocol=tcp"),
            ("protocol=!udp", "protocol=tcp"),
        ]:
            self.assertTrue(self.covers(a, b), (a, b))

    def test_not_covered(self):
        for a, b in [
            ("protocol=tcp", ""),
            ("src-address=10.1.0.0/16", "src-address=10.0.0.0/8"),
            ("src-address=10.0.0.0/8", "src-address=!10.1.0.0/16"),
            ("src-address=!10.0.0.0/8", "src-address=0.0.0.0/0"),
            ("src-address=10.0.0.0/8", "dst-address=10.0.0.0/8"),
            ("src-address=10.0.0.0/8", "src-address-list=dns"),  # resolves at run time
            ("src-address-list=!dns", "src-address=10.0.0.0/8"),
            ("in-interface=ether2", "in-interface-list=LAN"),
            ("in-interface-list=LAN", "in-interface=!ether1"),  # other interfaces may exist
            ("limit=1,1:packet", "protocol=tcp"),
            ("limit=1,1:packet", "limit=1,1:packet"),
            ("future=1", "future=1"),
            ("dst-port=1-100 protocol=tcp", "dst-port=90-110 protocol=tcp"),
            ("dst-port=1-100 protocol=tcp", "dst-port=22 protocol=udp"),
            ("src-address=10.0.0.0/33", "src-address=10.0.0.1"),
        ]:
            self.assertFalse(self.covers(a, b), (a, b))


class Shadowing(unittest.TestCase):
    def shadow(self, *rules, table="filter"):
        text = f"/ip firewall {table}\n" + "".join(f"add {r}\n" for r in rules)
        return [(f.severity, f.certainty) for f in pick(SAFE.replace(GUARD, "").replace(NAT, "") + text, "FW-001")]

    def test_severity_depends_on_effect(self):
        wide, narrow = "chain=forward protocol=tcp", "chain=forward protocol=tcp dst-port=22"
        C = Certainty.CONFIRMED
        self.assertEqual(self.shadow(f"{wide} action=accept", f"{narrow} action=drop"), [(Severity.HIGH, C)])
        self.assertEqual(self.shadow(f"{wide} action=drop", f"{narrow} action=accept"), [(Severity.MEDIUM, C)])
        self.assertEqual(self.shadow(f"{wide} action=drop", f"{narrow} action=reject"), [(Severity.LOW, C)])

    def test_no_shadow(self):
        for rules in (
            ("chain=input action=accept", "chain=forward action=drop"),
            ("chain=forward action=accept disabled=yes", "chain=forward action=drop"),
            ("chain=forward action=log", "chain=forward action=drop"),
            ("chain=forward action=fasttrack-connection connection-state=established", "chain=forward action=accept connection-state=established"),
            ("chain=forward action=jump jump-target=x", "chain=forward action=drop", "chain=x action=accept protocol=tcp"),
            ("chain=forward action=jump jump-target=x", "chain=forward action=drop", "chain=x action=return protocol=tcp", "chain=x action=accept"),
        ):
            self.assertEqual(self.shadow(*rules), [], rules)

    def test_jump_into_deciding_chain(self):
        self.assertEqual(len(self.shadow("chain=forward action=jump jump-target=x", "chain=forward action=drop", "chain=x action=accept")), 1)

    def test_nat_and_mangle(self):
        self.assertEqual(len(self.shadow("chain=srcnat action=masquerade out-interface=ether1",
                                         "chain=srcnat action=src-nat to-addresses=203.0.113.9 out-interface=ether1 src-address=10.0.0.5", table="nat")), 1)  # fmt: skip
        marks = ["chain=prerouting action=mark-packet new-packet-mark=a passthrough={}", "chain=prerouting action=mark-packet new-packet-mark=b protocol=tcp"]
        self.assertEqual([len(self.shadow(marks[0].format(p), marks[1], table="mangle")) for p in ("yes", "no")], [0, 1])


class Exposure(unittest.TestCase):
    def test_safe_baseline_is_clean(self):
        self.assertEqual(findings(SAFE), [])

    def test_open_router(self):
        text = PUBLIC + LISTS + NAT
        found = pick(text, "FW-002")
        self.assertEqual([(f.severity, f.certainty) for f in found], [(Severity.CRITICAL, Certainty.POTENTIAL)])
        stated = pick(text + "/ip service set winbox disabled=no\n", "FW-002")
        self.assertEqual([f.certainty for f in stated], [Certainty.CONFIRMED, Certainty.POTENTIAL])

    def test_service_restrictions(self):
        off = "/ip service\n" + "".join(f"set {s} disabled=yes\n" for s in ("ftp", "telnet", "www", "api", "api-ssl", "winbox"))
        base = PUBLIC + LISTS + NAT + off
        self.assertEqual(pick(base + "set ssh port=2222\n", "FW-002")[0].severity, Severity.HIGH)
        self.assertIn("2222", pick(base + "set ssh port=2222\n", "FW-002")[0].description)
        for key in ("address", "available-from"):
            self.assertEqual(pick(base + f"set ssh {key}=10.0.0.0/8\n", "FW-002"), [])
        self.assertEqual(pick(base + "set ssh disabled=yes\n", "FW-002"), [])

    def test_source_restricted_accept_is_not_exposure(self):
        rule = "/ip firewall filter add chain=input action=accept protocol=tcp dst-port=22 place-before=0 {}\n"
        for limit in ("src-address=198.51.100.0/24", "src-address-list=unknown", "in-interface-list=LAN"):
            self.assertEqual(pick(SAFE + rule.format(limit), "FW-002"), [], limit)
        self.assertEqual(len(pick(SAFE + rule.format("") + "/ip service set ssh disabled=no\n", "FW-002")), 1)

    def test_open_resolver_and_raw_protection(self):
        dns = SAFE.replace("add chain=input action=drop in-interface=ether1", "add chain=input action=drop in-interface=ether1 protocol=tcp")
        dns += "/ip dns set allow-remote-requests=yes\n"
        self.assertEqual([f.certainty for f in pick(dns, "FW-002")], [Certainty.CONFIRMED])
        raw = "/ip firewall raw add chain=prerouting action=drop protocol=udp dst-port=53 in-interface-list=WAN\n"
        self.assertEqual(pick(dns + raw, "FW-002"), [])

    def test_dhcp_uplink_is_potential(self):
        text = "/ip address add address=10.0.0.1/24 interface=ether2\n/ip dhcp-client add interface=ether1\n/ip service set winbox disabled=no\n"
        found = pick(text, "FW-002")
        self.assertEqual({f.certainty for f in found}, {Certainty.POTENTIAL})
        self.assertIn("ether1", found[0].assumptions[0])

    def test_open_forward(self):
        no_forward = SAFE.replace("add chain=forward action=drop in-interface=ether1 connection-nat-state=!dstnat\n", "")
        self.assertEqual([(f.severity, f.certainty) for f in pick(no_forward, "FW-003")], [(Severity.MEDIUM, Certainty.POTENTIAL)])
        public = no_forward + "/ip address add address=198.51.100.1/24 interface=ether4\n"
        self.assertIn(Severity.HIGH, [f.severity for f in pick(public, "FW-003")])

    def test_ipv6_is_checked_separately(self):
        v6 = SAFE + "/ipv6 address\nadd address=2001:db8:1::2/64 interface=ether1\nadd address=2001:db8:2::1/64 interface=ether2\n/ipv6 route add gateway=2001:db8:1::1\n"
        self.assertEqual({f.rule_id for f in findings(v6)}, {"FW-002", "FW-003"})
        guard = "/ipv6 firewall filter\nadd chain=input action=drop in-interface=ether1\nadd chain=forward action=drop in-interface=ether1\n"
        self.assertEqual(findings(v6 + guard), [])

    def test_replies_dropped(self):
        text = SAFE.replace("add chain=forward action=accept connection-state=established,related\n", "").replace(
            " connection-nat-state=!dstnat", "")
        self.assertEqual([f.severity for f in pick(text, "FW-004")], [Severity.HIGH])
        text = SAFE.replace("add chain=input action=accept connection-state=established,related\n", "")
        self.assertEqual([(f.severity, f.certainty) for f in pick(text, "FW-004")], [(Severity.MEDIUM, Certainty.POTENTIAL)])


class Suspicious(unittest.TestCase):
    def test_chains(self):
        text = SAFE + "/ip firewall filter\nadd chain=forward action=jump jump-target=gone protocol=gre\nadd chain=lost action=drop\n"
        self.assertEqual([f.severity for f in pick(text, "FW-005")], [Severity.MEDIUM, Severity.LOW])

    def test_empty_lists(self):
        rule = SAFE + "/interface list add name=VOID\n/ip firewall filter add chain=output action=drop {}\n"
        self.assertEqual(pick(rule.format("dst-address-list=nobody"), "FW-006")[0].certainty, Certainty.POTENTIAL)
        self.assertEqual(pick(rule.format("out-interface-list=VOID"), "FW-006")[0].certainty, Certainty.CONFIRMED)
        self.assertEqual(pick(rule.format("out-interface-list=LAN protocol=gre"), "FW-006"), [])
        filled = rule.format("dst-address-list=seen") + "/ip firewall filter add chain=input action=add-src-to-address-list address-list=seen protocol=gre\n"
        self.assertEqual(pick(filled, "FW-006"), [])

    def test_fasttrack(self):
        mark = "/ip firewall mangle add chain=forward action=mark-packet new-packet-mark=x passthrough=no\n"
        fast = "/ip firewall filter add chain=forward action=fasttrack-connection connection-state=established,related place-before=0 {}\n"
        self.assertEqual(len(pick(SAFE + mark + fast.format(""), "FW-007")), 1)
        self.assertEqual(pick(SAFE + mark + fast.format("connection-mark=no-mark"), "FW-007"), [])
        self.assertEqual(pick(SAFE + fast.format(""), "FW-007"), [])


class Nat(unittest.TestCase):
    def test_broad_masquerade(self):
        rule = SAFE + "/ip firewall nat add chain=srcnat action=masquerade {}\n"
        self.assertEqual(pick(rule.format(""), "NAT-001")[0].severity, Severity.MEDIUM)
        self.assertEqual(pick(rule.format("src-address=10.0.0.0/24"), "NAT-001")[0].severity, Severity.LOW)
        self.assertEqual(pick(rule.format("src-address=10.0.0.0/24 dst-address=10.0.0.0/24"), "NAT-001"), [])

    FORWARD = SAFE + "/ip firewall nat add chain=dstnat action=dst-nat protocol=tcp dst-port=9000 {}\n"

    def test_targets(self):
        good = self.FORWARD.format("in-interface=ether1 to-addresses=10.0.0.9 to-ports=8443")
        self.assertEqual(findings(good), [])
        lost = self.FORWARD.format("in-interface=ether1 to-addresses=172.20.0.9")
        self.assertEqual([(f.rule_id, f.certainty) for f in findings(lost)], [("NAT-002", Certainty.CONFIRMED)])
        self.assertEqual(findings(lost + "/ip route add dst-address=172.20.0.0/16 gateway=10.0.0.5\n"), [])

    def test_not_limited_to_incoming(self):
        self.assertEqual([f.rule_id for f in findings(self.FORWARD.format("to-addresses=10.0.0.9"))], ["NAT-003"])

    def test_blocked_forward(self):
        blocked = self.FORWARD.replace(" connection-nat-state=!dstnat", "").format("in-interface=ether1 to-addresses=10.0.0.9")
        found = pick(blocked, "NAT-004")
        self.assertEqual([(f.severity, f.certainty) for f in found], [(Severity.MEDIUM, Certainty.CONFIRMED)])

    def test_sensitive_forward(self):
        rdp = self.FORWARD.format("in-interface=ether1 to-addresses=10.0.0.9 to-ports=3389 {}")
        found = pick(rdp.format(""), "NAT-004")
        self.assertEqual([(f.severity, f.certainty) for f in found], [(Severity.HIGH, Certainty.CONFIRMED)])
        self.assertEqual(findings(rdp.format("src-address=198.51.100.7")), [])

    def test_double_nat_potential(self):
        text = BEHIND + LISTS + GUARD + NAT
        self.assertEqual([(f.rule_id, f.certainty) for f in findings(text)], [("NAT-005", Certainty.POTENTIAL)])
        self.assertEqual(findings(text.replace(NAT, "")), [])  # routed, not translated

    def test_double_nat_between_routers(self):
        inner, outer = (audit(parse_file(EXAMPLES / f"double_nat_{n}.rsc")) for n in ("inner", "outer"))
        for order in ([inner, outer], [outer, inner]):
            found = double_nat_between(order)
            self.assertEqual([(f.rule_id, f.certainty) for f in found], [("NAT-006", Certainty.CONFIRMED)])
            self.assertEqual({e.file.rsplit("_", 1)[1] for e in found[0].evidence}, {"inner.rsc", "outer.rsc"})
        self.assertEqual(outer.findings, [])
        # An outer router that only routes does not cause double NAT.
        text = (EXAMPLES / "double_nat_outer.rsc").read_text().replace("add action=masquerade", "add disabled=yes action=masquerade")
        self.assertEqual(double_nat_between([inner, audit(parse_text(text))]), [])
        self.assertEqual(double_nat_between([inner, audit(parse_file(EXAMPLES / "office_clean.rsc"))]), [])

    def test_cli_with_several_files(self):
        files = [str(EXAMPLES / f"double_nat_{n}.rsc") for n in ("inner", "outer")]
        for extra in ([], ["--json"]):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(["audit", *files, *extra]), 0)
            self.assertIn("NAT-006", out.getvalue())
        self.assertEqual(len(json.loads(out.getvalue())["between routers"]), 1)
