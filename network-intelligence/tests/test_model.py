"""Records, typed conversion, references and serialisation."""

import ipaddress
import json
import unittest

from . import EXAMPLES  # noqa: F401
from mni import parse_bytes, parse_text
from mni.model import Certainty, Finding, Severity, SourceRef
from mni.model import values as v
from mni.serialize import to_jsonable


def codes(config):
    return [d.code for d in config.diagnostics if d.code not in ("no-header", "no-final-newline")]


class Records(unittest.TestCase):
    def test_rename_by_default_name(self):
        for target in ("[ find default-name=ether1 ]", "ether1", '[find where default-name="ether1"]'):
            with self.subTest(target):
                c = parse_text(f"/interface ethernet set {target} name=WAN\n/ip address add address=10.0.0.1/24 interface=ether1\n")
                self.assertEqual([(i.name, i.default_name) for i in c.interfaces], [("WAN", "ether1")])
                # ether1 no longer exists under that name.
                self.assertEqual([u.name for u in c.unresolved], ["ether1"])

    def test_set_remove_disable(self):
        c = parse_text(
            "/interface bridge\nadd name=a\nadd name=b\nadd name=c\n"
            "set [find name=a] vlan-filtering=yes\nset 1 pvid=5\nremove [find name=c]\ndisable b\n"
        )
        self.assertEqual([(b.name, b.vlan_filtering, b.pvid, b.disabled) for b in c.bridges], [("a", True, 1, False), ("b", False, 5, True)])
        self.assertEqual([o.line for o in c.bridges[0].origins], [2, 5])

    def test_unresolvable_target_is_not_guessed(self):
        c = parse_text('/ip firewall filter\nadd chain=input comment=x\nset [find comment~"x"] disabled=yes\n')
        self.assertFalse(c.firewall_rules[0].disabled)
        self.assertEqual(codes(c), ["unresolved-target"])

    def test_rule_ordering(self):
        c = parse_text("/ip firewall filter\nadd chain=a\nadd chain=b place-before=0\n")
        self.assertEqual([r.chain for r in c.rules("filter")], ["b", "a"])
        self.assertTrue(all(r.order_certain for r in c.firewall_rules))
        c = parse_text("/ip firewall filter\nadd chain=a\nmove 0 1\n")
        self.assertFalse(c.firewall_rules[0].order_certain)


class Conversion(unittest.TestCase):
    def test_connected_networks(self):
        c = parse_text(
            "/ip address\nadd address=10.0.0.5/24 interface=ether1 network=10.0.0.0\n"
            "add address=10.1.1.1 interface=ether2 network=10.1.1.2\nadd address=10.2.2.2 interface=lo network=10.2.2.2\n"
            "/ipv6 address add address=2001:db8::1 interface=ether1\n"
        )
        self.assertEqual(
            [str(a.connected_network) for a in c.addresses], ["10.0.0.0/24", "10.1.1.2/32", "10.2.2.2/32", "2001:db8::/64"]
        )

    def test_gateway_forms(self):
        forms = {
            "10.0.0.1": ("10.0.0.1", None, None),
            "ether1": (None, "ether1", None),
            "10.0.0.1%ether1": ("10.0.0.1", "ether1", None),
            "10.0.0.1@main": ("10.0.0.1", None, "main"),
            "fe80::1%ether1": ("fe80::1", "ether1", None),
        }
        for text, (address, interface, table) in forms.items():
            g = v.parse_gateway(text)
            self.assertEqual((g.address and str(g.address), g.interface, g.table), (address, interface, table), text)
        for bad in ("10.0.0.999", "10.0.0", "x%ether1", ""):
            with self.assertRaises(ValueError, msg=bad):
                v.parse_gateway(bad)

    def test_matchers(self):
        c = parse_text(
            "/ip firewall filter add chain=forward src-address=!10.0.0.0/24 dst-port=80,8000-8100 "
            "out-interface-list=!WAN tcp-flags=!syn,ack connection-state=new,invalid\n"
        )
        m = c.firewall_rules[0].matchers
        self.assertTrue(m["src-address"].negated)
        self.assertIn(ipaddress.ip_address("10.0.0.255"), m["src-address"].value)
        self.assertEqual([str(r) for r in m["dst-port"].value], ["80", "8000-8100"])
        self.assertEqual((m["out-interface-list"].negated, m["out-interface-list"].value), (True, "WAN"))
        self.assertEqual((m["tcp-flags"].negated, m["tcp-flags"].value), (False, "!syn,ack"))
        self.assertEqual(m["connection-state"].value, {"new", "invalid"})
        self.assertTrue(c.firewall_rules[0].fully_understood)

    def test_bad_matcher_is_kept_as_unknown(self):
        """Dropping it would turn a narrow rule into "accept everything"."""
        for bad in ("src-address=10.0.0.0/33", "src-address=$x", "dst-port=9-1", "src-address=2001:db8::/32", "src-address=!"):
            with self.subTest(bad):
                rule = parse_text(f"/ip firewall filter add chain=input action=accept {bad}\n").firewall_rules[0]
                self.assertFalse(rule.matchers[bad.split("=")[0]].known)
                self.assertFalse(rule.fully_understood)

    def test_unknown_property_prevents_full_understanding(self):
        rule = parse_text("/ip firewall filter add chain=input future-matcher=1\n").firewall_rules[0]
        self.assertEqual(rule.unmodelled, {"future-matcher": "1"})
        self.assertFalse(rule.fully_understood)

    def test_dynamic_action_is_unknown_rather_than_default(self):
        self.assertEqual(parse_text("/ip firewall filter add chain=input action=$a\n").firewall_rules[0].action, "unknown")

    def test_bgp(self):
        c = parse_text(
            "/routing bgp connection add as=1.10 local.role=ebgp name=p remote.address=10.0.0.2/32 .as=65001 templates=default\n"
        )
        b = c.bgp_connections[0]
        self.assertEqual((b.local_as, b.remote_as, str(b.remote_address), b.templates), (65546, 65001, "10.0.0.2/32", ("default",)))

    def test_lease_may_name_a_pool(self):
        c = parse_text("/ip dhcp-server lease add address=pool1 mac-address=02:00:00:00:00:01\n")
        self.assertEqual((c.dhcp_leases[0].address, c.dhcp_leases[0].complete, codes(c)), (None, True, []))

    def test_address_list_domain(self):
        c = parse_text("/ip firewall address-list\nadd list=a address=example.com\nadd list=a address=10.0.0.256\n")
        self.assertEqual([(a.domain, a.complete) for a in c.address_lists], [("example.com", True), (None, False)])


class References(unittest.TestCase):
    def test_classification(self):
        c = parse_text(
            "/ip address\nadd address=10.0.0.1/24 interface=ether5\nadd address=10.0.1.1/24 interface=vlan9\n"
            "add address=10.0.2.1/24 interface=*1F\n"
        )
        self.assertTrue(c.interface("ether5").implicit)
        self.assertEqual([(u.name, u.deleted_object, u.origin.line) for u in c.unresolved], [("vlan9", False, 3), ("*1F", True, 4)])


class Input(unittest.TestCase):
    def test_encodings_and_line_endings(self):
        text = "# 2026-01-01 00:00:00 by RouterOS 7.16\r\n/system identity\r\nset name=š\r\n"
        for encoding in ("utf-8", "utf-8-sig", "utf-16", "cp1252"):
            with self.subTest(encoding):
                c = parse_bytes(text.encode(encoding))
                self.assertEqual((c.identity, c.metadata.version), ("š", "7.16"))

    def test_binary_and_empty(self):
        self.assertIn("not-text", codes(parse_bytes(b"\x88\xac\xa1\xb1\x00\x00\x01")))
        self.assertEqual(codes(parse_bytes(b"")), ["empty"])

    def test_old_version_is_flagged(self):
        c = parse_text("# jan/02/2023 10:11:12 by RouterOS 6.49.7\n/routing bgp peer add name=x\n")
        self.assertEqual(codes(c), ["version", "legacy-syntax"])


class Output(unittest.TestCase):
    def test_secrets_are_masked(self):
        c = parse_text(
            "/interface wireguard add name=wg private-key=HUSH\n/interface pppoe-client add name=p interface=ether1 password=HUSH\n"
            "/routing bgp connection add name=x local.role=ebgp remote.address=10.0.0.1 tcp-md5-key=HUSH\n"
            "/interface wifi add name=w security.passphrase=HUSH\n"
        )
        text = json.dumps(to_jsonable(c))
        self.assertNotIn("HUSH", text)
        self.assertEqual(text.count("***"), 4)

    def test_finding_contract(self):
        base = dict(rule_id="x", title="t", severity=Severity.HIGH, description="d", evidence=(SourceRef(1, 1),))
        Finding(**base, certainty=Certainty.CONFIRMED)
        Finding(**base, certainty=Certainty.POTENTIAL, assumptions=("upstream does NAT",))
        with self.assertRaises(ValueError):
            Finding(**base, certainty=Certainty.POTENTIAL)
        with self.assertRaises(ValueError):
            Finding(**base, certainty=Certainty.CONFIRMED, assumptions=("maybe",))
        self.assertEqual(sorted(Severity, key=lambda s: s.rank)[0], Severity.CRITICAL)
