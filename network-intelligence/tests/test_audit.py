"""Rules: each is tested for what it must report and what it must not."""

import unittest

from . import EXAMPLES, ROOT
from mni import parse_file, parse_text
from mni.analysis import RULES, audit
from mni.model import Certainty, Severity

ETH1 = "/ip address add address=10.0.0.1/24 interface=ether1\n"
DEFAULT = "/ip route add gateway=10.0.0.2\n"
BASE = ETH1 + DEFAULT


def findings(text, version="7.15"):
    """Findings without FW and NAT rules: these minimal configurations have no
    firewall at all. `test_firewall_audit.py` covers those rules."""
    found = audit(parse_text(f"# 2026-01-01 00:00:00 by RouterOS {version}\n{text}")).findings
    return [f for f in found if not f.rule_id.startswith(("FW-", "NAT-"))]


def ids(text, **kw):
    return [f.rule_id for f in findings(text, **kw)]


class Case(unittest.TestCase):
    def check(self, rule_id, bad, good=(), certainty=Certainty.CONFIRMED, severity=None, version="7.15"):
        """`bad` must give exactly this one finding; each `good` must give none at all."""
        found = findings(bad, version)
        self.assertEqual([f.rule_id for f in found], [rule_id], found)
        self.assertIs(found[0].certainty, certainty, found[0])
        if severity:
            self.assertIs(found[0].severity, severity)
        for text in good:
            self.assertEqual(findings(text, version), [], text)


class Baseline(Case):
    def test_minimal_config_is_clean(self):
        self.assertEqual(ids(BASE), [])


class Addressing(Case):
    def test_overlap(self):
        add = BASE + "/ip address add address={} interface={}\n"
        self.check(
            "ADDR-001",
            add.format("10.0.0.129/25", "ether2"),
            [
                add.format("10.0.0.129/25", "ether1"),  # same interface
                add.format("10.0.0.129/25", "ether2 disabled=yes"),
                add.format("10.0.0.9/32", "lo"),  # loopback inside a subnet
                add.format("10.0.1.1/24", "ether2"),
                add.format("10.0.0.129/25", "ether2") + "/ip vrf add interfaces=ether2 name=c\n",
            ],
            severity=Severity.HIGH,
        )

    def test_overlap_finds_every_pair_once(self):
        text = "/ip address\nadd address=10.0.0.1/8 interface=ether1\nadd address=10.1.0.1/16 interface=ether2\n"
        text += "add address=10.1.1.1/24 interface=ether3\nadd address=10.2.0.1/16 interface=ether4\n/ip route add gateway=10.0.0.2\n"
        self.assertEqual(ids(text), ["ADDR-001"] * 4)

    def test_duplicate(self):
        self.check("ADDR-002", BASE + "/ip address add address=10.0.0.1/24 interface=ether2\n")

    def test_vrrp_is_not_a_conflict(self):
        vrrp = "/interface vrrp add interface=ether1 name=vr\n/ip address add address={} interface=vr\n"
        for address in ("10.0.0.1/24", "10.0.0.254/24", "10.0.0.254/32"):
            self.assertEqual(ids(BASE + vrrp.format(address)), [], address)

    def test_network_and_broadcast(self):
        add = BASE + "/ip address add address={} interface=ether2\n"
        for bad in ("10.5.0.0/24", "10.5.0.255/24"):
            self.check("ADDR-003", add.format(bad), [add.format("10.5.0.0/31"), add.format("10.5.0.255/16")])

    def test_slave_and_disabled(self):
        bridge = "/interface bridge add name=br\n/interface bridge port add bridge=br interface=ether1\n"
        self.check("ADDR-004", bridge + BASE)
        self.check(
            "ADDR-005",
            BASE + "/interface ethernet set [ find default-name=ether2 ] disabled=yes\n/ip address add address=10.5.0.1/24 interface=ether2\n",
            severity=Severity.LOW,
        )


class Dhcp(Case):
    TEXT = (
        BASE + "/ip pool add name=p ranges={pool}\n/ip dhcp-server add address-pool={name} interface={interface} name=d\n"
        "/ip dhcp-server network add address=10.0.0.0/24 gateway={gateway}\n"
    )

    def text(self, pool="10.0.0.10-10.0.0.99", name="p", interface="ether1", gateway="10.0.0.1"):
        return self.TEXT.format(pool=pool, name=name, interface=interface, gateway=gateway)

    def test_rules(self):
        good = [self.text(), self.text(name="static-only")]
        self.check("DHCP-001", self.text(pool="10.0.9.10-10.0.9.99"), good)
        self.check("DHCP-002", self.text(interface="ether7"))
        self.check("DHCP-003", self.text(name="nope"))
        self.check("DHCP-004", self.text(gateway="10.0.5.1"))
        self.check("DHCP-004", self.text(gateway="10.0.0.254"), certainty=Certainty.POTENTIAL)
        self.check("DHCP-005", self.text(pool="10.0.0.1-10.0.0.99"), certainty=Certainty.POTENTIAL)

    def test_relay_serves_other_subnets(self):
        text = self.text(pool="10.8.0.5-10.8.0.9").replace("name=d\n", "name=d relay=10.8.0.1\n")
        text += "/ip dhcp-server network add address=10.8.0.0/24 gateway=10.8.0.1\n"
        self.assertEqual(ids(text), [])

    def test_missing_network_entry(self):
        self.check("DHCP-004", self.text().replace("address=10.0.0.0/24 gateway", "address=10.77.0.0/24 gateway").replace(
            "gateway=10.0.0.1\n", "gateway=10.77.0.1\n"))  # fmt: skip

    def test_reservations(self):
        lease = "/ip dhcp-server lease add address={} mac-address=02:00:00:00:00:0{}\n"
        self.check("DHCP-005", self.text() + lease.format("10.0.0.20", 1) + lease.format("10.0.0.20", 2),
                   [self.text() + lease.format("10.0.0.20", 1) + lease.format("10.0.0.21", 2)])  # fmt: skip
        self.check("DHCP-005", self.text() + lease.format("10.0.0.1", 1), severity=Severity.HIGH)


class Layer2(Case):
    VLAN = (
        BASE + "/interface bridge add name=br vlan-filtering=yes\n/interface bridge port add bridge=br interface=ether2 pvid={pvid}\n"
        "/interface vlan add interface=br name=v vlan-id=10\n/ip address add address=10.5.0.1/24 interface=v\n"
        "/interface bridge vlan add bridge=br tagged={tagged} untagged=ether2 vlan-ids=10\n"
    )

    def test_cut_off_vlan(self):
        good = self.VLAN.format(pvid=10, tagged="br")
        self.check("L2-001", self.VLAN.format(pvid=10, tagged='""'), [good], severity=Severity.HIGH)

    def test_pvid_mismatch(self):
        self.check("L2-003", self.VLAN.format(pvid=1, tagged="br"))

    def test_bridge_without_ports(self):
        bridge = BASE + "/interface bridge add name=b\n/ip address\nadd address=10.5.0.1/24 interface=b\n"
        # With a host address as well, the bridge is a loopback.
        self.check("L2-001", bridge, [bridge + "add address=10.6.0.1/32 interface=b\n"], Certainty.POTENTIAL, Severity.LOW)

    def test_vlan_on_slave(self):
        self.check("L2-002", BASE + "/interface bridge add name=br\n/interface bridge port add bridge=br interface=ether2\n"
                   "/interface vlan add interface=ether2 name=v vlan-id=5\n")  # fmt: skip

    def test_references(self):
        member = BASE + "/interface list add name=L\n/interface list member add list=L interface={}\n"
        self.check("REF-001", member.format("*1F"), [member.format("*1F disabled=yes"), member.format("ether4")])
        self.check("REF-001", member.format("vlan9"), certainty=Certainty.POTENTIAL)


class Routing(Case):
    def test_gateways(self):
        route = BASE + "/ip route add dst-address=10.9.0.0/16 gateway={}\n"
        good = [route.format("10.0.0.5"), route.format("172.16.0.1 disabled=yes"), route.format("ether2")]
        self.check("ROUTE-001", route.format("172.16.0.1"), good, severity=Severity.HIGH)
        self.check("ROUTE-001", route.format("172.16.0.1,10.0.0.5"), severity=Severity.MEDIUM)
        self.check("ROUTE-002", route.format("10.0.0.1"))

    def test_runtime_addresses_prevent_false_alarms(self):
        route = BASE + "/ip route add dst-address=10.9.0.0/16 gateway=172.16.0.1\n"
        for source in ("/ip dhcp-client add interface=ether8\n", "/ppp secret add name=u remote-address=172.16.0.1\n"):
            self.assertEqual(ids(route + source), [], source)

    def test_tables(self):
        self.check("ROUTE-003", BASE + "/ip route add gateway=10.0.0.2 routing-table=x\n",
                   [BASE + "/routing table add fib name=x\n/ip route add gateway=10.0.0.2 routing-table=x\n"])  # fmt: skip
        self.check("ROUTE-003", BASE + "/ip firewall mangle add action=mark-routing chain=prerouting new-routing-mark=x\n")
        rule = BASE + "/routing table add fib name=x\n/routing rule add action={} table=x\n"
        self.check("ROUTE-004", rule.format("lookup-only-in-table"), severity=Severity.HIGH)
        self.check("ROUTE-004", rule.format("lookup"), severity=Severity.MEDIUM)

    def test_competing(self):
        self.check("ROUTE-005", BASE + DEFAULT)
        self.check("ROUTE-005", BASE + "/ip route add gateway=10.0.0.3\n", certainty=Certainty.POTENTIAL)
        self.check("ROUTE-005", BASE + "/ip route add dst-address=10.0.0.0/24 gateway=10.0.0.3\n", certainty=Certainty.POTENTIAL)

    def test_default_route(self):
        self.check("ROUTE-006", ETH1, [ETH1 + "/ip dhcp-client add interface=ether2\n"], Certainty.POTENTIAL)
        backup = ETH1 + "/ip route\nadd gateway=10.0.0.2 {}\nadd gateway=10.0.0.3 distance=2\n"
        self.check("ROUTE-006", backup.format(""), [backup.format("check-gateway=ping")], Certainty.POTENTIAL)

    def test_wireguard(self):
        text = BASE + "/interface wireguard add name=wg\n/ip route add dst-address=10.9.0.0/16 gateway=wg\n/interface wireguard peers\n"
        halves = text + "add interface=wg allowed-address=10.9.0.0/17\nadd interface=wg allowed-address=10.9.128.0/17\n"
        self.check("WG-001", text + "add interface=wg allowed-address=10.8.0.0/16\n",
                   [text + "add interface=wg allowed-address=0.0.0.0/0\n", halves], severity=Severity.HIGH)  # fmt: skip
        self.check("WG-001", text + "add interface=wg allowed-address=10.9.1.0/24\n", severity=Severity.MEDIUM)

    def test_bgp(self):
        text = BASE + "/routing bgp connection add as={} local.role={} name=c remote.address={} .as=65002\n"
        good = [text.format(65001, "ebgp", "10.0.0.2/32"), text.format(65002, "ibgp", "10.200.0.1/32"),
                text.format(65001, "ebgp", "172.16.0.9/32 multihop=yes")]  # fmt: skip
        self.check("BGP-001", text.format(65002, "ebgp", "10.0.0.2/32"), good)
        self.check("BGP-001", text.format(65001, "ibgp-rr", "10.0.0.2/32"))
        self.check("BGP-002", text.format(65001, "ebgp", "172.16.0.9/32"))
        self.check("BGP-003", text.format(65001, "ebgp", "10.0.0.2/32").replace("name=c", "name=c templates=t"))


class CertaintyContract(Case):
    OVERLAP = BASE + "/ip address add address=10.0.0.129/25 interface=ether2\n"

    def certainty(self, text):
        return [(f.certainty, len(f.assumptions)) for f in findings(text) if f.rule_id == "ADDR-001"]

    def test_damage_downgrades(self):
        self.assertEqual(self.certainty(self.OVERLAP), [(Certainty.CONFIRMED, 0)])
        self.assertEqual(self.certainty(self.OVERLAP + "/ip pool add name=x ranges=oops\n"), [(Certainty.POTENTIAL, 1)])
        # A command in the same menu that could not be applied might have disabled the address.
        unapplied = '/ip address set [find comment~"old"] disabled=yes\n'
        self.assertEqual(self.certainty(self.OVERLAP + unapplied), [(Certainty.POTENTIAL, 1)])
        elsewhere = '/ip pool set [find comment~"old"] name=z\n'
        self.assertEqual(self.certainty(self.OVERLAP + elsewhere), [(Certainty.CONFIRMED, 0)])


class ExampleAudits(unittest.TestCase):
    def test_healthy_examples_are_clean(self):
        for name in ("office_clean", "edge_bgp"):
            self.assertEqual(audit(parse_file(EXAMPLES / f"{name}.rsc")).findings, [], name)

    def test_branch(self):
        found = audit(parse_file(EXAMPLES / "branch_problems.rsc")).findings
        confirmed = ["ADDR-001", "ADDR-002", "DHCP-001", "FW-001", "FW-001", "NAT-002", "ROUTE-001"]  # high
        confirmed += ["ADDR-004", "NAT-001", "REF-001", "ROUTE-003"]  # medium
        self.assertEqual([f.rule_id for f in found if f.certainty is Certainty.CONFIRMED], confirmed)
        potential = ["FW-002", "DHCP-004", "FW-003", "NAT-005", "DHCP-005"]
        self.assertEqual([f.rule_id for f in found if f.certainty is Certainty.POTENTIAL], potential)
        self.assertIs(found[0].severity, Severity.CRITICAL)

    def test_damaged_export_confirms_nothing(self):
        found = audit(parse_file(EXAMPLES / "malformed.rsc")).findings
        self.assertTrue(found)
        self.assertTrue(all(f.certainty is Certainty.POTENTIAL for f in found))

    def test_rule_catalogue(self):
        text = (ROOT / "docs" / "RULES.md").read_text()
        documented = {line.split("|")[1].strip() for line in text.splitlines() if line.startswith("| ") and "-0" in line}
        self.assertEqual(documented, set(RULES) | {"NAT-006"})  # compares several routers
