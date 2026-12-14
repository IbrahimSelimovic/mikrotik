"""Whole files: the shipped examples, and damaged versions of them."""

import contextlib
import io
import json
import random
import time
import unittest

from . import EXAMPLES
from mni import parse_bytes, parse_file, parse_text
from mni.analysis import audit
from mni.cli import main


class Examples(unittest.TestCase):
    def test_well_formed_examples_have_no_diagnostics(self):
        for name in ("office_clean", "edge_bgp", "branch_problems"):
            with self.subTest(name):
                c = parse_file(EXAMPLES / f"{name}.rsc")
                self.assertEqual(c.diagnostics, [])
                for rule in c.firewall_rules:
                    self.assertTrue(rule.fully_understood, rule)

    def test_office(self):
        c = parse_file(EXAMPLES / "office_clean.rsc")
        self.assertEqual((c.identity, c.metadata.model, c.metadata.major_version), ("office-gw", "RB5009UG+S+", 7))
        self.assertTrue(c.bridges[0].vlan_filtering)
        self.assertEqual([(x.name, x.vlan_id, x.parent) for x in c.vlans][0], ("vlan10-staff", 10, "bridge"))
        self.assertEqual(c.bridge_vlans[0].untagged, ("ether3", "ether4"))
        self.assertEqual(c.dhcp_servers[1].name, "dhcp-guest")
        self.assertEqual(c.dhcp_leases[0].comment, "Printer 1. kat čaša")
        self.assertEqual((len(c.rules("filter", "input")), len(c.rules("filter", "forward")), len(c.rules("nat"))), (7, 6, 1))
        self.assertEqual(c.unresolved, [])

    def test_edge(self):
        c = parse_file(EXAMPLES / "edge_bgp.rsc")
        self.assertEqual([(b.name, b.remote_as, b.local_role, b.output_network) for b in c.bgp_connections],
                         [("transit-a", 64496, "ebgp", "bgp-networks"), ("transit-b", 64497, "ebgp", "bgp-networks")])  # fmt: skip
        self.assertEqual([t.name for t in c.bgp_templates], ["default", "edge"])
        self.assertTrue(c.routes[0].blackhole)
        self.assertEqual((c.routes[1].gateways[0].table, c.routes[1].routing_table), ("main", "mgmt"))
        self.assertEqual(len(c.routes[2].gateways), 2)
        self.assertTrue(c.routing_tables[0].fib)
        self.assertEqual(c.unresolved, [])

    def test_malformed_keeps_the_good_parts(self):
        c = parse_file(EXAMPLES / "malformed.rsc")
        self.assertTrue(c.is_partial)
        self.assertEqual([str(a.address) for a in c.addresses], ["192.168.88.1/24", "10.0.0.1/24", "10.0.1.1/24", "10.0.3.1/24"])
        self.assertEqual([a.complete for a in c.addresses], [True, False, True, False])
        self.assertEqual(len(c.firewall_rules), 4)
        self.assertFalse(any(r.fully_understood for r in c.firewall_rules))


class Robustness(unittest.TestCase):
    def test_every_truncation_point(self):
        data = (EXAMPLES / "branch_problems.rsc").read_bytes()
        for end in range(len(data)):
            parse_bytes(data[:end])

    def test_random_corruption(self):
        rng = random.Random(7)
        sources = [p.read_bytes() for p in sorted(EXAMPLES.glob("*.rsc"))]
        noise = b'"\\\n[]{}()=;#$!./ ,-*@%\xff\x00\xc4\x1b' + b"a9"
        for _ in range(1500):
            data = bytearray(rng.choice(sources))
            for _ in range(rng.randint(1, 12)):
                at = rng.randrange(len(data))
                if rng.random() < 0.5:
                    data[at] = rng.choice(noise)
                else:
                    del data[at : at + rng.randint(1, 60)]
            # NUL means "binary" and short-circuits; keep only a few of those.
            blob = bytes(data) if rng.random() < 0.05 else bytes(data).replace(b"\x00", b"?")
            config = parse_bytes(blob)
            json.dumps([_dump(config), _dump(audit(config).findings)])

    def test_large_and_hostile_inputs_stay_fast(self):
        lines = "".join(f"add address=10.{i >> 8 & 255}.{i & 255}.0/24 list=big\n" for i in range(50_000))
        started = time.perf_counter()
        c = parse_text("/ip firewall address-list\n" + lines)
        self.assertEqual(len(c.address_lists), 50_000)
        for hostile in ("{" * 20_000, "[\n" * 20_000, "\\" * 20_000, '"\n' * 20_000, "{\n" * 20_000, "a\\ b " * 20_000):
            parse_text("/ip address\n" + hostile)
        self.assertLess(time.perf_counter() - started, 20)


def _dump(config):
    from mni.serialize import to_jsonable

    return to_jsonable(config)


class Cli(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_exit_codes_and_output(self):
        good, bad = str(EXAMPLES / "edge_bgp.rsc"), str(EXAMPLES / "malformed.rsc")
        code, out, _ = self.run_cli("parse", good, "--json", "--strict")
        self.assertEqual((code, json.loads(out)["identity"]), (0, "edge-1"))
        self.assertNotIn("example-only", out)
        code, out, _ = self.run_cli("topology", good, "--json")
        self.assertEqual((code, json.loads(out)["attachments"]["vlan300-mgmt"]), (0, "bond-core:300"))
        self.assertIn("sfp1-transit-a", self.run_cli("topology", good)[1])
        self.assertEqual(self.run_cli("topology", bad)[0], 0)
        code, out, _ = self.run_cli("audit", str(EXAMPLES / "branch_problems.rsc"), "--json")
        self.assertEqual((code, json.loads(out)[0]["severity"]), (0, "critical"))
        self.assertIn("could not be read", self.run_cli("audit", bad)[1])
        self.assertEqual(self.run_cli("parse", bad)[0], 0)
        self.assertEqual(self.run_cli("parse", bad, "--strict")[0], 1)
        self.assertEqual(self.run_cli("parse", "/nonexistent.rsc")[0], 2)
