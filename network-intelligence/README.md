# MikroTik Network Intelligence

Offline analysis of MikroTik RouterOS v7 configuration exports. It reads `.rsc`
files only: it never connects to a router, runs a configuration or produces one.

**Status: all six stages are built.** Parsing, topology, packet simulation, 36 audit rules for
addressing, DHCP, layer 2, routing, firewall and NAT, a double NAT check
across routers, and HTML and PDF reports. It has not been tried on exports from real
routers yet. The rules are listed in [docs/RULES.md](docs/RULES.md). See
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design and the stage plan.

## Use

Python 3.11 or newer, no dependencies.

```bash
PYTHONPATH=src python3 -m mni parse examples/office_clean.rsc
PYTHONPATH=src python3 -m mni topology examples/office_clean.rsc
PYTHONPATH=src python3 -m mni audit examples/branch_problems.rsc
PYTHONPATH=src python3 -m mni simulate examples/office_clean.rsc --src 10.10.20.50 --dst 10.10.10.20 --port 445
```

`audit` reports problems, each marked confirmed or potential. Give it several exports
from one network to also check for double NAT between the routers:

```bash
PYTHONPATH=src python3 -m mni audit examples/double_nat_inner.rsc examples/double_nat_outer.rsc
```

`report` writes the same audit as a document. Both formats have the same content:

```bash
PYTHONPATH=src python3 -m mni report examples/branch_problems.rsc --html reports/branch-7.html --pdf reports/branch-7.pdf
```

The target folder must exist. An existing report with the same name is replaced. Reports
mask passwords and keys, but show addresses, names and comments: treat them as confidential.

`simulate` follows one packet and answers allow, deny or undetermined, with every
rule that acted on it. No packet is sent.
`topology` shows broadcast domains, connected networks, routes with their resolved
next hops, uplinks, and what the export leaves undetermined.

`--json` prints the full result with secrets masked. `parse --strict` exits with 1 if any
configuration data could not be read. After `pip install .` the command is `mni`.

```python
from mni import parse_file

config = parse_file("router.rsc")
for rule in config.rules("filter", "forward"):
    print(rule.index, rule.action, rule.matchers)
```

## Tests

```bash
python3 -m unittest
```

## Examples

All examples are hand-written in export format, not taken from real routers.

| File | Content |
|---|---|
| `office_clean.rsc` | VLAN-filtering bridge, DHCP, WireGuard, default-deny firewall |
| `edge_bgp.rsc` | Dual-homed BGP edge, bonding, policy routing, IPv6 |
| `malformed.rsc` | Damaged and incomplete export |
| `double_nat_inner.rsc`, `double_nat_outer.rsc` | Two linked routers that both translate |
| `branch_problems.rsc` | Readable export of a misconfigured network |

`branch_problems.rsc` is the acceptance case. `audit` finds every item below:

* overlapping subnets: 192.168.1.0/24 and 192.168.1.128/25;
* 192.168.1.1/24 assigned to two interfaces, one of them a bridge port;
* a bridge port whose interface was deleted (`*B`);
* a DHCP pool (192.168.60.x) outside the subnet of its interface;
* a DHCP gateway (192.168.1.254) that is not the router's address (potential);
* a route through 172.16.5.1, which no connected network contains;
* a route in table `backup`, which is never declared;
* a drop rule shadowed by a broader accept, and one behind accept-all;
* Winbox open to every source;
* masquerade without an outgoing interface;
* a port forward to 192.168.77.10, which is only reachable by the default route;
* a CGNAT address on the WAN port with masquerade: potential double NAT.
