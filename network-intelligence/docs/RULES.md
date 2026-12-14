# Rule catalogue

Severity is the impact if the finding is true. Certainty is separate: *confirmed*
is provable from the export, *potential* lists what would have to be true.

The engine turns any confirmed finding into a potential one if the export was
partly unreadable, if an item behind it was incomplete, or if a command in the same
menu could not be evaluated. "Both" below means that the rule itself can give either.

| Rule | Reports | Severity | Certainty |
|---|---|---|---|
| ADDR-001 | Overlapping subnets on different interfaces of one routing table | High | confirmed |
| ADDR-002 | Same IP address configured more than once | High | confirmed |
| ADDR-003 | Network or broadcast address used as a host address | High | confirmed |
| ADDR-004 | IP address on a bridge or bond member | Medium | confirmed |
| ADDR-005 | Enabled address on a disabled interface | Low | confirmed |
| DHCP-001 | Pool outside the subnet of the server's interface | High | confirmed |
| DHCP-002 | Server on a slave port or an interface without an address | High | both |
| DHCP-003 | Server uses a missing pool | High | confirmed |
| DHCP-004 | Gateway outside the subnet or not this router; pool without network entry | Medium | both |
| DHCP-005 | Reservation conflicts; router address inside a pool | Low to High | both |
| L2-001 | Network cut off from its bridge, or without any port | Low to High | both |
| L2-002 | VLAN interface on a slave port | Medium | confirmed |
| L2-003 | Untagged VLAN differs from the port's PVID | Medium | confirmed |
| REF-001 | Reference to a deleted or unknown interface | Medium | both |
| ROUTE-001 | Route with unreachable gateway | Medium, High | confirmed |
| ROUTE-002 | Route whose gateway is the router itself | High | confirmed |
| ROUTE-003 | Route, rule or mangle mark using an undefined table | Medium | confirmed |
| ROUTE-004 | Routing rule into a table without usable routes | Medium, High | confirmed |
| ROUTE-005 | Duplicate, equal-distance or never-used routes | Low | both |
| ROUTE-006 | No default route; primary without failure detection | Low | potential |
| WG-001 | Route into WireGuard that no peer allows | Medium, High | confirmed |
| BGP-001 | BGP role contradicts the AS numbers | High | confirmed |
| BGP-002 | External peer not directly connected and not multihop | High | both |
| BGP-003 | Undefined BGP template or instance | Medium | confirmed |
| FW-001 | Firewall, NAT or mangle rule fully shadowed by an earlier one | Low to High | confirmed |
| FW-002 | Router services reachable from the internet | High, Critical | both |
| FW-003 | Internal networks open to new connections from the uplink | Medium, High | potential |
| FW-004 | Replies of established connections dropped | Medium, High | both |
| FW-005 | Jump to an empty chain; chain that is never used | Low, Medium | confirmed |
| FW-006 | Rule uses an empty address or interface list | Medium | both |
| FW-007 | FastTrack bypasses mangle rules | Medium | potential |
| NAT-001 | Source NAT without an outgoing interface | Low, Medium | confirmed |
| NAT-002 | Port forward to an unreachable host | High | both |
| NAT-003 | Destination NAT that also catches outgoing traffic | High | confirmed |
| NAT-004 | Port forward blocked by the firewall, or exposing a sensitive service | Medium, High | both |
| NAT-005 | Private or carrier-grade uplink address with source NAT: likely double NAT | Medium | potential |
| NAT-006 | Double NAT followed through two supplied routers | Medium | both |

## How firewall findings are made

* **Shadowing** (FW-001) compares what two rules match as sets: the least the earlier
  rule is sure to match must contain the most the later one could match. Severity
  depends on the effect: High if a block is bypassed, Low if the rule is redundant.
* **Exposure** (FW-002, FW-003, FW-004, NAT-004) is not guessed from rule text. The
  packet simulator sends a test connection from an arbitrary internet address. Only
  a clear *allow* is reported, so source-restricted rules do not raise alarms.
* **Services** that the export does not mention are at their default. MikroTik does
  not clearly document which are enabled, so those findings are *potential*.
* **An uplink** is an interface with a default route in table main, or one in another
  table if it has a public address. WireGuard default routes are not uplinks.

Not detected: a rule covered only by several earlier rules together, overlap through
chains that are entered under conditions, and services other than those listed in
`rules_firewall.py`.

## Deliberately not reported

* Subnets that overlap across VRFs, host addresses (/32) inside a subnet, and VRRP
  addresses equal to an interface address: all normal designs.
* Unreachable gateways that could become reachable at run time through DHCP, PPP,
  LTE or ZeroTier. They are *unknown*, and `mni topology` shows them.
* Public networks behind an external BGP router without forward filtering: transit
  is its purpose. Its own services are still checked.
* Bridges without ports that carry a host address: treated as loopbacks.

## Adding a rule

Write a function with the `@rule` decorator in `src/mni/analysis/` that yields
`Issue`s. List assumptions honestly; the engine sets the certainty. Add a test with
a case that must trigger and cases that must not, and a row in this table.
