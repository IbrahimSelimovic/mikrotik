# MikroTik Network Intelligence: architecture

Offline static analysis of RouterOS v7 configuration exports (`.rsc`).

## Principles

1. **Read-only by construction.** The input is a file. No module opens a network
   connection, launches a process or emits RouterOS commands. Scripts inside an
   export are recorded, never evaluated. Remediation is prose in a report.
2. **Nothing is lost silently.** Anything the parser cannot understand becomes a
   `Diagnostic` with a line number.
3. **Unknown is not the same as absent.** A firewall matcher that cannot be decoded
   stays on its rule with `value=None`. Dropping it would make the rule look
   broader than it is and produce false "shadowing" results.
4. **Confirmed and potential are separate axes from severity** (see *Findings*).
5. **Secrets stay out of output.** Keys and passwords are masked on serialisation.

## Pipeline

```
 .rsc bytes
    | parser/reader.py      decode, strip BOM / CRLF / terminal escapes
    v
  text
    | parser/lexer.py       statements, quoting, line wraps, recovery
    v
  Statement[]
    | parser/commands.py    menu context, verb, target, `.key` expansion
    v
  Command[]                 <- syntactic layer, every menu
    | parser/records.py     static add / set / remove, find selectors, ordering
    v
  Record[] per menu         <- resulting state, untyped
    | parser/builder.py     type conversion, reference resolution
    v
  RouterConfig              <- typed model; the ONLY input to everything below
    |
    +--> topology/    (stage 2)  graph of L2 domains, L3 networks, routes
    |       +--> simulate/  (stage 4)  packet flow engine
    |       +--> analysis/  (stages 3, 5)  rules -> Finding[]
    +--> report/      (stage 6)  HTML and PDF from the same content model
```

Why three parser layers? Wrapping, quoting and truncation are text problems;
`set [ find default-name=ether1 ] name=WAN` is a state problem; "is this a valid
subnet" is a typing problem. Each is tested alone, and a menu we do not model yet
is still available as records.

## Data models

| Layer | Module | Main types |
|---|---|---|
| Source and diagnostics | `model/source.py` | `SourceRef`, `Diagnostic`, `DiagnosticLevel` |
| Value types | `model/values.py` | `AddressRange`, `IntRange`, `Matcher`, `Gateway` |
| Entities | `model/entities.py` | `Interface`, `Bridge`, `BridgePort`, `BridgeVlan`, `IpAddress`, `Route`, `FirewallRule`, `DhcpServer`, `BgpConnection`, ... |
| Root | `model/config.py` | `RouterConfig`, `ExportMetadata`, `UnresolvedReference` |
| Findings | `model/findings.py` | `Finding`, `Severity`, `Certainty` |

Every entity carries:

* `origins`: line ranges that created or changed it, used as report evidence.
* `complete`: `False` if its source was damaged or a property was unusable.
* `unmodelled`: properties seen but not interpreted.

### Interfaces that an export does not mention

Exports omit default settings, so an untouched `ether5` is never declared. A
reference to a name is classified as one of:

* **declared**;
* **implicit**: matches a factory port name that was not renamed;
* **unresolved**: kept in `RouterConfig.unresolved`. References such as `*1F`
  are flagged `deleted_object`: RouterOS writes these when the target is gone.

### Diagnostics versus findings

A `Diagnostic` says "I could not read this". A `Finding` says "this network has a
problem". They never mix, though diagnostics can lower a finding's certainty.

### Findings

* `Severity`: Critical, High, Medium, Low. How bad it is *if true*.
* `Certainty`: how sure we are.
  * `CONFIRMED`: provable from the export alone (the same address on two ports).
  * `POTENTIAL`: depends on something the export cannot show (upstream NAT,
    dynamic routes, intent). Must list its `assumptions`; the model enforces it.

A finding that relies on an entity with `complete=False`, or on an export that
`is_partial`, may not be `CONFIRMED`. `analysis/engine.py` enforces this for every
rule. See [RULES.md](RULES.md) for the catalogue.

## Topology (stage 2)

`build_topology(config)` derives facts from one export. It does not judge them.

| Part | Module | Result |
|---|---|---|
| Interface lists | `topology/zones.py` | `zones`: include, then exclude, then static members |
| Layer 2 | `topology/layer2.py` | `segments` (broadcast domains), `masters`, `interface_states` |
| Layer 3 | `topology/layer3.py` | `networks`, `routes` with resolved next hops, `uplinks`, `lookup()` |

* A segment is identified by a base interface and a VLAN, e.g. `bridge:10`.
* State is *active*, *inactive* or *unknown* and means **configured** state. Whether
  a cable is plugged in is never known.
* DHCP and PPP clients, LTE, BGP, OSPF, RIP and IS-IS are `DynamicSource`s. Any result
  they could change at run time is marked uncertain.
* `gaps` lists what the export leaves open. Stage 3 uses it to choose between
  confirmed and potential.

Assumptions, checked against MikroTik's documentation unless noted:

* A gateway without `@table` is resolved in `main`, also for other tables. For a VRF
  the documentation is not clear, so a result that depends on it is unknown.
* Bridge ports join their `pvid` VLAN automatically unless tagged-only.
* From 7.16, a VLAN interface adds its bridge as a tagged member. Whether this also
  happens when the VLAN is already configured by hand is unclear and becomes a gap.
* An address on a slave port is treated as being on its bridge or bond (from general
  knowledge of RouterOS, not confirmed in the documentation; recorded as a gap).

Not covered: switch-chip VLANs (`/interface ethernet switch`), MVRP, links between
several routers, IPsec policies, IPv6 router advertisements.

## Packet flow simulation (stage 4)

`simulate(config, Packet(...))` follows one packet and returns a verdict with a trace.

* **Stage order** follows MikroTik's "Packet Flow in RouterOS", including the second
  route lookup for packets sent by the router.
* **Routing decision** follows `policy-rules` in `/routing settings`. The default
  evaluates mangle routing marks *before* local addresses, so a mark rule without
  `dst-address-type=!local` can make the router itself unreachable.
* **Matching** is three-valued. If a rule cannot be decided (rate limit, unknown
  property, list filled at run time), both outcomes are followed. The verdict is
  `allow` or `deny` only if all paths agree, otherwise `undetermined` with reasons.
* **Conditions** are facts outside the export that the answer relies on, such as a
  DHCP uplink having a lease. They are always listed.
* Work is bounded. A configuration with too many undecided rules ends as undetermined.

Assumptions not confirmed in the documentation:

* A packet whose marked table has no route continues with the next policy step
  (listed as a condition when it matters).
* Mark rules without `passthrough` continue with the next rule.
* NAT rules see only the first packet of a connection (general netfilter behaviour).

Not simulated: replies and existing translations, bridge filters, IPsec, queues,
hotspot, packet size and MTU, NAT chain `input`, and whether a service listens.

## Report (stage 6)

`content.py` decides what the report says; `html.py` and `pdf.py` only draw it, so the
two formats cannot disagree.

* Confirmed errors and potential risks are separate chapters and are counted separately.
  Every potential risk lists the assumptions it depends on.
* Findings quote the command they refer to. Quotes are built from parsed properties with
  secrets masked, never from the raw file.
* HTML has no scripts or external resources. Names and comments from an export are
  untrusted, so all values are escaped and a content security policy blocks the rest.
* PDF is written with the standard library and the viewer's built-in fonts. They cover
  Latin scripts; other characters appear as "?", and the report says so.
* Output must end in `.html` or `.pdf` and may not be one of the inputs, so an export
  cannot be overwritten.

## Stages

| Stage | Scope | Status |
|---|---|---|
| 1 | Architecture, data models, parser, CLI `parse`, examples, tests | done |
| 2 | Topology: L2 domains (bridge, VLAN, bond), connected networks, zones | done |
| 3 | Rule engine; overlap, address conflict, reachability and routing rules | done |
| 4 | Packet flow engine: prerouting, routing decision, forward/input, postrouting | done |
| 5 | Firewall shadowing and suspicious rules; NAT and double NAT | done |
| 6 | HTML report, PDF export | done |

### Design notes

* **Shadowing.** Rule B is shadowed by earlier rule A when A is terminal and every
  matcher of A contains B's. Unknown or rate-type matchers (`limit`, `nth`, `time`)
  on A rule out a confirmed result. Jumps are followed.
* **Double NAT.** One export rarely proves it. A private or CGNAT (100.64.0.0/10)
  WAN address with masquerade is *potential*; the same flow translated by two
  supplied routers is *confirmed*. `RouterConfig` is per device so that several
  can be loaded together.
* **Simulation** is three-valued: allow, deny, or undetermined with the reason.

## Known limits of the parser

* Scripting (`:if`, `:foreach`, variables) is not evaluated. Values depending on it
  are unknown and reported.
* A raw line break inside quotes is treated as damage, because exports write
  `\r\n` escapes. Hand-written multi-line strings are therefore reported and cut.
* OSPF, IPsec, queues, PPP and similar menus are kept as records, not typed. They
  are listed in `RouterConfig.unmodelled_menus`.
* RouterOS v6 exports load, but v6-only BGP menus are flagged, not translated.
