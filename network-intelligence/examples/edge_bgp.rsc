# 2026-04-18 22:03:10 by RouterOS 7.18.2
# software id = EFGH-5678
#
# model = CCR2116-12G-4S+
# serial number = EXAMPLE00002
/interface bridge
add name=loopback0 protocol-mode=none
/interface ethernet
set [ find default-name=sfp-sfpplus1 ] name=sfp1-transit-a
set [ find default-name=sfp-sfpplus2 ] name=sfp2-transit-b
/interface bonding
add mode=802.3ad name=bond-core slaves=sfp-sfpplus3,sfp-sfpplus4 \
    transmit-hash-policy=layer-3-and-4
/interface vlan
add interface=bond-core name=vlan300-mgmt vlan-id=300
/routing bgp template
set default disabled=no output.network=bgp-networks
add as=64500 disabled=no name=edge router-id=192.0.2.255 routing-table=main
/routing table
add disabled=no fib name=mgmt
/ip address
add address=192.0.2.255 interface=loopback0 network=192.0.2.255
add address=198.51.100.2/30 interface=sfp1-transit-a network=198.51.100.0
add address=198.51.100.6/30 interface=sfp2-transit-b network=198.51.100.4
add address=192.0.2.1/28 interface=bond-core network=192.0.2.0
add address=10.30.0.1/24 interface=vlan300-mgmt network=10.30.0.0
/ip firewall address-list
add address=192.0.2.0/24 list=bgp-networks
add address=198.51.100.1 list=bgp-peers
add address=198.51.100.5 list=bgp-peers
/ip firewall filter
add action=accept chain=input connection-state=established,related,untracked
add action=accept chain=input protocol=icmp
add action=accept chain=input comment="BGP sessions" dst-port=179 protocol=\
    tcp src-address-list=bgp-peers
add action=accept chain=input in-interface=vlan300-mgmt
add action=drop chain=input comment="drop everything else"
/ip firewall raw
add action=drop chain=prerouting comment="spoofed own prefix" in-interface=\
    sfp1-transit-a src-address=192.0.2.0/24
/ip route
add blackhole disabled=no distance=254 dst-address=192.0.2.0/24 gateway="" \
    routing-table=main scope=30 target-scope=10
add check-gateway=ping disabled=no distance=1 dst-address=0.0.0.0/0 gateway=\
    10.30.0.254@main routing-table=mgmt
add distance=250 dst-address=0.0.0.0/0 gateway=\
    198.51.100.1%sfp1-transit-a,198.51.100.5
/ipv6 address
add address=2001:db8::1 advertise=no interface=loopback0
add address=2001:db8:ffff::2/126 advertise=no interface=sfp1-transit-a
/ipv6 firewall filter
add action=drop chain=input comment="spoofed own prefix" in-interface=\
    sfp1-transit-a src-address=2001:db8::/32
add action=accept chain=input connection-state=established,related,untracked
add action=accept chain=input protocol=icmpv6
add action=drop chain=input comment="drop everything else"
/ipv6 route
add disabled=no dst-address=::/0 gateway=fe80::1%sfp1-transit-a \
    routing-table=main
/routing bgp connection
add disabled=no input.filter=transit-in local.address=198.51.100.2 .role=ebgp \
    name=transit-a output.filter-chain=transit-out .network=bgp-networks \
    remote.address=198.51.100.1/32 .as=64496 tcp-md5-key=example-only \
    templates=edge
add disabled=no input.filter=transit-in local.address=198.51.100.6 .role=ebgp \
    name=transit-b output.filter-chain=transit-out .network=bgp-networks \
    remote.address=198.51.100.5/32 .as=64497 templates=edge
/routing filter rule
add chain=transit-in disabled=no rule=\
    "if (dst in 0.0.0.0/0 && dst-len > 24) { reject } else { accept }"
add chain=transit-out disabled=no rule="if (dst == 192.0.2.0/24) { accept }"
/routing rule
add action=lookup-only-in-table disabled=no src-address=10.30.0.0/24 table=\
    mgmt
/system identity
set name=edge-1
