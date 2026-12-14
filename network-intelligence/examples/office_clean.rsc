# 2026-03-02 09:14:55 by RouterOS 7.16.2
# software id = ABCD-1234
#
# model = RB5009UG+S+
# serial number = EXAMPLE00001
/interface bridge
add admin-mac=02:00:00:00:10:01 auto-mac=no comment=defconf name=bridge \
    vlan-filtering=yes
/interface ethernet
set [ find default-name=ether1 ] comment="ISP uplink" name=ether1-wan
set [ find default-name=ether8 ] disabled=yes
/interface wireguard
add listen-port=13231 mtu=1420 name=wg-remote
/interface vlan
add interface=bridge name=vlan10-staff vlan-id=10
add interface=bridge name=vlan20-guest vlan-id=20
add interface=bridge name=vlan99-mgmt vlan-id=99
/interface list
add comment=defconf name=WAN
add comment=defconf name=LAN
add name=MGMT
/ip pool
add name=pool-staff ranges=10.10.10.100-10.10.10.199
add name=pool-guest ranges=10.10.20.50-10.10.20.250
/ip dhcp-server
add address-pool=pool-staff interface=vlan10-staff lease-time=8h name=\
    dhcp-staff
add address-pool=pool-guest interface=vlan20-guest lease-time=1h name=\
    dhcp-guest
/interface bridge port
add bridge=bridge comment="Access point trunk" frame-types=\
    admit-only-vlan-tagged interface=ether2
add bridge=bridge frame-types=admit-only-untagged-and-priority-tagged \
    interface=ether3 pvid=10
add bridge=bridge frame-types=admit-only-untagged-and-priority-tagged \
    interface=ether4 pvid=10
add bridge=bridge frame-types=admit-only-untagged-and-priority-tagged \
    interface=ether5 pvid=99
/ip neighbor discovery-settings
set discover-interface-list=MGMT
/interface bridge vlan
add bridge=bridge tagged=bridge,ether2 untagged=ether3,ether4 vlan-ids=10
add bridge=bridge tagged=bridge,ether2 vlan-ids=20
add bridge=bridge tagged=bridge,ether2 untagged=ether5 vlan-ids=99
/interface list member
add interface=ether1-wan list=WAN
add interface=vlan10-staff list=LAN
add interface=vlan20-guest list=LAN
add interface=vlan99-mgmt list=LAN
add interface=vlan99-mgmt list=MGMT
add interface=wg-remote list=MGMT
/interface wireguard peers
add allowed-address=10.10.90.2/32 comment="Admin laptop" interface=wg-remote \
    name=peer1 public-key="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
/ip address
add address=10.10.10.1/24 interface=vlan10-staff network=10.10.10.0
add address=10.10.20.1/24 interface=vlan20-guest network=10.10.20.0
add address=10.10.99.1/24 interface=vlan99-mgmt network=10.10.99.0
add address=10.10.90.1/24 interface=wg-remote network=10.10.90.0
add address=203.0.113.10/29 interface=ether1-wan network=203.0.113.8
/ip dhcp-server lease
add address=10.10.10.20 comment="Printer 1. kat \C4\8Da\C5\A1a" mac-address=\
    02:00:00:00:20:01 server=dhcp-staff
/ip dhcp-server network
add address=10.10.10.0/24 dns-server=10.10.10.1 gateway=10.10.10.1
add address=10.10.20.0/24 dns-server=9.9.9.9,149.112.112.112 gateway=\
    10.10.20.1
/ip dns
set allow-remote-requests=yes servers=9.9.9.9
/ip firewall address-list
add address=10.10.99.0/24 list=admins
add address=10.10.90.2 list=admins
/ip firewall filter
add action=accept chain=input comment="accept established" connection-state=\
    established,related,untracked
add action=drop chain=input comment="drop invalid" connection-state=invalid
add action=accept chain=input comment="accept ICMP" protocol=icmp
add action=accept chain=input comment="WireGuard" dst-port=13231 protocol=udp
add action=accept chain=input comment="admin access" src-address-list=admins
add action=accept chain=input comment="DNS for LAN" dst-port=53 \
    in-interface-list=LAN protocol=udp
add action=drop chain=input comment="drop everything else"
add action=fasttrack-connection chain=forward connection-state=\
    established,related hw-offload=yes
add action=accept chain=forward connection-state=\
    established,related,untracked
add action=drop chain=forward connection-state=invalid
add action=drop chain=forward comment="isolate guests" in-interface=\
    vlan20-guest out-interface-list=!WAN
add action=accept chain=forward in-interface-list=LAN out-interface-list=WAN
add action=drop chain=forward comment="drop everything else"
/ip firewall nat
add action=masquerade chain=srcnat comment="defconf: masquerade" \
    ipsec-policy=out,none out-interface-list=WAN
/ip route
add disabled=no distance=1 dst-address=0.0.0.0/0 gateway=203.0.113.9 \
    routing-table=main scope=30 suppress-hw-offload=no target-scope=10
/ip service
set telnet disabled=yes
set ftp disabled=yes
set www disabled=yes
set api disabled=yes
/system clock
set time-zone-name=Europe/Sarajevo
/system identity
set name=office-gw
