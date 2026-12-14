# 2026-05-07 16:40:21 by RouterOS 7.15.3
# software id = IJKL-9012
#
# model = RB4011iGS+
# serial number = EXAMPLE00003
#
# Deliberately misconfigured. The export is well formed; the network is not.
# Expected findings are listed in README.md.
/interface bridge
add name=bridge-lan
add name=bridge-lab
/interface ethernet
set [ find default-name=ether1 ] name=WAN1
/interface vlan
add interface=bridge-lan name=vlan50-voice vlan-id=50
/interface list
add name=WAN
add name=LAN
/ip pool
add name=pool-lan ranges=192.168.1.100-192.168.1.200
add name=pool-voice ranges=192.168.60.10-192.168.60.99
/ip dhcp-server
add address-pool=pool-lan interface=bridge-lan name=dhcp-lan
add address-pool=pool-voice interface=vlan50-voice name=dhcp-voice
/interface bridge port
add bridge=bridge-lan interface=ether2
add bridge=bridge-lan interface=ether3
add bridge=bridge-lab interface=ether4
add bridge=bridge-lab interface=*B
/interface list member
add interface=WAN1 list=WAN
add interface=bridge-lan list=LAN
/ip address
add address=192.168.1.1/24 interface=bridge-lan network=192.168.1.0
add address=192.168.1.129/25 interface=bridge-lab network=192.168.1.128
add address=192.168.50.1/24 interface=vlan50-voice network=192.168.50.0
add address=100.72.14.3/24 interface=WAN1 network=100.72.14.0
# ether2 is a slave port
add address=192.168.1.1/24 interface=ether2 network=192.168.1.0
/ip dhcp-server network
add address=192.168.1.0/24 gateway=192.168.1.254
add address=192.168.50.0/24 gateway=192.168.50.1
/ip firewall filter
add action=accept chain=input comment="allow all from LAN" src-address=\
    192.168.0.0/16
add action=drop chain=input comment="block SSH from LAN" dst-port=22 protocol=tcp \
    src-address=192.168.1.0/24
add action=accept chain=input comment="remote winbox" dst-port=8291 protocol=\
    tcp
add action=accept chain=forward
add action=drop chain=forward comment="drop invalid" connection-state=invalid
/ip firewall nat
add action=masquerade chain=srcnat out-interface-list=WAN
add action=masquerade chain=srcnat comment="also hits LAN traffic"
add action=dst-nat chain=dstnat dst-port=3389 in-interface=WAN1 protocol=tcp \
    to-addresses=192.168.77.10 to-ports=3389
/ip route
add disabled=no distance=1 dst-address=0.0.0.0/0 gateway=100.72.14.1
add disabled=no distance=1 dst-address=10.99.0.0/16 gateway=172.16.5.1
add disabled=no distance=1 dst-address=10.98.0.0/16 gateway=192.168.1.40 \
    routing-table=backup
/system identity
set name=branch-7
