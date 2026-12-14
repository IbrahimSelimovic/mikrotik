# 2026-06-10 10:05:00 by RouterOS 7.16.2
# model = RB5009UG+S+
/interface bridge
add name=bridge
/interface list
add name=WAN
/interface bridge port
add bridge=bridge interface=ether2
/interface list member
add interface=ether1 list=WAN
/ip address
add address=192.168.10.1/24 interface=bridge network=192.168.10.0
add address=203.0.113.20/24 interface=ether1 network=203.0.113.0
/ip firewall filter
add action=accept chain=input connection-state=established,related,untracked
add action=drop chain=input in-interface-list=WAN
add action=accept chain=forward connection-state=established,related,untracked
add action=drop chain=forward connection-nat-state=!dstnat in-interface-list=\
    WAN
/ip firewall nat
add action=masquerade chain=srcnat out-interface-list=WAN
/ip route
add dst-address=0.0.0.0/0 gateway=203.0.113.1
/system identity
set name=outer
