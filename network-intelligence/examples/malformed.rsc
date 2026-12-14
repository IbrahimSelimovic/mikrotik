[admin@damaged-router] > /export
# 2026-06-01 08:00:00 by RouterOS 7.14.1
# model = hAP ax^3
/interface bridge
add name=bridge1
/ip address
add address=192.168.88.1/24 interface=bridge1 network=192.168.88.0
add address=192.168.300.1/24 interface=ether2
add address=10.0.0.1/24 comment="quote never closed interface=ether3
add address=10.0.1.1/24 interface=ether4
address=10.0.2.1/24 interface=ether5
#error exporting "/ip dhcp-server" (timeout)
%%% corrupted ~~ line %%%
add address=10.0.3.1/24
/ip firewall filter
add action=accept chain=input src-address=10.0.0.0/33
add action=drop chain=input dst-port=80-22 protocol=tcp
add action=drop chain=input vendor-option=7
:foreach i in=[/interface find] do={
    :put [/interface get $i name]
    /ip firewall filter add chain=input action=accept
}
add action=accept chain=forward src-address=$lanNet
set [ find comment~"wan" ] disabled=yes
/ip route
add dst-address=0.0.0.0/0 gateway=192.168.88.254 distance=1
add dst-address=172.16.0.0/12 gateway=10.0.0.999
add dst-address=10.50.0.0/16 gateway=\
