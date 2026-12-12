# PPPoE server s RADIUS autentifikacijom (RouterOS v7)
# Sve adrese su primjeri. Pokretanje: /import file-name=01-pppoe-server.rsc

# --- Postavke koje treba prilagoditi ---
:local accessInterface "ether2"
:local pppoeVlan 100
:local gatewayAddress 100.64.0.1
:local poolRange "100.64.0.10-100.64.3.254"
:local dnsServers "1.1.1.1,9.9.9.9"
:local radiusAddress 192.0.2.10
:local routerAddress 192.0.2.1
:local radiusSecret "PROMIJENI"

:if ($radiusSecret = "PROMIJENI") do={
    :error "Prvo postavi radiusSecret."
}

# --- VLAN prema pristupnoj mrezi ---
/interface vlan
add name=vlan-pppoe vlan-id=$pppoeVlan interface=$accessInterface comment="PPPoE korisnici"

# --- Adrese i profil ---
/ip pool
add name=pool-pppoe ranges=$poolRange

/ppp profile
add name=pppoe-korisnici local-address=$gatewayAddress remote-address=pool-pppoe \
    dns-server=$dnsServers change-tcp-mss=yes only-one=yes use-encryption=no

# --- RADIUS ---
/radius
add service=ppp address=$radiusAddress src-address=$routerAddress secret=$radiusSecret \
    timeout=1s comment="RADIUS za PPPoE"

# Prihvata Disconnect i CoA poruke (prekid sesije, promjena brzine)
/radius incoming
set accept=yes port=3799

/ppp aaa
set use-radius=yes accounting=yes interim-update=5m

# --- PPPoE server ---
/interface pppoe-server server
add service-name=internet interface=vlan-pppoe default-profile=pppoe-korisnici \
    authentication=chap,mschap2 one-session-per-host=yes max-mtu=1492 max-mru=1492 \
    keepalive-timeout=30 disabled=no
