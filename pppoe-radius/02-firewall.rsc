# Osnovni firewall za PPPoE koncentrator (RouterOS v7)
# PAZNJA: zadnje pravilo u input chainu blokira sve sto nije dozvoljeno.
# Provjeri mgmtNetwork i koristi Safe Mode da ne izgubis pristup ruteru.
# Skripta je za ruter bez postojecih firewall pravila.

# --- Postavke koje treba prilagoditi ---
:local wanInterface "ether1"
:local mgmtInterface "ether3"
:local mgmtNetwork 192.0.2.0/24
:local radiusAddress 192.0.2.10
:local customerNetwork 100.64.0.0/22

# --- Liste ---
/interface list
add name=WAN
add name=MGMT

/interface list member
add list=WAN interface=$wanInterface
add list=MGMT interface=$mgmtInterface

/ip firewall address-list
add list=mgmt address=$mgmtNetwork comment="Administracija"
add list=korisnici address=$customerNetwork comment="PPPoE korisnici"

# --- Saobracaj prema ruteru ---
/ip firewall filter
add chain=input action=accept connection-state=established,related,untracked comment="Postojece konekcije"
add chain=input action=drop connection-state=invalid comment="Neispravne konekcije"
add chain=input action=accept protocol=icmp limit=50,100:packet comment="Ping uz ogranicenje"
add chain=input action=accept src-address-list=mgmt in-interface-list=MGMT protocol=tcp dst-port=22,8291 comment="SSH i Winbox"
add chain=input action=accept src-address-list=mgmt in-interface-list=MGMT protocol=udp dst-port=161 comment="SNMP nadzor"
add chain=input action=accept src-address=$radiusAddress in-interface-list=MGMT protocol=udp dst-port=3799 comment="RADIUS CoA"
add chain=input action=drop comment="Sve ostalo prema ruteru"

# --- Saobracaj korisnika ---
# FastTrack se namjerno ne koristi: zaobisao bi simple queue koje
# RADIUS pravi za ogranicenje brzine korisnika.
add chain=forward action=drop in-interface=all-ppp src-address-list=!korisnici comment="Lazne izvorisne adrese"
add chain=forward action=accept connection-state=established,related,untracked comment="Postojece konekcije"
add chain=forward action=drop connection-state=invalid comment="Neispravne konekcije"
add chain=forward action=drop in-interface=all-ppp protocol=tcp dst-port=25 comment="Odlazni SMTP (spam)"
add chain=forward action=accept in-interface=all-ppp out-interface-list=WAN comment="Korisnici prema internetu"
add chain=forward action=drop comment="Sve ostalo"

# --- NAT ---
/ip firewall nat
add chain=srcnat action=masquerade src-address-list=korisnici out-interface-list=WAN comment="NAT za korisnike"

# --- Servisi rutera ---
/ip service
set telnet disabled=yes
set ftp disabled=yes
set www disabled=yes
set api disabled=yes
set api-ssl disabled=yes
set ssh address=$mgmtNetwork
set winbox address=$mgmtNetwork

/ip neighbor discovery-settings
set discover-interface-list=MGMT

/tool mac-server
set allowed-interface-list=MGMT

/tool mac-server mac-winbox
set allowed-interface-list=MGMT
