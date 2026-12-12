# PPPoE server s RADIUS-om i firewallom

Primjer MikroTik PPPoE koncentratora za manjeg internet provajdera.
Sve adrese, korisnici i lozinke su izmišljeni.

```
Korisnici -- VLAN 100 -- [ether2  MikroTik  ether1] -- Internet
                               ether3
                                 |
                    Administracija i RADIUS (192.0.2.0/24)
```

## Fajlovi

| Fajl | Sadržaj |
| --- | --- |
| `01-pppoe-server.rsc` | VLAN, pool, PPP profil, RADIUS i PPPoE server |
| `02-firewall.rsc` | Firewall, NAT i zaštita servisa rutera |
| `freeradius/clients.conf.example` | Ruter kao RADIUS klijent |
| `freeradius/users.example` | Korisnik s ograničenjem brzine |

## Pokretanje

Skripte su pisane za RouterOS v7. Prvo ih isprobaj u labu, npr. na CHR-u bez postojeće konfiguracije.

1. Na `ether3` postavi adresu `192.0.2.1/24`, a na `ether1` pristup internetu.
2. Prilagodi postavke na vrhu obje skripte i upiši svoj `radiusSecret`.
3. Napravi backup i prebaci skripte na ruter.
4. Uključi Safe Mode i pokreni:

```
/import file-name=01-pppoe-server.rsc
/import file-name=02-firewall.rsc
```

## Provjera

```
/ppp active print
/radius monitor 0 once
/queue simple print
/log print where topics~"pppoe" or topics~"radius"
```

## Kad se korisnik ne može spojiti

1. **Nema pokušaja u logu:** provjeri VLAN, ONT ili antenu i link prema korisniku.
2. **RADIUS timeout:** provjeri adresu servera, `src-address`, secret i portove 1812/1813.
3. **Pogrešna prijava:** provjeri korisničko ime i lozinku na RADIUS serveru.
4. **Spojen, ali nema interneta:** provjeri dodijeljenu adresu, NAT i rutu.
5. **Neke stranice se ne otvaraju:** provjeri MTU i `change-tcp-mss`.

## Zašto ovako

- **Bez FastTracka:** on bi zaobišao redove kojima RADIUS ograničava brzinu.
- **MTU 1492:** PPPoE zaglavlje troši 8 bajtova od standardnih 1500.
- **Provjera izvorišne adrese:** korisnik može slati samo s adresa iz PPPoE mreže.
