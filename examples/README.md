# Aperture filter examples

* `filters.txt`: display filters, loaded by the **P** key (presets picker).
* `blocklist.txt` and `geoip.csv`: formats for `--blocklist` and `--geoip` (test data only; bring your own).
* `capture-filters.txt`: capture filters for `aperture -c`, written so they run inside the kernel.
* `sample.pcap`: a scripted 44-packet capture that exercises most of Aperture (DNS, TLS, HTTP with credentials,
  packet loss, IRC, FTP, ICMP, NTP, QUIC, IPv6...).
* `suspicious.pcap`: 226 packets that trigger every security finding: a port scan, a host sweep, a SYN flood, ARP
  spoofing, DNS tunneling, expired / expiring / not-yet-valid / self-signed certificates, legacy TLS, a rogue DHCP
  server, an ICMP redirect and a cleartext login. Try `aperture -r examples/suspicious.pcap` and press `F`.
  Both are regenerated with `build/mksample examples/sample.pcap examples/suspicious.pcap`.

Try them without root:

```
aperture -r examples/sample.pcap                              # browse in the UI
aperture -r examples/sample.pcap -f 'expert'                  # start with a filter applied
aperture -t -r examples/sample.pcap -f 'http and contains "password"'   # no UI, one line per packet
aperture -r examples/suspicious.pcap --findings               # no UI: print the security findings
aperture -r examples/suspicious.pcap --findings --blocklist examples/blocklist.txt \
       --geoip examples/geoip.csv --allow-countries US,GB    # ...plus your blocklist and a country allow-list
aperture -r examples/sample.pcap -f dns --export dns.csv      # no UI: export the matching packets (.csv .json .txt)
aperture -r examples/sample.pcap --objects files/             # no UI: save downloaded HTTP files
sudo aperture -i eth0 -c 'tcp and port 443'                   # live, filtered in the kernel
```

## File format

```
# comment
Name shown in the picker: filter expression
```

Point Aperture at your own file with `--presets FILE`, or put one at `~/.config/aperture/filters.txt`
(or set `$APERTURE_PRESETS`). Lines that don't parse are reported instead of silently skipped.

## Filter language

Keywords are case-insensitive. Combine terms with `and`, `or`, `not` (also `&&`, `||`, `!`) and parentheses.

| Term | Matches |
|---|---|
| `tcp` `udp` `icmp` `icmpv6` `arp` `ip` `ipv6` | transport/network protocol |
| `dns` `mdns` `http` `http2` `tls` `quic` `ssh` `irc` `dhcp` `ntp` `smb` `mqtt` `ftp` `pop3` `smtp` `imap` `telnet` `ssdp` `snmp` `ldap` `krb5` (`kerberos`) `stun` `sip` `rdp` `pgsql` `mysql` `redis` `lldp` `cdp` | application protocol Aperture recognised in the payload (not just the port) |
| `port 443`, `port 8000-8100`, `src port 80`, `dst port 53` (`sport`/`dport`) | TCP/UDP ports |
| `host 10.0.0.1`, `src host ...`, `dst host ...` | an address, or a hostname learned from DNS answers in the capture |
| `net 192.168.0.0/16`, `src net`, `dst net` | IPv4 network |
| `mac aa:bb:cc:dd:ee:ff`, `src mac`, `dst mac` | Ethernet address |
| `len > 1000`, `len <= 60`, `len = 74` | frame length on the wire (`= != < > <= >=`) |
| `ttl < 10` | IP TTL / hop limit |
| `flag syn`, `flag syn,ack` | TCP flags that must all be set (`syn ack fin rst psh urg`) |
| `contains "text"` | text anywhere in the payload, summary or analysis notes |
| `name example` (`domain`) | any TLS server name, DNS question, HTTP host or learned hostname containing the text |
| `flow 3` | packets of flow number 3 (see the flows view, **Tab**) |
| `expert`, `expert "retransmission"` | packets where Aperture spotted a TCP problem (optionally containing the text) |
| `country US`, `asn 15169` | location of either endpoint (needs `--geoip FILE`; see `geoip.csv`) |
| `marked` | packets you marked with **m** |
| `comment`, `comment "text"` | packets you annotated with **;** (optionally containing the text) |
| `true` | everything |

Problems the `expert` filter knows: `retransmission`, `duplicate ack`, `out-of-order`, `zero window`, `reset`, `syn retransmission`, `keep-alive`.

## Fields

Dissectors also produce named values that a display filter can test:

```
http.status >= 400              dns.qname contains "evil"        tls.sni == example.com
sip.method == invite            pgsql.query contains password    ldap.result == 49
snmp.community                  not tls.sni and tls
```

`dns.time`, `tcp.rtt` and `http.time` are response times in milliseconds, on the reply. `name text` (or `domain text`) is a
shortcut that searches TLS server names, DNS questions, HTTP hosts and learned hostnames at once.

A name alone asks whether the field is there. `=` and `!=` ignore case and compare numbers as numbers; `<` `>` `<=` `>=`
need numbers; `contains` searches the value. When a packet has a field more than once (several DNS answers), any one may
match, except for `!=`, which needs all of them to differ. `!=` does not match a packet without the field.

| Protocol | Fields |
|---|---|
| DNS | `dns.qname` `dns.qtype` `dns.rcode` `dns.answer` |
| HTTP | `http.method` `http.uri` `http.host` `http.status` `http.useragent` `http.server` `http.referer` `http.content_type` |
| TLS | `tls.sni` `tls.version` `tls.cipher` `tls.ja3` `tls.subject` `tls.issuer` |
| ICMP | `icmp.type` `icmp.orig_src` `icmp.orig_dst` `icmp.orig_dport` (the packet an error is about) |
| DHCP, MQTT, SMB, IRC, SSH | `dhcp.type` `dhcp.hostname` `mqtt.type` `mqtt.topic` `smb.command` `irc.command` `ssh.banner` |
| Text protocols | `ftp.line` `pop3.line` `imap.line` `smtp.line` `telnet.line` |
| SNMP | `snmp.version` `snmp.community` `snmp.pdu` `snmp.oid` |
| LDAP | `ldap.op` `ldap.dn` `ldap.result` |
| Kerberos | `kerberos.type` `kerberos.cname` `kerberos.sname` `kerberos.realm` `kerberos.error` |
| SIP | `sip.method` `sip.status` `sip.from` `sip.to` `sip.callid` `sip.useragent` |
| STUN | `stun.type` `stun.username` `stun.software` `stun.mapped` `stun.error` |
| RDP | `rdp.type` `rdp.user` `rdp.security` |
| Databases | `pgsql.user` `pgsql.database` `pgsql.query` `pgsql.error` `mysql.version` `mysql.user` `mysql.query` `mysql.error` `redis.command` `redis.key` `redis.error` |
| LLDP, CDP | `lldp.system` `lldp.port` `lldp.portdesc` `lldp.chassis` `lldp.description` `cdp.device` `cdp.port` `cdp.platform` `cdp.software` |

Fields are read from what was captured, so a field can't be found in encrypted traffic (apart from TLS handshake
facts), and in capture filters they run after the kernel, not in it.

## Capture filters (`-c`)

Capture filters accept the same language, and every term works. The terms in the table that need the packet
*contents* (application protocols, `contains`, `name`, hostnames, `expert`...) are checked right after capture.
These terms are compiled to a **kernel BPF program** so unwanted packets never reach Aperture:

`tcp udp icmp icmpv6 arp ip ipv6`, `port`, `host` (IPv4/IPv6 literals), `net`, `mac`, `len`, `ttl`, `flag`.

Aperture prints how much of your filter ran in the kernel (`2 of 3 terms run in the kernel`). The kernel
cannot see inside VLAN tags, IPv6 extension headers or IP fragments, so it passes those frames on and the filter is
applied again afterwards. Fragments are always kept, so that datagrams can be reassembled.
