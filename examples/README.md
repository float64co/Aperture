# Photon filter examples

* `filters.txt`: display filters, loaded by the **P** key (presets picker).
* `capture-filters.txt`: capture filters for `photon -c`, written so they run inside the kernel.
* `sample.pcap`: a scripted 44-packet capture that exercises most of Photon (DNS, TLS, HTTP with credentials,
  packet loss, IRC, FTP, ICMP, NTP, QUIC, IPv6...).
* `suspicious.pcap`: 226 packets that trigger every security finding: a port scan, a host sweep, a SYN flood, ARP
  spoofing, DNS tunneling, expired / expiring / not-yet-valid / self-signed certificates, legacy TLS, a rogue DHCP
  server, an ICMP redirect and a cleartext login. Try `photon -r examples/suspicious.pcap` and press `F`.
  Both are regenerated with `build/mksample examples/sample.pcap examples/suspicious.pcap`.

Try them without root:

```
photon -r examples/sample.pcap                              # browse in the UI
photon -r examples/sample.pcap -f 'expert'                  # start with a filter applied
photon -t -r examples/sample.pcap -f 'http and contains "password"'   # no UI, one line per packet
photon -r examples/suspicious.pcap --findings               # no UI: print the security findings
photon -r examples/sample.pcap -f dns --export dns.csv      # no UI: export the matching packets (.csv .json .txt)
photon -r examples/sample.pcap --objects files/             # no UI: save downloaded HTTP files
sudo photon -i eth0 -c 'tcp and port 443'                   # live, filtered in the kernel
```

## File format

```
# comment
Name shown in the picker: filter expression
```

Point Photon at your own file with `--presets FILE`, or put one at `~/.config/photon/filters.txt`
(or set `$PHOTON_PRESETS`). Lines that don't parse are reported instead of silently skipped.

## Filter language

Keywords are case-insensitive. Combine terms with `and`, `or`, `not` (also `&&`, `||`, `!`) and parentheses.

| Term | Matches |
|---|---|
| `tcp` `udp` `icmp` `icmpv6` `arp` `ip` `ipv6` | transport/network protocol |
| `dns` `mdns` `http` `http2` `tls` `quic` `ssh` `irc` `dhcp` `ntp` `smb` `mqtt` `ftp` `pop3` `smtp` `imap` `telnet` `ssdp` | application protocol Photon recognised in the payload (not just the port) |
| `port 443`, `port 8000-8100`, `src port 80`, `dst port 53` (`sport`/`dport`) | TCP/UDP ports |
| `host 10.0.0.1`, `src host ...`, `dst host ...` | an address, or a hostname learned from DNS answers in the capture |
| `net 192.168.0.0/16`, `src net`, `dst net` | IPv4 network |
| `mac aa:bb:cc:dd:ee:ff`, `src mac`, `dst mac` | Ethernet address |
| `len > 1000`, `len <= 60`, `len = 74` | frame length on the wire (`= != < > <= >=`) |
| `ttl < 10` | IP TTL / hop limit |
| `flag syn`, `flag syn,ack` | TCP flags that must all be set (`syn ack fin rst psh urg`) |
| `contains "text"` | text anywhere in the payload, summary or analysis notes |
| `name example.com` | TLS SNI or a learned hostname (matches subdomains too) |
| `flow 3` | packets of flow number 3 (see the flows view, **Tab**) |
| `expert`, `expert "retransmission"` | packets where Photon spotted a TCP problem (optionally containing the text) |
| `marked` | packets you marked with **m** |
| `comment`, `comment "text"` | packets you annotated with **;** (optionally containing the text) |
| `true` | everything |

Problems the `expert` filter knows: `retransmission`, `duplicate ack`, `out-of-order`, `zero window`, `reset`, `syn retransmission`, `keep-alive`.

## Capture filters (`-c`)

Capture filters accept the same language, and every term works. The terms in the table that need the packet
*contents* (application protocols, `contains`, `name`, hostnames, `expert`...) are checked right after capture.
These terms are compiled to a **kernel BPF program** so unwanted packets never reach Photon:

`tcp udp icmp icmpv6 arp ip ipv6`, `port`, `host` (IPv4/IPv6 literals), `net`, `mac`, `len`, `ttl`, `flag`.

Photon prints how much of your filter ran in the kernel (`2 of 3 terms run in the kernel`). Kernel filters
see frames as they are on the wire, so VLAN-tagged traffic is not matched by IP terms.
