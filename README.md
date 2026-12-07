# Aperture

**A fast terminal packet sniffer with a clickable ncurses UI.** Live Linux capture, pcap/pcapng files, kernel BPF filters, flows, TCP stream follow, and cleartext-credential spotting. By Float64.

C++17. Runs on Linux (developed in WSL2) and Windows (Npcap + PDCurses).

```
cmake -S . -B build && cmake --build build
sudo build/aperture                         # pick an interface from a list, then browse live traffic
build/aperture -r examples/sample.pcap      # no root needed: open a capture file
```

Capturing needs root or `CAP_NET_RAW`. To run without `sudo`: `cmake --build build --target setcap`.

Once the capture is open, Aperture gives that access up before it reads a packet. Under `sudo` it switches back to your
own user, so recordings and exports belong to you and can only be written where you can write.
On WSL2 you only see traffic on the WSL virtual network (`eth0`), not the Windows host's other adapters.

![Aperture showing a live capture: colour-coded packet list, the View menu open, and the hex dump and analysis panels for the selected packet](screenshot.png)

## Installing for all users

Linux:

```
./install.sh              # build as you, then install into /usr/local (asks for sudo)
./install.sh uninstall
```

Everyone can run `aperture` to read capture files. Live capture without sudo is limited to the `aperture` group, because
those users can see all of the machine's traffic. Add someone with `sudo usermod -aG aperture NAME`, then have them log in again.

Windows, from an Administrator console:

```
build.bat install         REM into %ProgramFiles%\Aperture, added to the system PATH
build.bat uninstall
```

## Building on Windows

```
build.bat            REM Release; or: build.bat Debug, build.bat clean
```

Needs CMake, Visual Studio 2019+ (C++ workload) and Git. The script fetches vcpkg and PDCurses itself, and writes a
self-contained `dist\aperture.exe` plus `dist\examples`. Live capture needs [Npcap](https://npcap.com) and a console run as
Administrator; `aperture.exe -r FILE` needs neither. Privileges are not dropped on Windows.

On macOS, build with CMake as on Linux and capture with `sudo`. Name an interface with `-i`; there is no "all interfaces".

Building the filter syntax of `aperture dump` needs libpcap's headers (`libpcap-dev`) on Linux.

Packages: `cd build && cpack` makes a `.tar.gz` and `.deb` (a `.zip` on Windows). Pushing a `v*` tag builds them for all
three systems and attaches them to a draft release. The `.deb` does not grant capture rights; use `sudo`.

## Command line

| Option | |
|---|---|
| `-i NAME` | capture on this interface (omit to pick from a list) |
| `-r FILE` | read a pcap or pcapng file |
| `-c EXPR` | capture filter, pushed to a kernel BPF filter where possible |
| `-f EXPR` | initial display filter |
| `--presets FILE` | preset display filters for the **P** key |
| `-b MiB` | kernel buffer (default 64). Raise it if the status bar says DROPPED |
| `-w FILE` | write the capture to disk while running (`.pcapng` keeps comments). With `-C MB` / `-G SECONDS` it rotates files, and `-W COUNT` keeps only the newest COUNT (a ring) |
| `--keylog FILE` | TLS key log (`SSLKEYLOGFILE` format) used to decrypt HTTPS; defaults to `$SSLKEYLOGFILE` |
| `-t`, `-N COUNT`, `-s SECONDS` | no UI: print one line per packet; stop after COUNT packets / SECONDS |
| `--findings` | no UI: print the security findings when done |
| `--summary`, `--fields A,B`, `--count FIELD` | no UI: the summary, chosen fields per packet, or value counts |
| `--remote USER@HOST`, `--remote-filter`, `--remote-sudo`, `--no-summary` | see above |
| `--blocklist FILE` | addresses, networks, domains and `ja3:` fingerprints to alert on (repeatable) |
| `--geoip FILE`, `--allow-countries US,GB` | location lookups from a CSV you supply; flag public addresses in any other country |
| `--export FILE` | no UI: write the (filtered) packets to FILE as `.csv`, `.json` or text |
| `--objects DIR` | no UI: save the HTTP files that were downloaded into DIR (decrypts when `--keylog` is given) |
| `--theme 0\|1\|2` | default / colorblind-safe / monochrome |
| `--no-mouse` | let the terminal handle mouse selection |

## What's wrong in this capture?

Opening a file shows a summary: security findings, failed DNS lookups, connections nobody answered or that were reset,
HTTP errors, TLS alerts, response times, the busiest hosts and the domains contacted. `Enter` on a line shows the packets
behind it. Press `i` to open it again, or at any time during a live capture.

```
aperture -r capture.pcap                     # opens on the summary (--no-summary to skip)
aperture -r capture.pcap --summary           # the same, printed
```

Replies carry how long they took, which you can filter on: `dns.time > 200`, `tcp.rtt > 100`, `http.time > 1000`
(milliseconds). Timing needs both the request and the reply in the capture.

## Pulling out values

```
aperture -r capture.pcap --fields ip.src,dns.qname,dns.time     # one tab-separated line per packet
aperture -r capture.pcap --count http.status                    # how often each value appears
aperture -r capture.pcap -f 'name example' --count tls.sni
```

Any filter field works (`examples/README.md`), plus `frame.number`, `frame.time`, `frame.len`, `ip.src`, `ip.dst`,
`port.src`, `port.dst`, `proto` and `info`. A packet with none of the protocol fields asked for is left out. The output
includes whatever the traffic contained, so treat it with the same care as the capture.

## Capturing on another machine

```
aperture --remote user@server -i eth0 --remote-sudo
aperture --remote user@server --remote-filter 'port 443' -w from-server.pcap
```

`tcpdump` runs on the other machine over `ssh` and everything else happens here. It needs key-based login (there is no
password prompt) and tcpdump permission there: root, capabilities, or password-less `sudo` with `--remote-sudo`. The
default `--remote-filter` is `not port 22`, so your own session isn't captured; keep that exclusion if you change it and
ssh uses the same interface. Not available on Windows.

## tcpdump mode

`aperture dump` takes tcpdump's options and filter syntax. A link to the binary named `tcpdump` behaves the same way.

```
sudo aperture dump -i eth0 -nn 'tcp port 443'
aperture dump -r capture.pcap -X 'udp port 53'
sudo aperture dump -i eth0 -w out.pcap -C 100 -W 5
```

Supported: `-i -r -w -c -s -B -C -G -W -F -D -A -x -X -e -q -v -S -t -tt -ttt -n -p -l -U --print`. Filters are compiled by
libpcap itself (Npcap on Windows), so they select the same packets tcpdump does.

How it differs from tcpdump:

* Output lines are close to tcpdump's but not identical, above all for DNS and other application protocols, which are only
  named with `-v`. Scripts that parse tcpdump's text may need changes.
* Addresses and ports are never resolved to names.
* Rotated files are named by Aperture's scheme, and `-G` takes no time format in the file name.
* Other tcpdump options are rejected.
* In a loopback flood (`tools/bench_capture.sh`) it kept up with tcpdump when writing with `-w`, and kept more packets when
  printing. Plain lines come from a small header parser (`src/dump/headers.cpp`); `-v` uses the full decoder and is much
  slower, so use `-w` on a busy link.

## Keys

Press `?` inside Aperture for the full list. The essentials:

| Key | |
|---|---|
| `F10` or click the bar | menu bar: File, Capture, View, Packet, Filter, Help (every action also has a key); clicking the filter bar edits the filter |
| `j` `k` `PgUp` `PgDn` `g` `G` | move (`G` also follows new packets); mouse click/wheel/double-click work too |
| `/` | display filter, checked as you type; `Tab` completes field names, `Up`/`Down` = history |
| `Esc` `Backspace` | go back one step: undo the last filter, or return to the summary you came from. (While typing, `Backspace` deletes, and closes an empty line) |
| `i` | summary: what is wrong in this capture |
| `v` | filter on a value from the selected packet, adding to the current filter or replacing it |
| `P` | pick a preset filter (see `examples/filters.txt`) |
| `f` `n` `N` | find text in packets / next / previous |
| `Enter` | full-screen detail: layers, analysis, readable text, hex |
| `Tab` | flows (conversations): state, bytes, problems; `Enter` filters to a flow, `t` follows its stream |
| `t` | follow the TCP stream of the selected packet (client yellow, server cyan); `t` again returns |
| `s` | statistics: protocols, top hosts and ports, packets per second |
| `F` | security findings: scans, floods, ARP spoofing, DNS tunneling, bad certificates... `Enter` jumps to the packet |
| `E` | HTTP objects: every file downloaded in the capture; save one or all into a directory |
| `K` | load a TLS key log, then HTTPS and HTTP/2 are decrypted and shown inline |
| `e` | export the shown packets as CSV / JSON / text |
| `;` | add a comment to a packet (kept when you save as `.pcapng`, searchable with the `comment` filter) |
| `R` | start / stop recording new packets to a file |
| `c` | cleartext credentials seen on the wire |
| `m` `M` | mark a packet (its row turns yellow, magenta while selected) / jump to the next marked one |
| `x` `X` | hide the selected packet's flow / show hidden flows |
| `w` `W` | save shown / marked packets as pcap |
| `r` `d` `h` `L` `T` | time format, host names, hex dump, colour legend, theme |
| `space` | pause (the capture keeps buffering) |

## Decrypting HTTPS

Aperture reads TLS 1.2 and 1.3 (AES-128/256-GCM and ChaCha20-Poly1305) when it has the session keys. Browsers and `curl`
write them to a file if you ask:

```
SSLKEYLOGFILE=$HOME/tls-keys.log firefox          # or chromium, or curl, or most apps built on NSS/OpenSSL/Go
sudo aperture -i eth0 --keylog $HOME/tls-keys.log   # or press K inside Aperture
```

Decrypted flows show what was inside right in the Analysis panel (HTTP requests and responses, HTTP/2 headers
decoded from HPACK, handshake messages, certificates), `t` follows the decrypted stream, `E` lists downloaded files
(gzip and deflate are unpacked), and credentials found inside TLS are added to the `c` list. The key log is re-read as
it grows. Not supported: CBC cipher suites, 0-RTT early data, and QUIC/HTTP/3 payloads (the QUIC *Initial* is
readable by anyone, so the server name is shown, but the data after it needs keys Aperture can't derive).

## Security findings

Passive heuristics over what was captured (press `F`, or `aperture -r FILE --findings`). They are hints to check, not proof,
and each has a plain-English explanation and a packet to jump to. They fall into groups:

* **Attacks on the network:** port scans, host sweeps, SYN floods, ARP spoofing, ARP scans and storms, IPv6 rogue routers and
  neighbor spoofing, rogue DHCP servers, ICMP redirects, duplicate IP addresses, impossible (spoofed) source addresses.
* **Hosts misbehaving:** wide fan-out to many destinations, many unanswered or refused connections, many resets, heavy
  retransmission, mixed TTLs behind one address, failed-login bursts (FTP, POP3, IMAP, SMTP, HTTP 401), SSH brute force.
* **Covert channels and exfiltration:** DNS tunneling, unusually large DNS traffic, NXDOMAIN storms, DNS rebinding, ICMP
  tunnels, regular-interval beaconing to an external address, large one-way uploads.
* **Weak or wrong encryption:** expired / expiring / not-yet-valid / self-signed / over-long certificates, a certificate that
  doesn't match the name asked for, legacy TLS, weak ciphers, legacy-only clients, TLS without SNI, protocols running on
  the wrong port (SSH, HTTP or IRC on 443, ...).
* **Cleartext:** credentials, Telnet / FTP / POP3 / IMAP / SMTP / IRC in use, login pages and password forms and session
  cookies over plain HTTP.
* **Inside decrypted TLS** (with a key log): cookies without `Secure` or `HttpOnly`, secrets placed in URLs.
* **Your own data:** blocklisted addresses, domains and JA3 fingerprints, and traffic with countries outside your
  allow-list. Aperture ships no threat or location data; the files are yours (`examples/blocklist.txt`, `examples/geoip.csv`).
* **Context (info):** flows that wake after long silence, connections open for hours.

`examples/suspicious.pcap` triggers all of them (except the data-driven ones; add `--blocklist` / `--geoip`).

## What it understands

Ethernet (+VLAN/QinQ), Linux cooked (SLL, SLL2), raw IP and loopback captures (converted to Ethernet), IP fragment
reassembly, IPv6 extension headers, ARP, IPv4/IPv6, TCP, UDP, ICMP/ICMPv6, and in the payload: DNS/mDNS, HTTP, HTTP/2 (cleartext), TLS
(SNI, ALPN, versions, ciphers, JA3, certificate names), QUIC, SSH, IRC (with IRCv3 tags), DHCP, NTP, SMB, MQTT, FTP, POP3,
SMTP, IMAP, Telnet, SSDP, SNMP, LDAP, Kerberos, SIP, STUN, RDP, PostgreSQL, MySQL, Redis, LLDP and CDP. Many of them
produce fields you can filter on, such as `http.status >= 400` (`examples/README.md`). A message split across TCP segments
is joined and shown on the packet that completes it, if the segments arrive in order and it is under 64 KiB. The Analysis panel explains each packet in plain language and lists the readable text in it.

Also: QUIC (the Initial packet is decrypted, so the server name shows even for HTTP/3), and every HTTP/1.1 and HTTP/2 object
across flows (`E`).

Per flow it tracks TCP state and flags problems: retransmissions, duplicate ACKs, out-of-order or lost segments, zero
windows, resets, unanswered SYNs and keep-alives.

## Code map

| Path | |
|---|---|
| `src/parse` | packet decoding and protocol analysis (pure C++, no OS headers) |
| `src/dissect` | one file per protocol, the table that picks one, and TCP message reassembly |
| `src/filter`, `src/bpf` | the filter language, and its compiler to classic BPF |
| `src/core` | packet store: flows, TCP expert analysis, stats, names, credentials, security findings, stream reassembly, TLS decryption, export |
| `src/app` | application decoders: HTTP/1.x, HTTP/2 + HPACK, gzip/deflate, QUIC Initial |
| `src/crypto` | SHA-2, HMAC/HKDF, AES-GCM, ChaCha20-Poly1305 (no dependencies; for decrypting captures, not protecting secrets) |
| `src/io` | pcap / pcapng reader and writers, rotating recorder |
| `src/capture` | `CaptureSource` interface, Linux `AF_PACKET` (TPACKET_V3 ring), Windows Npcap |
| `src/dump` | the tcpdump-compatible mode |
| `src/session` | worker thread: capture, filter, decode, hand-off to the UI |
| `src/ui`, `src/main.cpp` | ncurses UI and command line |
| `tests`, `tools`, `fuzz` | unit tests, real TLS/HTTP2 fixtures (`tests/fixtures`), `mksample`, `bench`, the Go test server, libFuzzer harness |

Adding a platform means implementing `CaptureSource` (and `listInterfaces()`); nothing else changes.

## Testing

```
ctest --test-dir build                                   # unit tests, plus a mutation-fuzz smoke test
cmake -S . -B build-asan -DAPERTURE_SANITIZE=ON && cmake --build build-asan && ctest --test-dir build-asan
cmake -S . -B build-fuzz -DAPERTURE_FUZZ=ON -DCMAKE_CXX_COMPILER=clang++ && build-fuzz/fuzz_decode   # libFuzzer, needs clang
build/bench                                              # packets/second for decode and the store (use a Release build)
sh tools/fuzz_afl.sh 600                                 # AFL++ with sanitizers, three targets (needs afl++ and clang)
sh tools/compare_tcpdump.sh                              # same packets selected as tcpdump?
sh tools/bench_capture.sh                                # capture drops compared with tcpdump
```

## Security note

Aperture shows cleartext passwords and tokens it finds in traffic. Only capture networks you are authorised to monitor.
Reverse DNS lookups (`d` twice) send queries from this machine, so they are off by default.
