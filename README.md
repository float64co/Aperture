# Photon

A terminal packet sniffer by Float64. C++17, ncurses. Linux first (tested in WSL2); Windows via Npcap is written but not yet built.

```
cmake -S . -B build && cmake --build build
sudo build/photon                         # pick an interface from a list, then browse live traffic
build/photon -r examples/sample.pcap      # no root needed: open a capture file
```

Capturing needs root or `CAP_NET_RAW`. To run without `sudo`: `cmake --build build --target setcap`.
On WSL2 you only see traffic on the WSL virtual network (`eth0`), not the Windows host's other adapters.

![Photon showing a live capture: colour-coded packet list, the View menu open, and the hex dump and analysis panels for the selected packet](screenshot.png)

## Building on Windows

```
build.bat            REM Release; or: build.bat Debug, build.bat clean
```

Needs CMake, Visual Studio 2019+ (C++ workload) and Git. The script fetches vcpkg and PDCurses itself, and writes a
self-contained `dist\photon.exe` plus `dist\examples`. Live capture needs [Npcap](https://npcap.com) and a console run as
Administrator; `photon.exe -r FILE` needs neither. The Windows build has not been run yet (it was written on Linux).

## Command line

| Option | |
|---|---|
| `-i NAME` | capture on this interface (omit to pick from a list) |
| `-r FILE` | read a pcap or pcapng file |
| `-c EXPR` | capture filter, pushed to a kernel BPF filter where possible |
| `-f EXPR` | initial display filter |
| `--presets FILE` | preset display filters for the **P** key |
| `-b MiB` | kernel buffer (default 64). Raise it if the status bar says DROPPED |
| `-t`, `-N COUNT`, `-s SECONDS` | no UI: print one line per packet; stop after COUNT packets / SECONDS |
| `--theme 0\|1\|2` | default / colorblind-safe / monochrome |
| `--no-mouse` | let the terminal handle mouse selection |

## Keys

Press `?` inside Photon for the full list. The essentials:

| Key | |
|---|---|
| `F10` or click the bar | menu bar: File, Capture, View, Packet, Filter, Help (every action also has a key); clicking the filter bar edits the filter |
| `j` `k` `PgUp` `PgDn` `g` `G` | move (`G` also follows new packets); mouse click/wheel/double-click work too |
| `/` | display filter, checked as you type; `Up`/`Down` = history |
| `P` | pick a preset filter (see `examples/filters.txt`) |
| `f` `n` `N` | find text in packets / next / previous |
| `Enter` | full-screen detail: layers, analysis, readable text, hex |
| `Tab` | flows (conversations): state, bytes, problems; `Enter` filters to a flow, `t` follows its stream |
| `t` | follow the TCP stream of the selected packet (client yellow, server cyan) |
| `s` | statistics: protocols, top hosts and ports, packets per second |
| `c` | cleartext credentials seen on the wire |
| `m` `M` | mark a packet / jump to the next marked one |
| `x` `X` | hide the selected packet's flow / show hidden flows |
| `w` `W` | save shown / marked packets as pcap |
| `r` `d` `h` `L` `T` | time format, host names, hex dump, colour legend, theme |
| `space` | pause (the capture keeps buffering) |

## What it understands

Ethernet (+VLAN), ARP, IPv4/IPv6, TCP, UDP, ICMP/ICMPv6, and in the payload: DNS/mDNS, HTTP, HTTP/2 (cleartext), TLS
(SNI, ALPN, versions, ciphers, JA3, certificate names), QUIC, SSH, IRC (with IRCv3 tags), DHCP, NTP, SMB, MQTT, FTP, POP3,
SMTP, IMAP, Telnet and SSDP. The Analysis panel explains each packet in plain language and lists the readable text in it.

Per flow it tracks TCP state and flags problems: retransmissions, duplicate ACKs, out-of-order or lost segments, zero
windows, resets, unanswered SYNs and keep-alives.

## Code map

| Path | |
|---|---|
| `src/parse` | packet decoding and protocol analysis (pure C++, no OS headers) |
| `src/filter`, `src/bpf` | the filter language, and its compiler to classic BPF |
| `src/core` | packet store: flows, TCP expert analysis, stats, names, credentials, stream reassembly |
| `src/io` | pcap / pcapng reader and pcap writer |
| `src/capture` | `CaptureSource` interface, Linux `AF_PACKET` (TPACKET_V3 ring), Windows Npcap |
| `src/session` | worker thread: capture, filter, decode, hand-off to the UI |
| `src/ui`, `src/main.cpp` | ncurses UI and command line |
| `tests`, `tools`, `fuzz` | unit tests, `mksample`, `bench`, libFuzzer harness |

Adding a platform means implementing `CaptureSource` (and `listInterfaces()`); nothing else changes.

## Testing

```
ctest --test-dir build                                   # unit tests, plus a mutation-fuzz smoke test
cmake -S . -B build-asan -DPHOTON_SANITIZE=ON && cmake --build build-asan && ctest --test-dir build-asan
cmake -S . -B build-fuzz -DPHOTON_FUZZ=ON -DCMAKE_CXX_COMPILER=clang++ && build-fuzz/fuzz_decode   # libFuzzer, needs clang
build/bench                                              # packets/second for decode and the store (use a Release build)
```

## Security note

Photon shows cleartext passwords and tokens it finds in traffic. Only capture networks you are authorised to monitor.
Reverse DNS lookups (`d` twice) send queries from this machine, so they are off by default.
