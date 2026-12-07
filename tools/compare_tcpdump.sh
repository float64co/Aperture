#!/bin/sh
# (C) Float64 2016 MIT license
#
# compare_tcpdump.sh [aperture-binary] [capture...]
#
# Runs a list of filter expressions through tcpdump and "aperture dump" and
# checks that both write exactly the same packets.
set -euf   # -f: filter expressions contain [ ] which must not be globbed
bin=${1:-build/aperture}
[ $# -gt 0 ] && shift
[ $# -gt 0 ] || set -- examples/sample.pcap
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0
for capture in "$@"; do
  for expr in '' tcp udp icmp arp ip6 'port 53' 'tcp port 80' 'not port 443' 'host 192.168.1.10' \
      'net 93.184.0.0/16' 'greater 100' 'less 70' 'src port 443 or dst port 80' 'tcp[tcpflags] & (tcp-syn|tcp-fin) != 0' \
      'udp[8:2] = 0x1111' 'ether broadcast' 'vlan' 'ip[8] < 65' 'portrange 40000-50000'; do
    tcpdump -r "$capture" -w - $expr 2>/dev/null | tcpdump -nn -tt -XX -r - >"$work/a" 2>/dev/null
    "$bin" dump -r "$capture" -w "$work/b.pcap" $expr 2>/dev/null
    tcpdump -nn -tt -XX -r "$work/b.pcap" >"$work/b" 2>/dev/null
    if ! cmp -s "$work/a" "$work/b"; then
      echo "DIFFERENT on $capture: '$expr'"
      fail=1
    fi
  done
  echo "$capture: compared"
done
exit $fail
