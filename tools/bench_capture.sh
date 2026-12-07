#!/bin/sh
# (C) Float64 2016 MIT license
#
# bench_capture.sh [aperture-binary] [packets] [senders]
#
# Floods the loopback interface of a private network namespace and counts how
# many packets tcpdump and "aperture dump" each keep, writing to a file and
# printing. No root needed.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
bin=$(realpath "${1:-build/aperture}")
packets=${2:-300000}
senders=${3:-4}
if [ -z "${IN_NAMESPACE:-}" ]; then
  exec unshare -Urn env IN_NAMESPACE=1 sh "$here/bench_capture.sh" "$bin" "$packets" "$senders"
fi
ip link set lo up
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

run() {  # run NAME command...
  name=$1
  shift
  "$@" >"$work/out" 2>"$work/err" &
  pid=$!
  sleep 1
  pids=
  i=0
  while [ $i -lt "$senders" ]; do
    python3 -c 'import socket,sys
s=socket.socket(2,2)
b=bytes(64)
for _ in range(int(sys.argv[1])): s.sendto(b,("127.0.0.1",9999))' $((packets / senders)) &
    pids="$pids $!"
    i=$((i + 1))
  done
  start=$(date +%s.%N)
  for p in $pids; do wait "$p"; done
  took=$(echo "$(date +%s.%N) - $start" | bc)
  sleep 2
  kill -INT $pid
  wait $pid || true
  got=$(sed -n 's/^\([0-9]*\) packets captured.*/\1/p' "$work/err")
  dropped=$(sed -n 's/^\([0-9]*\) packets dropped by kernel.*/\1/p' "$work/err")
  printf '%-22s sent %d in %.1fs  captured %-8s dropped %s\n' "$name" "$packets" "$took" "${got:-?}" "${dropped:-?}"
}

python3 -c 'import socket,time
s=socket.socket(2,2); s.bind(("127.0.0.1",9999)); time.sleep(3600)' &
sink=$!
for round in 1 2; do
  echo "round $round"
  run "tcpdump -w"       tcpdump -Z root -i lo -nn -B 65536 -w "$work/a.pcap" udp port 9999
  run "aperture dump -w" "$bin" dump -i lo -nn -B 65536 -w "$work/b.pcap" udp port 9999
  run "tcpdump print"    tcpdump -Z root -i lo -nn -B 65536 udp port 9999
  run "aperture print"   "$bin" dump -i lo -nn -B 65536 udp port 9999
done
kill $sink
