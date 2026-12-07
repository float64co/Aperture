#!/bin/sh
# (C) Float64 2016 MIT license
#
# fuzz_afl.sh [seconds] [workdir]
#
# Builds Aperture with AFL++ instrumentation and AddressSanitizer/UBSan, then
# fuzzes three targets side by side:
#
#   capture  a capture file through reading, reassembly, decoding, flows,
#            findings, TLS decryption, HTTP extraction and export
#   dump     a capture file through "aperture dump -v -X"
#   frame    single frames and filter expressions (fuzz/fuzz_decode.cpp)
#
# Crashes and hangs are left in <workdir>/out-*/default/. Exits 1 if any crashed.
set -eu
seconds=${1:-600}
root=$(cd "$(dirname "$0")/.." && pwd)
work=${2:-$root/build-afl}
cxx=${AFL_CXX:-afl-clang-fast++}
mkdir -p "$work"
work=$(cd "$work" && pwd)

AFL_USE_ASAN=1 AFL_USE_UBSAN=1 cmake -S "$root" -B "$work/build" -DCMAKE_CXX_COMPILER="$cxx" >/dev/null
AFL_USE_ASAN=1 AFL_USE_UBSAN=1 cmake --build "$work/build" -j"$(nproc)" --target aperture aperture_core
for target in decode capture; do
  AFL_USE_ASAN=1 AFL_USE_UBSAN=1 "$cxx" -std=c++17 -O2 -g -fsanitize=fuzzer -I"$root/src" "$root/fuzz/fuzz_$target.cpp" \
    "$work/build/libaperture_core.a" -pthread -o "$work/fuzz_$target"
done

mkdir -p "$work/seeds-capture" "$work/seeds-frame"
cp "$root"/examples/*.pcap* "$root"/tests/fixtures/*.pcap "$work/seeds-capture/"
cat "$root"/tests/fixtures/*.keys >"$work/keys"
printf 'tcp and port 443 or not (arp or contains "x")' >"$work/seeds-frame/filter"
python3 - "$root/examples/sample.pcap" "$work/seeds-frame" <<'PY'
import struct, sys
data = open(sys.argv[1], "rb").read()
at, n = 24, 0
while at + 16 <= len(data):
    size = struct.unpack_from("<I", data, at + 8)[0]
    open(f"{sys.argv[2]}/frame{n}", "wb").write(data[at + 16:at + 16 + size])
    at, n = at + 16 + size, n + 1
PY

# Trimming is off: crashes that happen while AFL shrinks an input are discarded.
export AFL_NO_UI=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_AUTORESUME=1 AFL_DISABLE_TRIM=1
export ASAN_OPTIONS=abort_on_error=1:symbolize=0:detect_leaks=0 UBSAN_OPTIONS=halt_on_error=1:abort_on_error=1
bin=$work/build/aperture
rm -rf "$work"/out-*
APERTURE_FUZZ_KEYS=$work/keys afl-fuzz -V "$seconds" -m none -t 5000 -i "$work/seeds-capture" -o "$work/out-capture" -- \
  "$work/fuzz_capture" >"$work/capture.log" 2>&1 &
afl-fuzz -V "$seconds" -m none -t 5000 -i "$work/seeds-capture" -o "$work/out-dump" -- \
  "$bin" dump -v -X -e -r @@ >"$work/dump.log" 2>&1 &
afl-fuzz -V "$seconds" -m none -i "$work/seeds-frame" -o "$work/out-frame" -- "$work/fuzz_decode" >"$work/frame.log" 2>&1 &
wait

status=0
for t in capture dump frame; do
  stats=$work/out-$t/default/fuzzer_stats
  if [ ! -f "$stats" ]; then echo "$t: did not run, see $work/$t.log"; status=1; continue; fi
  echo "$t: $(grep -E '^(execs_done|corpus_count|edges_found|saved_crashes|saved_hangs)' "$stats" | tr -s ' ' | tr '\n' ' ')"
  grep -qE '^saved_crashes *: 0$' "$stats" || status=1
done
exit $status
