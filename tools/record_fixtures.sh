#!/bin/sh
# (C) Float64 2016 MIT license

# Re-records tests/fixtures/*.pcap + *.keys from real curl + Go TLS sessions. Needs: go, curl, unshare.
#   cd tools/tlssrv && go mod init tlssrv && go build -o /tmp/tlssrv .   (once)
#   unshare -Urn tools/record_fixtures.sh build/aperture /tmp/tlssrv tests/fixtures
# Runs inside an unprivileged user+net namespace, so it needs no root and touches no real interface.
ip link set lo up
PH=$1; SRV=$2; OUT=$3
rm -f $OUT/*.pcap $OUT/*.keys

# record captures one curl session against the server and keeps its key log.
record() {  # name, server args, curl args...
  name=$1; shift; sargs=$1; shift
  $SRV $sargs -keylog $OUT/$name.keys -addr 127.0.0.1:8443 > /dev/null 2>&1 &
  SP=$!
  sleep 0.4
  $PH -t -i lo -w $OUT/$name.pcap -c 'tcp and port 8443' -s 3 > /dev/null 2>&1 &
  CP=$!
  sleep 0.5
  SSLKEYLOGFILE=$OUT/$name.client.keys curl -sk "$@" -o /dev/null
  sleep 0.5
  kill $SP 2>/dev/null; wait $CP 2>/dev/null; wait $SP 2>/dev/null
  # prefer the client's key log (curl writes exactly what it negotiated); fall back to the server's
  if [ -s $OUT/$name.client.keys ]; then mv $OUT/$name.client.keys $OUT/$name.keys; fi
  rm -f $OUT/$name.client.keys
}
U=https://127.0.0.1:8443
record tls12_gcm128   "" --tlsv1.2 --tls-max 1.2 --http1.1 --ciphers ECDHE-ECDSA-AES128-GCM-SHA256 "$U/hello" "$U/data.json"
record tls12_gcm256   "" --tlsv1.2 --tls-max 1.2 --http1.1 --ciphers ECDHE-ECDSA-AES256-GCM-SHA384 "$U/index.html"
record tls12_chacha   "" --tlsv1.2 --tls-max 1.2 --http1.1 --ciphers ECDHE-ECDSA-CHACHA20-POLY1305 "$U/hello"
record tls13_aes128   "" --tlsv1.3 --http1.1 --tls13-ciphers TLS_AES_128_GCM_SHA256 "$U/hello" "$U/index.html"
record tls13_aes256   "" --tlsv1.3 --http1.1 --tls13-ciphers TLS_AES_256_GCM_SHA384 "$U/data.json"
record tls13_chacha   "" --tlsv1.3 --http1.1 --tls13-ciphers TLS_CHACHA20_POLY1305_SHA256 "$U/hello"
record h2_tls13       "" --http2 --tlsv1.3 "$U/hello" "$U/index.html" "$U/data.json" -d 'user=alice&password=hunter2' "$U/login"
record h2_tls12       "" --http2 --tlsv1.2 --tls-max 1.2 "$U/hello" "$U/gz"
record http1_post     "" --http1.1 --tlsv1.3 -H 'Authorization: Basic YWxpY2U6aHVudGVyMg==' -d 'user=bob&password=s3cret' "$U/login"
record tls13_cookies "" --http1.1 --tlsv1.3 "$U/cookie" "$U/hello?token=SECRET123"
record h2_cookies     "" --http2 --tlsv1.3 "$U/cookie"
ls -la $OUT
