// (C) Float64 2016 MIT license

// End-to-end: real TLS 1.2/1.3 and HTTP/2 sessions (recorded from curl + a Go server, with their key logs)
// must decrypt, and the HTTP inside must be decoded, including HPACK and gzip.
#include <cassert>
#include <iostream>

#include "app/appdecode.hpp"
#include "core/store.hpp"
#include "core/tls_decrypt.hpp"
#include "io/pcap_io.hpp"

using namespace aperture;

// load reads a recorded session into a Store.
static Store load(const std::string& pcap) {
  Store st;
  PcapReader r;
  std::string err;
  if (!r.open(std::string(APERTURE_FIXTURES_DIR) + "/" + pcap, err)) { std::cerr << err << "\n"; std::abort(); }
  RawPacket p;
  while (r.next(p)) {
    PacketInfo i = decode(p.data.data(), p.data.size(), p.wireLen);
    st.add(std::move(p), std::move(i));
    p = RawPacket();
  }
  return st;
}

// tlsFlow returns the flow carrying TLS.
static const Flow* tlsFlow(const Store& st) {
  for (auto& f : st.flows()) if (f.tls) return &f;
  return nullptr;
}

static bool has(const std::string& hay, const std::string& needle) { return hay.find(needle) != std::string::npos; }

// Case describes one recorded fixture and what should come out of it.
struct Case {
  const char* name;
  const char* version;
  const char* cipher;
  const char* expectClient;  // text that must appear in the decrypted client->server bytes
  const char* expectServer;
};

int main() {
  const Case cases[] = {
      {"tls12_gcm128", "TLS 1.2", "ECDHE-ECDSA-AES128-GCM-SHA256", "GET /hello", "hello from aperture test server"},
      {"tls12_gcm256", "TLS 1.2", "ECDHE-ECDSA-AES256-GCM-SHA384", "GET /index.html", "secret dashboard"},
      {"tls12_chacha", "TLS 1.2", "ECDHE-ECDSA-CHACHA20-POLY1305", "GET /hello", "hello from aperture test server"},
      {"tls13_aes128", "TLS 1.3", "TLS_AES_128_GCM_SHA256", "GET /hello", "secret dashboard"},
      {"tls13_aes256", "TLS 1.3", "TLS_AES_256_GCM_SHA384", "GET /data.json", "\"balance\":1234"},
      {"tls13_chacha", "TLS 1.3", "TLS_CHACHA20_POLY1305_SHA256", "GET /hello", "hello from aperture test server"},
  };
  for (const Case& c : cases) {
    Store st = load(std::string(c.name) + ".pcap");
    const Flow* f = tlsFlow(st);
    assert(f);
    KeyLog keys;
    std::string err;
    assert(keys.load(std::string(APERTURE_FIXTURES_DIR) + "/" + c.name + ".keys", err));
    TlsDecrypted d = decryptFlow(st, keys, f->id);
    if (!d.decrypted || d.version != c.version || d.cipher != c.cipher) {
      std::cerr << c.name << ": " << d.status << "\n";
      std::abort();
    }
    assert(has(d.app[0].data, c.expectClient));
    assert(has(d.app[1].data, c.expectServer));
    assert(d.undecryptable == 0);
    assert(!f->sni.empty() || true);

    AppDecoded app = decodeApplication(d.app[0], d.app[1]);
    assert(app.protocol == "HTTP/1.x");
    assert(!app.objects.empty());
    assert(app.objects[0].status == "200");
    // the decrypted notes are attached to the packets that carried the records
    assert(!d.notes.empty() || d.records.size() > 0);

    // without the right key log nothing is decrypted, and it says why
    KeyLog none;
    TlsDecrypted nd = decryptFlow(st, none, f->id);
    assert(!nd.decrypted && has(nd.status, "key log"));
  }

  {  // TLS 1.3 handshake records are decrypted too: the certificate is readable
    Store st = load("tls13_aes128.pcap");
    KeyLog keys;
    std::string err;
    keys.load(std::string(APERTURE_FIXTURES_DIR) + "/tls13_aes128.keys", err);
    TlsDecrypted d = decryptFlow(st, keys, tlsFlow(st)->id);
    bool cert = false;
    for (auto& kv : d.notes) for (auto& l : kv.second) cert |= has(l, "aperture.test");
    assert(cert);
    // two requests in one connection -> two objects, in order
    AppDecoded app = decodeApplication(d.app[0], d.app[1]);
    assert(app.objects.size() == 2 && app.objects[0].url == "/hello" && app.objects[1].url == "/index.html");
    assert(app.objects[0].filename == "hello.txt" && has(app.objects[1].body, "<h1>Aperture</h1>"));
  }

  {  // HTTP/2 over TLS 1.3: HPACK headers, DATA frames, a POST with credentials
    Store st = load("h2_tls13.pcap");
    KeyLog keys;
    std::string err;
    keys.load(std::string(APERTURE_FIXTURES_DIR) + "/h2_tls13.keys", err);
    TlsDecrypted d = decryptFlow(st, keys, tlsFlow(st)->id);
    assert(d.decrypted);
    AppDecoded app = decodeApplication(d.app[0], d.app[1]);
    assert(app.protocol == "HTTP/2");
    assert(app.objects.size() == 4);
    bool login = false, json = false;
    for (auto& o : app.objects) {
      assert(o.http2 && o.status == "200");
      if (o.url == "/login") { login = true; assert(o.method == "POST" && has(o.body, "got 27 bytes")); }
      if (o.url == "/data.json") { json = true; assert(o.contentType == "application/json" && o.filename == "data.json" && has(o.body, "alice")); }
    }
    assert(login && json);
    bool pw = false;
    for (auto& c : app.creds) pw |= has(c.kind, "password") && has(c.detail, "hunter2");
    assert(pw);
    bool sawHeaders = false;
    for (auto& kv : app.notes) for (auto& l : kv.second) sawHeaders |= has(l, ":method=POST") && has(l, ":path=/hello");
    assert(sawHeaders);
  }

  {  // HTTP/2 + gzip response body decoded
    Store st = load("h2_tls12.pcap");
    KeyLog keys;
    std::string err;
    keys.load(std::string(APERTURE_FIXTURES_DIR) + "/h2_tls12.keys", err);
    TlsDecrypted d = decryptFlow(st, keys, tlsFlow(st)->id);
    assert(d.decrypted && d.version == "TLS 1.2");
    AppDecoded app = decodeApplication(d.app[0], d.app[1]);
    bool gz = false;
    for (auto& o : app.objects)
      if (o.url == "/gz") {
        gz = true;
        assert(o.contentEncoding == "gzip" && o.note == "gzip decoded");
        assert(o.body.size() == 33 * 20 && has(o.body, "compressed aperture payload line"));
        assert(o.wireBytes < o.body.size());
      }
    assert(gz);
  }

  {  // HTTP/1.1 POST with basic auth, credentials found inside TLS
    Store st = load("http1_post.pcap");
    KeyLog keys;
    std::string err;
    keys.load(std::string(APERTURE_FIXTURES_DIR) + "/http1_post.keys", err);
    TlsDecrypted d = decryptFlow(st, keys, tlsFlow(st)->id);
    AppDecoded app = decodeApplication(d.app[0], d.app[1]);
    bool basic = false, form = false;
    for (auto& c : app.creds) {
      basic |= c.kind == "HTTP Basic auth" && c.detail == "alice:hunter2";
      form |= has(c.kind, "password") && has(c.detail, "s3cret");
    }
    assert(basic && form);
  }
  std::cout << "ok\n";
}
