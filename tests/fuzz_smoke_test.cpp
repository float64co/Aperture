// (C) Float64 2016 MIT license

// Deterministic mutation fuzzing: the decoders, filter compiler/evaluator, BPF compiler, pcap reader and
// packet store all take untrusted bytes or text, so none of them may crash or hang on garbage.
// Run it under -DAPERTURE_SANITIZE=ON to also catch out-of-bounds reads and undefined behaviour.
#include <cstdio>
#include <fstream>
#include <iostream>
#include <random>

#include "app/appdecode.hpp"
#include "app/hpack.hpp"
#include "app/inflate.hpp"
#include "app/quic_initial.hpp"
#include "bpf/bpf.hpp"
#include "core/intel.hpp"
#include "core/tls_decrypt.hpp"
#include "core/store.hpp"
#include "core/stream.hpp"
#include "io/pcap_io.hpp"
#include "quic_builder.hpp"
#include "sample_traffic.hpp"

using namespace aperture;

// A fixed seed makes any failure reproducible.
static std::mt19937_64 rng(0xF10A7064ull);
static unsigned rnd(unsigned n) { return n ? static_cast<unsigned>(rng() % n) : 0; }

// mutate damages an input, sometimes splicing in parts of other inputs.
static pb::Bytes mutate(const pb::Bytes& base, const std::vector<pb::Bytes>& pool) {
  pb::Bytes b = base;
  switch (rnd(7)) {
    case 0: for (unsigned k = 0, n = 1 + rnd(8); k < n && !b.empty(); ++k) b[rnd(static_cast<unsigned>(b.size()))] = static_cast<std::uint8_t>(rng()); break;
    case 1: b.resize(rnd(static_cast<unsigned>(b.size()) + 1)); break;                       // truncate anywhere
    case 2: for (unsigned k = 0, n = rnd(64); k < n; ++k) b.push_back(static_cast<std::uint8_t>(rng())); break;
    case 3: if (!b.empty()) { unsigned a = rnd(static_cast<unsigned>(b.size())); unsigned n = rnd(16); for (unsigned k = a; k < a + n && k < b.size(); ++k) b[k] = rnd(2) ? 0xff : 0x00; } break;
    case 4: { const pb::Bytes& o = pool[rnd(static_cast<unsigned>(pool.size()))]; unsigned cut = rnd(static_cast<unsigned>(std::min(b.size(), o.size()) + 1)); b.resize(cut); b.insert(b.end(), o.begin() + cut, o.end()); break; }
    case 5: b.assign(rnd(200), 0); for (auto& x : b) x = static_cast<std::uint8_t>(rng()); break;  // pure noise
    default: for (unsigned k = 0; k < 3 && b.size() > 20; ++k) b[14 + rnd(static_cast<unsigned>(b.size()) - 14)] ^= static_cast<std::uint8_t>(1u << rnd(8)); break;
  }
  return b;
}

int main() {
  std::vector<pb::Bytes> pool;
  for (auto& f : sample::traffic()) pool.push_back(f.data);

  std::vector<std::shared_ptr<Filter>> filters;
  for (const char* file : {"filters.txt", "capture-filters.txt"}) {
    std::vector<std::string> errs;
    for (auto& p : loadPresets(std::string(APERTURE_EXAMPLES_DIR) + "/" + file, errs)) {
      std::string e;
      filters.push_back(Filter::compile(p.expr, e));
    }
  }

  // ---- 1. packet decoding + filters + store on mutated frames ----
  Store store(5000);
  std::size_t decoded = 0, matched = 0;
  for (int iter = 0; iter < 150000; ++iter) {
    pb::Bytes f = mutate(pool[rnd(static_cast<unsigned>(pool.size()))], pool);
    PacketInfo info = decode(f.data(), f.size(), rnd(4) ? 0 : static_cast<std::size_t>(rng() % 100000));
    ++decoded;
    FilterTarget t;
    t.info = &info; t.data = f.data(); t.len = f.size(); t.wireLen = static_cast<std::uint32_t>(f.size());
    t.nameOf = [](const std::string&) { return std::string("x.example"); };
    for (int k = 0; k < 3; ++k) matched += filters[rnd(static_cast<unsigned>(filters.size()))]->matches(t);
    if (iter % 5 == 0) {
      RawPacket r;
      r.data = f;
      r.wireLen = static_cast<std::uint32_t>(f.size());
      r.ts = std::chrono::system_clock::time_point{} + std::chrono::milliseconds(iter);
      store.add(std::move(r), std::move(info));
    }
    if (iter % 20000 == 0) for (auto& fl : store.flows()) { (void)followStream(store, fl.id); if (fl.id > 50) break; }
    if (iter % 30000 == 0) { std::string e; store.setFilter("tcp and port 443 or dns", e); store.findText("http", -1, 1); }
  }

  // ---- 2. the filter compiler on random token soup and random bytes ----
  static const char* vocab[] = {"tcp", "udp", "and", "or", "not", "(", ")", "port", "host", "src", "dst", "net", "10.0.0.0/8", "443", "80-90",
                                "len", ">", "<=", "!=", "100", "flag", "syn,ack", "contains", "\"x y\"", "mac", "aa:bb:cc:dd:ee:ff", "::1",
                                "fe80::1", "expert", "flow", "7", "!", "&&", "||", "name", "example.com", "ttl", "marked", "dns", "-", "/", "\"", "=", "=="};
  std::size_t compiled = 0;
  for (int iter = 0; iter < 60000; ++iter) {
    std::string expr;
    if (rnd(5) == 0) { for (unsigned k = 0, n = rnd(40); k < n; ++k) expr += static_cast<char>(rnd(95) + 32); }
    else for (unsigned k = 0, n = 1 + rnd(14); k < n; ++k) { expr += vocab[rnd(sizeof vocab / sizeof *vocab)]; expr += rnd(6) ? " " : ""; }
    std::string err;
    auto f = Filter::compile(expr, err);
    if (!f) continue;
    ++compiled;
    BpfProgram prog;
    compileBpf(*f, prog, err);
    FilterTarget t;
    const pb::Bytes& fr = pool[rnd(static_cast<unsigned>(pool.size()))];
    PacketInfo info = decode(fr.data(), fr.size());
    t.info = &info; t.data = fr.data(); t.len = fr.size();
    f->matches(t);
  }

  // ---- 3. the pcap/pcapng reader on corrupted files ----
  const std::string path = std::string(APERTURE_TMP_DIR) + "/fuzz.pcap";
  {
    PcapWriter w;
    std::string e;
    w.open(path, e);
    for (auto& p : pool) { RawPacket r; r.data = p; r.wireLen = static_cast<std::uint32_t>(p.size()); w.write(r); }
  }
  std::ifstream in(path, std::ios::binary);
  std::string good((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  std::size_t pkts = 0;
  for (int iter = 0; iter < 3000; ++iter) {
    std::string bad = good;
    switch (rnd(4)) {
      case 0: for (unsigned k = 0, n = 1 + rnd(12); k < n; ++k) bad[rnd(static_cast<unsigned>(bad.size()))] = static_cast<char>(rng()); break;
      case 1: bad.resize(rnd(static_cast<unsigned>(bad.size()))); break;
      case 2: bad = std::string("\x0a\x0d\x0d\x0a", 4) + bad.substr(4); break;  // pretend to be pcapng
      default: for (unsigned k = 0; k < 4; ++k) bad[24 + rnd(60)] = static_cast<char>(rng()); break;  // damage the first record
    }
    std::ofstream(path, std::ios::binary | std::ios::trunc).write(bad.data(), static_cast<std::streamsize>(bad.size()));
    PcapReader r;
    std::string e;
    if (!r.open(path, e)) continue;
    RawPacket p;
    for (int k = 0; k < 100000 && r.next(p); ++k) ++pkts;
  }

  // ---- 4. application decoders (HTTP/1, HTTP/2, HPACK, gzip) and QUIC on corrupted streams ----
  auto mutateStr = [&](std::string s) {
    switch (rnd(5)) {
      case 0: for (unsigned k = 0, n = 1 + rnd(10); k < n && !s.empty(); ++k) s[rnd(static_cast<unsigned>(s.size()))] = static_cast<char>(rng()); break;
      case 1: s.resize(rnd(static_cast<unsigned>(s.size()) + 1)); break;
      case 2: for (unsigned k = 0, n = rnd(80); k < n; ++k) s.push_back(static_cast<char>(rng())); break;
      case 3: if (s.size() > 4) { unsigned a = rnd(static_cast<unsigned>(s.size() - 4)); for (unsigned k = 0; k < 4; ++k) s[a + k] = static_cast<char>(0xff); } break;
      default: s.assign(rnd(300), 0); for (auto& c : s) c = static_cast<char>(rng()); break;
    }
    return s;
  };
  std::vector<std::pair<std::string, std::string>> app;  // (client bytes, server bytes) seeds
  {
    Store st;
    for (const char* fx : {"h2_tls13", "h2_tls12", "http1_post", "tls13_aes128", "tls12_gcm128"}) {
      PcapReader rd;
      std::string e;
      if (!rd.open(std::string(APERTURE_FIXTURES_DIR) + "/" + fx + ".pcap", e)) continue;
      Store s2;
      RawPacket rp;
      while (rd.next(rp)) { PacketInfo i = decode(rp.data.data(), rp.data.size(), rp.wireLen); s2.add(std::move(rp), std::move(i)); rp = RawPacket(); }
      KeyLog kl;
      kl.load(std::string(APERTURE_FIXTURES_DIR) + "/" + fx + ".keys", e);
      for (auto& f : s2.flows()) if (f.tls) {
        TlsDecrypted d = decryptFlow(s2, kl, f.id);
        app.emplace_back(d.app[0].data, d.app[1].data);
      }
    }
    app.emplace_back("GET /a HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nabcd", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n");
    app.emplace_back("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", std::string());
  }
  std::size_t decodedApp = 0;
  for (int iter = 0; iter < 20000 && !app.empty(); ++iter) {
    auto& seed = app[rnd(static_cast<unsigned>(app.size()))];
    DirData c, sv;
    c.data = rnd(3) ? mutateStr(seed.first) : seed.first;
    sv.data = rnd(3) ? mutateStr(seed.second) : seed.second;
    c.marks = {{0, 1}}; sv.marks = {{0, 2}};
    if (rnd(4) == 0) c.gaps.push_back(rnd(static_cast<unsigned>(c.data.size()) + 1));
    AppDecoded r = decodeApplication(c, sv);
    decodedApp += r.objects.size();
  }
  {
    std::string out;
    for (int iter = 0; iter < 30000; ++iter) {
      std::string in;
      for (unsigned k = 0, n = rnd(200); k < n; ++k) in.push_back(static_cast<char>(rng()));
      inflateRaw(in, out, 1 << 20);
      if (in.size() > 2) { in[0] = static_cast<char>(0x1f); in[1] = static_cast<char>(0x8b); in[2] = 8; }
      gunzip(in, out, 1 << 20);
      zlibDecompress(in, out, 1 << 20);
      HpackDecoder hd;
      std::vector<Header> hv;
      hd.decode(reinterpret_cast<const std::uint8_t*>(in.data()), in.size(), hv);
      std::string hs;
      huffmanDecode(reinterpret_cast<const std::uint8_t*>(in.data()), in.size(), hs);
    }
  }
  {
    QuicInitialTracker qt;
    QuicHello qh;
    pb::Bytes rec = pb::tlsClientHello("fuzz.example");
    pb::Bytes hello(rec.begin() + 5, rec.end());
    pb::Bytes good = qb::quicInitial(crypto::fromHex("8394c8f03e515708"), 0, 0, hello);
    for (int iter = 0; iter < 20000; ++iter) {
      pb::Bytes p = rnd(4) ? mutate(good, pool) : good;
      if (rnd(3) == 0) { p.resize(rnd(static_cast<unsigned>(p.size()) + 1)); }
      qt.feed(p.data(), p.size(), qh);
    }
  }

  // ---- 5. TLS decryption on corrupted ciphertext and key logs ----
  {
    std::string e;
    PcapReader rd;
    if (rd.open(std::string(APERTURE_FIXTURES_DIR) + "/tls13_aes128.pcap", e)) {
      Store s2;
      RawPacket rp;
      while (rd.next(rp)) { PacketInfo i = decode(rp.data.data(), rp.data.size(), rp.wireLen); s2.add(std::move(rp), std::move(i)); rp = RawPacket(); }
      KeyLog kl;
      kl.load(std::string(APERTURE_FIXTURES_DIR) + "/tls13_aes128.keys", e);
      Reassembled ra = reassemble(s2, 1);
      for (int iter = 0; iter < 3000; ++iter) {
        DirData d[2] = {ra.dir[0], ra.dir[1]};
        for (auto& x : d) if (rnd(2)) x.data = mutateStr(x.data);
        if (rnd(5) == 0) d[rnd(2)].gaps.push_back(rnd(200));
        TlsDecrypted t = decryptStreams(d, kl);
        (void)t;
      }
      const std::string kp = std::string(APERTURE_TMP_DIR) + "/fuzz.keys";
      for (int iter = 0; iter < 300; ++iter) {
        std::string text;
        for (unsigned k = 0, n = rnd(6); k < n; ++k) {
          text += rnd(2) ? "CLIENT_RANDOM " : "CLIENT_TRAFFIC_SECRET_0 ";
          for (unsigned j = 0, m = rnd(70); j < m; ++j) text += "0123456789abcdefXYZ "[rnd(20)];
          text += " ";
          for (unsigned j = 0, m = rnd(100); j < m; ++j) text += "0123456789abcdef"[rnd(16)];
          text += "\n";
        }
        std::ofstream(kp, std::ios::binary | std::ios::trunc) << text;
        KeyLog k2;
        k2.load(kp, e);
      }
    }
  }

  // ---- 6. blocklist and GeoIP files full of garbage ----
  {
    const std::string bp = std::string(APERTURE_TMP_DIR) + "/fuzz-block.txt", gp = std::string(APERTURE_TMP_DIR) + "/fuzz-geo.csv";
    for (int iter = 0; iter < 500; ++iter) {
      std::string b, g;
      for (unsigned k = 0, n = rnd(30); k < n; ++k) {
        for (unsigned j = 0, m = rnd(40); j < m; ++j) b += "0123456789./:abcdef ja3:#-xyz,\t"[rnd(31)];
        b += "\n";
        for (unsigned j = 0, m = rnd(60); j < m; ++j) g += "0123456789./,ASas XYZ#"[rnd(22)];
        g += "\n";
      }
      std::ofstream(bp, std::ios::binary | std::ios::trunc) << b;
      std::ofstream(gp, std::ios::binary | std::ios::trunc) << g;
      Blocklist bl;
      std::string e;
      bl.load(bp, e);
      std::string label;
      bl.matchIp("203.0.113.9", label); bl.matchName("a.b.evil.test", label); bl.matchJa3("abcdef", label);
      GeoDb geo;
      geo.load(gp, e);
      GeoDb::Info gi;
      geo.lookup("203.0.113.9", gi); geo.lookup("not an ip", gi);
    }
  }

  std::cout << "ok (" << decoded << " frames, " << matched << " filter hits, " << compiled << " random filters compiled, " << pkts << " packets re-read, " << decodedApp << " http objects decoded)\n";
}
