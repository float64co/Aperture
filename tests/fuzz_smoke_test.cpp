// Deterministic mutation fuzzing: the decoders, filter compiler/evaluator, BPF compiler, pcap reader and
// packet store all take untrusted bytes or text, so none of them may crash or hang on garbage.
// Run it under -DPHOTON_SANITIZE=ON to also catch out-of-bounds reads and undefined behaviour.
#include <cstdio>
#include <fstream>
#include <iostream>
#include <random>

#include "bpf/bpf.hpp"
#include "core/store.hpp"
#include "core/stream.hpp"
#include "io/pcap_io.hpp"
#include "sample_traffic.hpp"

using namespace photon;

static std::mt19937_64 rng(0xF10A7064ull);
static unsigned rnd(unsigned n) { return n ? static_cast<unsigned>(rng() % n) : 0; }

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
    for (auto& p : loadPresets(std::string(PHOTON_EXAMPLES_DIR) + "/" + file, errs)) {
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
  const std::string path = std::string(PHOTON_TMP_DIR) + "/fuzz.pcap";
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

  std::cout << "ok (" << decoded << " frames, " << matched << " filter hits, " << compiled << " random filters compiled, " << pkts << " packets re-read)\n";
}
