// (C) Float64 2016 MIT license

// Tests for the Store and the file layer: flows, TCP analysis, filtering, search,
// stream following, pcap/pcapng, recording and eviction.

#include <cassert>
#include <cstdio>
#include <iostream>

#include "core/store.hpp"
#include "core/stream.hpp"
#include "io/pcap_io.hpp"
#include "io/recorder.hpp"
#include <filesystem>
#include "parse/decode.hpp"
#include "sample_traffic.hpp"

using namespace aperture;

// mk wraps frame bytes as a packet captured at time t.
static RawPacket mk(const pb::Bytes& b, double t) {
  RawPacket p;
  p.ts = std::chrono::system_clock::time_point{} + std::chrono::seconds(1767268800) +
         std::chrono::duration_cast<std::chrono::system_clock::duration>(std::chrono::duration<double>(t));
  p.data = b;
  p.wireLen = static_cast<std::uint32_t>(b.size());
  return p;
}

// hasExpert searches a packet's TCP problem notes.
static bool hasExpert(const Captured& c, const std::string& s) {
  for (auto& e : c.expert) if (e.find(s) != std::string::npos) return true;
  return false;
}

// flowOn finds a flow by port.
static const Flow* flowOn(const Store& st, unsigned port) {
  for (auto& f : st.flows()) if (f.ipProto == 6 && (f.pa == port || f.pb == port)) return &f;
  return nullptr;
}

int main() {
  Store st;
  for (auto& f : sample::traffic()) {
    RawPacket r = mk(f.data, f.t);
    PacketInfo i = decode(r.data.data(), r.data.size(), r.wireLen);
    st.add(std::move(r), std::move(i));
  }
  assert(st.totalSeen() == st.packets().size() && st.totalSeen() > 40);
  assert(st.visible().size() == st.packets().size());

  // ---- flows and TCP state -------------------------------------------------
  const Flow* https = flowOn(st, 443);
  assert(https && https->state == "Established" && https->a == "192.168.1.10");
  const Flow* http = flowOn(st, 80);
  assert(http && http->state == "Reset");
  const Flow* silent = flowOn(st, 22);
  assert(silent && silent->state == "SYN sent" && silent->totalPackets() == 2);
  const Flow* irc = flowOn(st, 6667);
  assert(irc && irc->state == "Established (midstream)");

  // ---- expert analysis ---------------------------------------------------------
  int dup = 0, oo = 0, retrans = 0, rst = 0, synre = 0;
  for (auto& c : st.packets()) {
    dup += hasExpert(c, "Duplicate ACK");
    oo += hasExpert(c, "Out-of-order");
    retrans += hasExpert(c, "Retransmission");
    rst += hasExpert(c, "reset");
    synre += hasExpert(c, "SYN retransmission");
  }
  assert(dup == 3);       // three duplicate ACKs
  assert(oo == 1);        // the segment that arrived after the hole
  assert(retrans == 2);   // the server resending the lost segment, and the client repeating its GET
  assert(rst == 1 && synre == 1);

  // ---- filters through the store -----------------------------------------------
  std::string err;
  assert(st.setFilter("expert", err) && st.visible().size() >= 6);
  assert(st.setFilter("expert \"duplicate ack\"", err) && st.visible().size() == 3);
  assert(st.setFilter("tls", err) && st.visible().size() == 2);
  assert(st.setFilter("name example.com", err) && st.visible().size() >= 2);  // via SNI and DNS-learned name
  assert(st.setFilter("host example.com and tcp", err) && !st.visible().empty());  // hostname learned from DNS answer
  char buf[32];
  std::snprintf(buf, sizeof buf, "flow %u", https->id);
  assert(st.setFilter(buf, err) && st.visible().size() == https->packets.size());
  assert(!st.setFilter("tcp and", err) && !err.empty() && st.filterText() == buf);  // bad filter keeps the old one
  assert(st.setFilter("", err) && st.visible().size() == st.packets().size());

  // hide a flow, then unhide
  std::size_t all = st.visible().size();
  st.hideFlow(https->id);
  assert(st.visible().size() == all - https->packets.size());
  st.unhideAll();
  assert(st.visible().size() == all);

  // marks
  st.toggleMark(3);
  st.toggleMark(7);
  assert(st.markedCount() == 2 && st.setFilter("marked", err) && st.visible().size() == 2);
  st.toggleMark(3);
  assert(st.visible().size() == 1);  // refiltered because the filter mentions "marked"
  st.setFilter("", err);

  // ---- names, credentials, stats -----------------------------------------------------
  assert(st.nameFor("93.184.216.34") == "example.com");
  assert(st.credentials().size() >= 7);  // basic auth, form, irc pass, nickserv, ftp user/pass ...
  bool sawBasic = false, sawFtpPass = false, sawNick = false;
  for (auto& c : st.credentials()) {
    sawBasic |= c.kind == "HTTP Basic auth" && c.detail == "alice:hunter2";
    sawFtpPass |= c.kind == "FTP password" && c.detail == "hunter2";
    sawNick |= c.kind == "IRC NickServ IDENTIFY" && c.detail == "s3cret";
  }
  assert(sawBasic && sawFtpPass && sawNick);
  assert(st.stats().byProto.at("DNS").packets == 3);
  assert(st.stats().byProto.at("TLS").packets == 2);
  assert(!st.top(st.stats().hosts, 5).empty() && st.top(st.stats().hosts, 5)[0].first.size() > 0);
  assert(st.stats().services.count("443/tcp") == 1);
  auto pps = st.packetsPerSecond(10);
  unsigned total = 0;
  for (auto x : pps) total += x;
  assert(pps.size() == 10 && total > 0);

  // ---- search ---------------------------------------------------------------------
  assert(st.findText("hunter2", -1, 1) >= 0);
  assert(st.findText("no-such-string-anywhere", -1, 1) == -1);

  // ---- stream follow ---------------------------------------------------------------
  Stream s = followStream(st, http->id);
  assert(s.chunks.size() >= 2);
  assert(s.chunks[0].dir == 0 && s.chunks[0].data.find("GET /private/report.html") == 0);
  std::string server;
  for (auto& ch : s.chunks) if (ch.dir == 1) server += ch.data;
  assert(server.find("Quarterly report") != std::string::npos);
  assert(server.find("Revenue is up") != std::string::npos);                       // hole was filled by the retransmission
  assert(server.find("</html>") != std::string::npos);
  assert(server.find("bytes missing") != std::string::npos || s.missingBytes == 0);  // gap marker appears only if unfilled order
  Stream ircS = followStream(st, irc->id);
  std::string ircAll;
  for (auto& ch : ircS.chunks) ircAll += ch.data;
  assert(ircAll.find("JOIN #aperture") != std::string::npos && ircAll.find("hello alice") != std::string::npos);
  assert(followStream(st, 0).chunks.empty());

  // ---- pcap round trip + pcapng ---------------------------------------------------------
  std::string path = std::string(APERTURE_TMP_DIR) + "/roundtrip.pcap";
  {
    PcapWriter w;
    assert(w.open(path, err));
    for (auto& c : st.packets()) w.write(c.raw);
  }
  PcapReader r;
  assert(r.open(path, err));
  RawPacket p;
  std::size_t n = 0;
  while (r.next(p)) {
    const Captured* c = st.find(++n);
    assert(c && p.data == c->raw.data && p.wireLen == c->raw.wireLen);
    assert(std::chrono::duration_cast<std::chrono::microseconds>(p.ts - c->raw.ts).count() == 0);
  }
  assert(n == st.packets().size());
  {
    PcapReader bad;
    assert(!bad.open(std::string(APERTURE_TMP_DIR) + "/does-not-exist.pcap", err));
  }
  {  // minimal pcapng: SHB + IDB + one EPB, little endian, default microsecond resolution
    auto le32 = [](pb::Bytes& v, std::uint32_t x) { for (int i = 0; i < 4; ++i) v.push_back(std::uint8_t(x >> (8 * i))); };
    auto le16 = [](pb::Bytes& v, unsigned x) { v.push_back(std::uint8_t(x)); v.push_back(std::uint8_t(x >> 8)); };
    pb::Bytes ng;
    le32(ng, 0x0a0d0d0a); le32(ng, 28); le32(ng, 0x1a2b3c4d); le16(ng, 1); le16(ng, 0); le32(ng, 0xffffffff); le32(ng, 0xffffffff); le32(ng, 28);
    le32(ng, 1); le32(ng, 20); le16(ng, 1); le16(ng, 0); le32(ng, 65535); le32(ng, 20);
    pb::Bytes frame = pb::arp(1, "10.0.0.1", "10.0.0.2");
    std::size_t padded = (frame.size() + 3) & ~std::size_t(3);
    std::uint32_t blen = static_cast<std::uint32_t>(32 + padded);
    le32(ng, 6); le32(ng, blen); le32(ng, 0); le32(ng, 0); le32(ng, 1000000);
    le32(ng, static_cast<std::uint32_t>(frame.size())); le32(ng, static_cast<std::uint32_t>(frame.size()));
    ng.insert(ng.end(), frame.begin(), frame.end());
    ng.resize(ng.size() + (padded - frame.size()), 0);
    le32(ng, blen);
    std::string ngPath = std::string(APERTURE_TMP_DIR) + "/test.pcapng";
    FILE* f = std::fopen(ngPath.c_str(), "wb");
    std::fwrite(ng.data(), 1, ng.size(), f);
    std::fclose(f);
    PcapReader nr;
    assert(nr.open(ngPath, err));
    RawPacket q;
    assert(nr.next(q) && q.data == frame);
    assert(std::chrono::duration_cast<std::chrono::seconds>(q.ts.time_since_epoch()).count() == 1);  // 1,000,000 us
    assert(!nr.next(q));
  }

  // ---- pcapng writer keeps comments; recorder rotates and keeps a ring ----------------------
  {
    std::string ngp = std::string(APERTURE_TMP_DIR) + "/comments.pcapng";
    {
      AnyWriter w;
      assert(w.open(ngp, err));
      for (std::size_t i = 1; i <= 5; ++i) {
        RawPacket r = st.find(i)->raw;
        if (i == 3) r.comment = "suspicious ARP reply";
        w.write(r);
      }
    }
    PcapReader nr;
    assert(nr.open(ngp, err));
    RawPacket q;
    std::size_t k = 0;
    while (nr.next(q)) {
      ++k;
      assert(q.data == st.find(k)->raw.data);
      assert(q.comment == (k == 3 ? "suspicious ARP reply" : ""));
      assert(std::chrono::duration_cast<std::chrono::microseconds>(q.ts - st.find(k)->raw.ts).count() == 0);
    }
    assert(k == 5);

    namespace fs = std::filesystem;
    fs::path dir = fs::path(APERTURE_TMP_DIR) / "recorder-test";
    fs::remove_all(dir);
    fs::create_directories(dir);
    RecorderOptions ro;
    ro.path = (dir / "cap.pcap").string();
    ro.maxBytes = 700;
    ro.maxFiles = 3;
    Recorder rec;
    assert(rec.open(ro, err));
    for (auto& c : st.packets()) assert(rec.write(c.raw));
    rec.close();
    std::size_t files = 0, pkts = 0;
    for (auto& e : fs::directory_iterator(dir)) {
      ++files;
      PcapReader rr;
      assert(rr.open(e.path().string(), err));
      RawPacket t;
      while (rr.next(t)) ++pkts;
    }
    assert(rec.filesWritten() > 3 && files == 3);   // many rotations, only the newest three survive
    assert(pkts > 0 && pkts < st.packets().size());  // older packets were dropped with their files
    fs::remove_all(dir);
  }

  // ---- eviction keeps indexes sane -----------------------------------------------------------
  Store small(10);
  for (auto& f : sample::traffic()) {
    RawPacket r2 = mk(f.data, f.t);
    PacketInfo i2 = decode(r2.data.data(), r2.data.size(), r2.wireLen);
    small.add(std::move(r2), std::move(i2));
  }
  assert(small.packets().size() == 10 && small.visible().size() == 10);
  assert(small.find(1) == nullptr && small.find(small.totalSeen()) != nullptr);
  assert(small.visible().front() == small.firstNo());
  assert(followStream(small, http->id).chunks.size() < 1000);  // evicted packets are skipped, not dereferenced

  std::cout << "ok\n";
}
