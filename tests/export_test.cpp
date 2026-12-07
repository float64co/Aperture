// (C) Float64 2016 MIT license

// Tests for what leaves the program: comments, CSV/JSON/text export, pcapng
// files and extracted HTTP objects.

#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>

#include "app/appdecode.hpp"
#include "core/export.hpp"
#include "core/flow_analysis.hpp"
#include "io/pcap_io.hpp"
#include "sample_traffic.hpp"

using namespace aperture;
namespace fs = std::filesystem;

// slurp reads a whole file; has is a substring test.
static std::string slurp(const std::string& p) { std::ifstream f(p, std::ios::binary); return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>()); }
static bool has(const std::string& h, const std::string& n) { return h.find(n) != std::string::npos; }

// loadPcap feeds a capture file through the decoder into a Store.
static void loadPcap(Store& st, const std::string& path) {
  PcapReader r;
  std::string err;
  assert(r.open(path, err));
  RawPacket p;
  while (r.next(p)) { PacketInfo i = decode(p.data.data(), p.data.size(), p.wireLen); st.add(std::move(p), std::move(i)); p = RawPacket(); }
}

int main() {
  const std::string tmp = std::string(APERTURE_TMP_DIR) + "/export-test";
  fs::remove_all(tmp);
  fs::create_directories(tmp);

  Store st;
  for (auto& f : sample::traffic()) {
    RawPacket r;
    r.data = f.data;
    r.wireLen = static_cast<std::uint32_t>(f.data.size());
    r.ts = std::chrono::system_clock::time_point{} + std::chrono::seconds(1767268800) + std::chrono::duration_cast<std::chrono::system_clock::duration>(std::chrono::duration<double>(f.t));
    PacketInfo i = decode(r.data.data(), r.data.size(), r.wireLen);
    st.add(std::move(r), std::move(i));
  }
  std::string err;

  // ---- comments: stored, filterable, searchable, kept by pcapng
  st.setComment(13, "the login, look here");
  assert(st.find(13)->raw.comment == "the login, look here");
  assert(st.setFilter("comment", err) && st.visible().size() == 1);
  assert(st.setFilter("comment \"LOGIN\"", err) && st.visible().size() == 1);
  assert(st.setFilter("comment \"nothing\"", err) && st.visible().empty());
  st.setFilter("", err);
  assert(st.findText("look here", -1, 1) == 12);  // index of packet 13 in the visible list
  st.setComment(13, "");
  assert(st.find(13)->raw.comment.empty());
  st.setComment(13, "kept");

  // ---- CSV / JSON / text
  assert(exportFormatFor("x.CSV") == ExportFormat::Csv && exportFormatFor("a.json") == ExportFormat::Json && exportFormatFor("a") == ExportFormat::Text);
  assert(exportPackets(st, tmp + "/p.csv", false, err) == static_cast<long>(st.packets().size()));
  std::string csv = slurp(tmp + "/p.csv");
  assert(csv.rfind("no,time,src,dst,sport,dport,proto,length,summary,flow,expert,comment,sni\n", 0) == 0);
  assert(has(csv, "2026-01-01T12:00:00.430000Z"));
  assert(has(csv, "GET /private/report.html?user=alice&password=hunter2 HTTP/1.1"));
  assert(has(csv, "\"443 -> 50000 [SYN,ACK]\""));  // fields containing a comma are quoted
  assert(has(csv, ",kept,"));
  assert(exportPackets(st, tmp + "/p.json", false, err) == static_cast<long>(st.packets().size()));
  std::string js = slurp(tmp + "/p.json");
  assert(js.front() == '[' && has(js, "\"comment\":\"kept\"") && has(js, "\"proto\":\"DNS\"") && has(js, "\"sni\":\"example.com\""));
  assert(js.find("}\n]") != std::string::npos);  // well-formed ending, no trailing comma
  st.toggleMark(3);
  assert(exportPackets(st, tmp + "/m.txt", true, err) == 1);
  assert(has(slurp(tmp + "/m.txt"), "     3 2026-01-01T12:00:00.100000Z"));
  // spreadsheet formula injection from packet text is neutralised
  {
    Store inj;
    RawPacket r;
    r.data = pb::udp4("10.0.0.1", "10.0.0.2", 1, 2, pb::bytes("x"));
    r.wireLen = static_cast<std::uint32_t>(r.data.size());
    PacketInfo i = decode(r.data.data(), r.data.size(), r.wireLen);
    inj.add(std::move(r), std::move(i));
    inj.setComment(1, "=HYPERLINK(\"http://evil\")");
    assert(exportPackets(inj, tmp + "/inj.csv", false, err) == 1);
    assert(has(slurp(tmp + "/inj.csv"), "\"'=HYPERLINK("));
  }

  // ---- pcapng round trip keeps the comment
  {
    AnyWriter w;
    assert(w.open(tmp + "/c.pcapng", err));
    for (auto& c : st.packets()) w.write(c.raw);
    w.close();
    Store back;
    loadPcap(back, tmp + "/c.pcapng");
    assert(back.packets().size() == st.packets().size() && back.find(13)->raw.comment == "kept" && back.find(12)->raw.comment.empty());
  }

  // ---- HTTP objects from a plain (unencrypted) capture: sample traffic has a chunk-free HTTP exchange
  {
    FlowAnalyzer fa;
    auto objs = fa.allObjects(st);
    bool found = false;
    for (auto& o : objs)
      if (has(o.url, "/private/report.html")) {
        found = true;
        assert(o.status == "200" && o.method == "GET" && o.host == "example.com" && o.filename == "report.html");
        assert(has(o.body, "Quarterly report") && has(o.body, "Revenue is up") && has(o.body, "</html>"));  // lost segment was refilled
      }
    assert(found);

    // saving: numbered files, safe names, contents intact
    std::uint64_t bytes = 0;
    assert(saveObjects(objs, tmp + "/objs", err, &bytes) == static_cast<long>(objs.size()));
    assert(fs::exists(tmp + "/objs/001_report.html") && has(slurp(tmp + "/objs/001_report.html"), "Quarterly report"));
    HttpObject evil;
    evil.filename = "../../etc/passwd";
    evil.body = "x";
    assert(saveObjects({evil}, tmp + "/evil", err) == 1);
    for (auto& e : fs::directory_iterator(tmp + "/evil")) assert(e.path().parent_path() == fs::path(tmp + "/evil"));  // stayed inside the directory
    assert(!fs::exists(fs::path(tmp) / "etc"));
  }

  // ---- objects from the real recorded sessions, decrypted: chunked transfer + gzip + HTTP/2
  {
    Store s2;
    loadPcap(s2, std::string(APERTURE_FIXTURES_DIR) + "/h2_tls12.pcap");
    FlowAnalyzer fa;
    assert(fa.loadKeyLog(std::string(APERTURE_FIXTURES_DIR) + "/h2_tls12.keys", err));
    auto objs = fa.allObjects(s2);
    assert(objs.size() == 2);
    bool gz = false;
    for (auto& o : objs) gz |= o.url == "/gz" && o.body.size() == 660 && o.note == "gzip decoded";
    assert(gz);
    // credentials inside TLS reach the credential list
    Store s3;
    loadPcap(s3, std::string(APERTURE_FIXTURES_DIR) + "/http1_post.pcap");
    FlowAnalyzer fb;
    assert(fb.loadKeyLog(std::string(APERTURE_FIXTURES_DIR) + "/http1_post.keys", err));
    assert(s3.credentials().empty());
    assert(fb.pump(s3) && s3.credentials().size() >= 2);
    bool basic = false;
    for (auto& c : s3.credentials()) basic |= c.kind == "HTTP Basic auth (inside TLS)" && c.detail == "alice:hunter2";
    assert(basic);
    assert(!fb.pump(s3));  // nothing new the second time
    // without keys the same capture yields nothing readable
    FlowAnalyzer none;
    assert(none.allObjects(s3).empty());
  }
  fs::remove_all(tmp);
  std::cout << "ok\n";
}
