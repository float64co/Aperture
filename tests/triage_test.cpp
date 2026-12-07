// (C) Float64 2016 MIT license

// Response timing, the summary and its filters, field extraction, the domain
// term, and quoting of the remote command.
#include <cassert>
#include <iostream>

#include "capture/remote_source.hpp"
#include "core/extract.hpp"
#include "core/triage.hpp"
#include "dissect/timing.hpp"
#include "packet_builder.hpp"

using namespace aperture;

int main() {
  Store store(1000);
  dissect::Timing timing;
  auto add = [&](const pb::Bytes& f, double at) {
    RawPacket r;
    r.data = f;
    r.wireLen = static_cast<std::uint32_t>(f.size());
    r.ts = std::chrono::system_clock::time_point{} + std::chrono::milliseconds(static_cast<long long>(at * 1000));
    PacketInfo i = decode(f.data(), f.size());
    timing.add(at, i);
    const PacketInfo copy = i;
    store.add(std::move(r), std::move(i));
    return copy;
  };
  auto has = [](const PacketInfo& i, const std::string& name, const std::string& value) {
    for (const auto& f : i.fields)
      if (name == f.name && value == f.value) return true;
    return false;
  };

  pb::Bytes reply = pb::dnsQuery(7, "missing.example.com");
  reply[2] = 0x81;
  reply[3] = 0x83;  // response, NXDOMAIN
  add(pb::udp4("10.0.0.1", "10.0.0.53", 40000, 53, pb::dnsQuery(7, "missing.example.com")), 1.000);
  assert(has(add(pb::udp4("10.0.0.53", "10.0.0.1", 53, 40000, reply), 1.042), "dns.time", "42"));

  add(pb::tcp4("10.0.0.1", "10.0.0.2", 41000, 80, 0x02, 100, 0), 2.000);
  assert(has(add(pb::tcp4("10.0.0.2", "10.0.0.1", 80, 41000, 0x12, 500, 101), 2.015), "tcp.rtt", "15"));
  add(pb::tcp4("10.0.0.1", "10.0.0.2", 41000, 80, 0x18, 101, 501, pb::bytes("GET /x HTTP/1.1\r\nHost: shop.example.com\r\n\r\n")), 2.020);
  assert(has(add(pb::tcp4("10.0.0.2", "10.0.0.1", 80, 41000, 0x18, 501, 150, pb::bytes("HTTP/1.1 503 Busy\r\n\r\n")), 3.520), "http.time", "1500"));
  add(pb::tcp4("10.0.0.1", "10.0.0.9", 42000, 8080, 0x02, 1, 0), 4.0);  // nobody answers

  // The summary mentions each problem, and every filter it offers compiles and
  // matches something.
  std::string all;
  for (const TriageSection& s : triage(store)) {
    all += s.title + "\n";
    for (const TriageItem& item : s.items) {
      all += item.text + "\n";
      if (item.filter.empty()) continue;
      std::string err;
      const bool ok = store.setFilter(item.filter, err);
      if (!ok || store.visible().empty()) { std::cerr << "bad filter '" << item.filter << "' for " << item.text << ": " << err << "\n"; return 1; }
    }
  }
  for (const char* want : {"missing.example.com  no such name", "10.0.0.9:8080", "HTTP 503 from 10.0.0.2", "worst 1500 ms", "shop.example.com"})
    if (all.find(want) == std::string::npos) { std::cerr << "summary lacks " << want << "\n" << all; return 1; }

  // A capture whose clock runs backwards is summarised, not undefined behaviour.
  {
    Store backwards(10);
    for (int seconds : {100, 50}) {
      RawPacket r;
      r.data = pb::udp4("10.0.0.1", "10.0.0.2", 1, 2, pb::bytes("x"));
      r.ts = std::chrono::system_clock::time_point{} + std::chrono::seconds(seconds);
      PacketInfo i = decode(r.data.data(), r.data.size());
      backwards.add(std::move(r), std::move(i));
    }
    assert(triage(backwards).at(0).items.at(0).text.find(" 0 s,") != std::string::npos);
  }

  // "name" covers DNS questions and HTTP hosts as well as TLS and learned names.
  std::string err;
  const bool named = store.setFilter("name example.com", err);
  assert(named && store.visible().size() == 3);
  const bool domain = store.setFilter("domain shop", err);
  assert(domain && store.visible().size() == 1);

  std::vector<std::string> columns;
  assert(parseColumns("ip.src,http.status,frame.len", columns, err) && columns.size() == 3);
  assert(!parseColumns("ip.src,,x", columns, err));
  RawPacket raw;
  PacketInfo info;
  info.fields.push_back({"http.uri", "a\tb\x1b[2J"});
  const auto v = columnValues("http.uri", raw, info, 1);
  assert(v.size() == 1 && v[0].find('\t') == std::string::npos && v[0].find('\x1b') == std::string::npos);
  ValueCounter counter;
  counter.add({"b"});
  counter.add({"a", "a"});
  assert(counter.sorted()[0].second == "a" && counter.sorted()[0].first == 2);

  RemoteOptions remote;
  remote.iface = "eth0'; reboot; '";
  remote.filter = "$(id)";
  assert(remoteCommand(remote) == "exec tcpdump -U -n -s 0 -w - -i 'eth0'\\''; reboot; '\\''' -- '$(id)'");

  std::cout << "triage_test ok\n";
}
