// (C) Float64 2016 MIT license

// Building the summary. All of it is computed on demand from the stored packets
// and flows; nothing is tracked while capturing.

#include "core/triage.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <map>
#include <set>

#include "parse/format.hpp"

namespace aperture {
namespace {

constexpr std::size_t kPerSection = 8;

std::string num(std::uint64_t v) { return std::to_string(v); }

std::string bytes(std::uint64_t v) {
  if (v < 10 * 1000) return num(v) + " B";
  if (v < 10 * 1000 * 1000) return num(v / 1000) + " kB";
  return num(v / 1000000) + " MB";
}

// quoted makes a value safe to place in a filter, or returns "" if it can't be.
std::string quoted(const std::string& v) {
  if (v.empty() || v.size() > 200 || v.find('"') != std::string::npos) return "";
  return "\"" + v + "\"";
}
std::string term(const std::string& before, const std::string& v) {
  const std::string q = quoted(v);
  return q.empty() ? "" : before + q;
}

// Tally counts occurrences of a key, remembering how to find them again.
struct Tally {
  struct Entry { std::uint64_t count = 0; std::string filter; };
  std::map<std::string, Entry> m;
  void add(const std::string& key, const std::string& filter) {
    if (m.size() >= 20000 && !m.count(key)) return;
    Entry& e = m[key];
    ++e.count;
    e.filter = filter;
  }
  std::vector<TriageItem> top(bool bad, const char* unit = "") const {
    std::vector<std::pair<std::string, Entry>> v(m.begin(), m.end());
    std::stable_sort(v.begin(), v.end(), [](const auto& a, const auto& b) { return a.second.count > b.second.count; });
    std::vector<TriageItem> out;
    for (std::size_t i = 0; i < v.size() && i < kPerSection; ++i)
      out.push_back({fmt::printable(v[i].first) + "  x" + num(v[i].second.count) + unit, v[i].second.filter, bad});
    if (v.size() > kPerSection) out.push_back({"... and " + num(v.size() - kPerSection) + " more", "", false});
    return out;
  }
};

// Delays collects response times for one kind of exchange.
struct Delays {
  std::vector<std::pair<unsigned long, std::string>> all;  // milliseconds, what it was
  void describe(const char* name, const char* field, std::vector<TriageItem>& out) {
    if (all.empty()) return;
    std::stable_sort(all.begin(), all.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    const unsigned long median = all[all.size() / 2].first, p95 = all[all.size() * 95 / 100].first, worst = all.back().first;
    out.push_back({std::string(name) + ": " + num(all.size()) + " timed, median " + num(median) + " ms, 95th " + num(p95) + " ms, worst " + num(worst) + " ms" +
                       (all.back().second.empty() ? "" : "  (" + fmt::printable(all.back().second) + ")"),
                   std::string(field) + " >= " + num(p95), worst >= 1000});
  }
};

}  // namespace

std::vector<TriageSection> triage(const Store& store) {
  std::vector<TriageSection> out;
  Tally domains, dnsErrors, httpErrors, resets, unanswered, alerts;
  Delays dns, tcp, http;
  std::uint64_t retransmissions = 0;

  for (const Captured& c : store.packets()) {
    const PacketInfo& i = c.info;
    std::string qname, host, uri, status;
    std::set<std::string> named;
    for (const auto& f : i.fields) {
      const std::string name = f.name;
      if (name == "dns.qname") qname = f.value;
      if (name == "http.status") status = f.value;
      if (name == "tls.sni" || name == "http.host" || name == "dns.qname") named.insert(f.value);
      const unsigned long ms = std::strtoul(f.value.c_str(), nullptr, 10);
      if (name == "dns.time") dns.all.emplace_back(ms, i.dnsName);
      if (name == "tcp.rtt") tcp.all.emplace_back(ms, i.src);
      if (name == "http.time") http.all.emplace_back(ms, i.src);
    }
    if (!i.sni.empty()) named.insert(i.sni);
    for (const std::string& n : named)
      if (n.find('.') != std::string::npos && n.size() > 1) domains.add(n, term("name ", n));
    if (i.dnsRcode > 0 && !qname.empty()) {
      const char* what = i.dnsRcode == 3 ? "no such name" : i.dnsRcode == 2 ? "server failure" : i.dnsRcode == 5 ? "refused" : "error";
      dnsErrors.add(qname + "  " + what, term("dns.qname == ", qname));
    }
    if (!status.empty() && (status[0] == '4' || status[0] == '5')) httpErrors.add("HTTP " + status + " from " + i.src, term("http.status == ", status));
    if (i.proto == "TLS" && i.summary == "Alert") alerts.add(i.src + " -> " + i.dst, term("tls and host ", i.src));
    for (const std::string& e : c.expert)
      if (e.find("etransmission") != std::string::npos) ++retransmissions;
  }
  for (const Flow& f : store.flows()) {
    const std::string server = f.b + ":" + num(f.pb);
    if (f.ipProto != 6) continue;
    if (f.reset) resets.add(server + (f.sni.empty() ? "" : "  " + f.sni), "flag rst and host " + f.b);
    if (f.sawSyn && !f.sawSynAck && !f.reset) unanswered.add(server, "tcp and host " + f.b + " and port " + num(f.pb));
  }

  const Store::Stats& stats = store.stats();
  TriageSection overview{"Overview", {}};
  // Timestamps can run backwards (merged captures, stepped clocks).
  const double seconds = stats.packets ? std::max(0.0, std::chrono::duration<double>(stats.last - store.firstTime()).count()) : 0;
  overview.items.push_back({num(stats.packets) + " packets, " + bytes(stats.bytes) + ", " + num(static_cast<std::uint64_t>(seconds)) + " s, " +
                                num(store.credentials().size()) + " cleartext credential(s)",
                            "", false});
  if (store.packets().size() < stats.packets) overview.items.push_back({"only the newest " + num(store.packets().size()) + " packets are still held", "", true});
  out.push_back(overview);

  TriageSection findings{"Security findings", {}};
  std::vector<const Finding*> order;
  for (const Finding& f : store.findings()) order.push_back(&f);
  std::stable_sort(order.begin(), order.end(), [](const Finding* a, const Finding* b) { return a->severity > b->severity; });
  for (std::size_t i = 0; i < order.size() && i < kPerSection; ++i) {
    const Finding& f = *order[i];
    // A scan or a flood is many connections, so show everything from its source
    // rather than the one flow that tipped it off.
    std::string filter = f.flowId ? "flow " + num(f.flowId) : "";
    const Captured* c = store.find(f.packetNo);
    bool wide = f.count > 1;
    for (const char* word : {"scan", "sweep", "flood", "storm", "fan-out", "brute", "tunnel", "NXDOMAIN", "eacon", "Rogue"})
      wide = wide || f.kind.find(word) != std::string::npos;
    if (c && c->info.proto == "ARP") filter = "arp";
    else if (c && c->info.ipProto >= 0 && (wide || filter.empty()))
      filter = "host " + (f.kind.find("flood") != std::string::npos ? c->info.dst : c->info.src);  // a flood is about its victim
    findings.items.push_back({std::string("[") + severityName(f.severity) + "] " + f.kind + ": " + fmt::printable(f.title), filter,
                              f.severity >= Severity::Medium});
  }
  if (order.size() > kPerSection) findings.items.push_back({"... and " + num(order.size() - kPerSection) + " more (F shows all)", "", false});
  out.push_back(findings);

  out.push_back({"Failed DNS lookups", dnsErrors.top(true)});
  out.push_back({"Connections nobody answered", unanswered.top(true)});
  out.push_back({"Connections reset", resets.top(true)});
  out.push_back({"HTTP errors", httpErrors.top(true)});
  out.push_back({"TLS alerts", alerts.top(true)});

  TriageSection slow{"Response times", {}};
  dns.describe("DNS", "dns.time", slow.items);
  tcp.describe("TCP connect", "tcp.rtt", slow.items);
  http.describe("HTTP", "http.time", slow.items);
  if (retransmissions) slow.items.push_back({num(retransmissions) + " retransmitted segment(s)", "expert \"etransmission\"", retransmissions * 50 > stats.packets});
  out.push_back(slow);

  TriageSection talkers{"Busiest hosts", {}};
  for (const auto& h : store.top(stats.hosts, kPerSection)) {
    const std::string name = store.nameFor(h.first);
    talkers.items.push_back({h.first + (name.empty() ? "" : "  " + fmt::printable(name)) + "  " + bytes(h.second.bytes) + ", " + num(h.second.packets) + " packets",
                             "host " + h.first, false});
  }
  out.push_back(talkers);
  out.push_back({"Domains", domains.top(false)});

  out.erase(std::remove_if(out.begin(), out.end(), [](const TriageSection& s) { return s.items.empty(); }), out.end());
  return out;
}

}  // namespace aperture
