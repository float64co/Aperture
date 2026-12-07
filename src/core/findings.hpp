// (C) Float64 2016 MIT license
#pragma once
// Passive security heuristics over the packets as they arrive. These are hints worth a look, not verdicts.
#include <chrono>
#include <deque>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include "core/capped.hpp"
#include "core/intel.hpp"
#include "parse/decode.hpp"

namespace aperture {

struct Captured;
struct Flow;
class FlowTable;

// Severity ranks how urgently a finding deserves a look.
enum class Severity { Info = 0, Low, Medium, High };
const char* severityName(Severity s);

// Finding is one thing worth a person's attention.
struct Finding {
  std::uint32_t id = 0;
  Severity severity = Severity::Info;
  std::string kind;    // short category: "Port scan", "ARP spoofing", ...
  std::string title;   // one line
  std::string detail;  // what was seen and why it matters
  std::uint64_t packetNo = 0;  // a packet to look at first
  std::uint32_t flowId = 0;
  std::uint64_t count = 1;     // how many times it was observed
};

// FindingsEngine watches packets one at a time and keeps just enough history to
// recognise patterns across them: scans, floods, spoofing, tunnelling, weak TLS
// and so on. Each private method below the public interface is one heuristic.
class FindingsEngine {
 public:
  void observe(const Captured& c, const FlowTable& flows);

  // Cached facts about an address; classifying text addresses per packet was the hot spot.
  struct IpKind { bool pub = false, priv = false, group = false, lan = false, v4 = false; std::uint32_t addr = 0; };
  const IpKind& kind(const std::string& ip);
  const std::vector<Finding>& list() const { return findings_; }
  std::size_t count(Severity atLeast) const;

  // Raises (or updates) a finding from outside the engine, e.g. from decrypted traffic. `key` dedupes.
  Finding& report(const std::string& key, Severity sev, const std::string& kind, const std::string& title, const std::string& detail,
                  std::uint64_t pkt, std::uint32_t flow);

  // Optional data you supply.
  void setBlocklist(std::shared_ptr<const Blocklist> b) { blocklist_ = std::move(b); }
  void setGeo(std::shared_ptr<const GeoDb> g, std::set<std::string> allowedCountries) { geo_ = std::move(g); allowed_ = std::move(allowedCountries); }

 private:
  // Limits: how many subjects each heuristic remembers, how long a history it
  // keeps for one of them, and how many findings are listed.
  static constexpr std::size_t kMaxKeys = 4096, kMaxHistory = 4096, kMaxFindings = 5000, kMaxMacs = 16;

  // Counts events inside a sliding time window.
  struct Win {
    std::deque<double> t;
    std::size_t add(double now, double window) {
      while (!t.empty() && t.front() < now - window) t.pop_front();
      t.push_back(now);
      trimFront(t, kMaxHistory);
      return t.size();
    }
  };
  struct Ev { double t; std::string host; unsigned port; };
  struct ScanState {
    std::deque<Ev> ev;
    std::map<std::string, int> pairs;
    std::map<std::string, std::map<unsigned, int>> hostPorts;
  };
  struct FloodState { std::deque<std::pair<double, std::string>> ev; std::map<std::string, int> srcs; };
  struct DnsParent { int suspicious = 0, total = 0; std::set<std::string> subs; std::uint64_t firstNo = 0; std::string example; };

  void synScan(const Captured& c, double t);
  void synFlood(const Captured& c, double t);
  void arp(const Captured& c, double t);
  void dns(const Captured& c);
  void tls(const Captured& c, const Flow* f);
  void cleartext(const Captured& c);
  void bogon(const Captured& c);
  void ttlMix(const Captured& c);
  void dnsExtra(const Captured& c, double t);
  void connection(const Captured& c, const Flow* f, const FlowTable& flows, double t);
  void fanOut(const Captured& c, double t);
  void beacon(const Captured& c, double t);
  void traffic(const Captured& c, const Flow* f);
  void ndp(const Captured& c);
  void wrongPort(const Captured& c);
  void bruteForce(const Captured& c, const Flow* f, double t);
  void timing(const Captured& c, const Flow* f, double t);
  void intel(const Captured& c);
  void duplicateIp(const Captured& c);

  template <class V> using ByName = Capped<std::string, V, kMaxKeys>;
  template <class V> using ByFlow = Capped<std::uint32_t, V, 65536>;

  std::vector<Finding> findings_;
  Finding overflow_;  // absorbs reports once the list is full
  std::map<std::string, std::size_t> index_;
  ByName<ScanState> scans_;
  ByName<FloodState> floods_;
  ByName<std::map<std::string, std::uint64_t>> arpMacs_;  // ip -> mac -> first packet
  ByName<DnsParent> dnsParents_;
  std::set<std::string> dhcpServers_;

  ByName<Win> nxdomain_, arpRate_, authFail_;
  ByName<int> nameState_;                  // dns name: bit0 public answer, bit1 private answer
  ByName<std::map<int, int>> ttlClass_;    // tcp source -> initial-TTL class -> packets
  ByName<std::deque<std::pair<double, std::string>>> fanout_, arpReq_;
  ByName<std::map<std::uint32_t, double>> pendingSyn_;
  double lastSweep_ = 0;
  ByName<int> refused_, resets_, icmpBig_;
  ByFlow<std::pair<int, int>> flowRetrans_;  // flow -> (retransmissions, packets)
  ByName<std::vector<double>> beacons_;
  ByName<std::uint64_t> dnsBytes_;
  std::set<std::string> raSenders_;
  ByName<std::map<std::string, std::uint64_t>> ndpMacs_;
  ByName<std::deque<double>> sshShort_;
  ByFlow<bool> countedFlows_, longLived_;
  ByFlow<double> lastSeen_;
  ByName<std::map<std::string, int>> ipMacs_;  // IPv4 source -> raw source MAC -> packets

  std::unordered_map<std::string, IpKind> kindCache_;
  std::shared_ptr<const Blocklist> blocklist_;
  std::shared_ptr<const GeoDb> geo_;
  std::set<std::string> allowed_;
  ByName<std::string> blCache_;  // ip -> label ("" = not listed)
  ByName<std::pair<bool, GeoDb::Info>> geoCache_;
};

}  // namespace aperture
