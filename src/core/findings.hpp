#pragma once
// Passive security heuristics over the packets as they arrive. These are hints worth a look, not verdicts.
#include <chrono>
#include <deque>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include "parse/decode.hpp"

namespace photon {

struct Captured;
struct Flow;

enum class Severity { Info = 0, Low, Medium, High };
const char* severityName(Severity s);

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

class FindingsEngine {
 public:
  void observe(const Captured& c);
  const std::vector<Finding>& list() const { return findings_; }
  std::size_t count(Severity atLeast) const;

 private:
  Finding& raise(const std::string& key, Severity sev, const std::string& kind, const std::string& title, const std::string& detail,
                 std::uint64_t pkt, std::uint32_t flow);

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
  void arp(const Captured& c);
  void dns(const Captured& c);
  void tls(const Captured& c);

  std::vector<Finding> findings_;
  std::map<std::string, std::size_t> index_;
  std::map<std::string, ScanState> scans_;
  std::map<std::string, FloodState> floods_;
  std::map<std::string, std::map<std::string, std::uint64_t>> arpMacs_;  // ip -> mac -> first packet
  std::map<std::string, DnsParent> dnsParents_;
  std::set<std::string> dhcpServers_;
};

}  // namespace photon
