// (C) Float64 2016 MIT license

// Pairing replies with their requests.

#include "dissect/timing.hpp"

#include "dissect/common.hpp"

namespace aperture {
namespace dissect {
namespace {

const std::string* value(const PacketInfo& p, const char* name) {
  for (const auto& f : p.fields)
    if (!std::strcmp(f.name, name)) return &f.value;
  return nullptr;
}

void report(PacketInfo& p, const char* name, const char* what, double since, double now) {
  const double ms = (now - since) * 1000;
  if (ms < 0 || ms > 3600e3) return;  // clocks stepped, or an unrelated match
  const unsigned long long whole = static_cast<unsigned long long>(ms + 0.5);
  field(p, name, whole);
  p.notes.push_back(std::string("Timing: ") + what + " after " + num(whole) + " ms");
}

}  // namespace

void Timing::add(double now, PacketInfo& p) {
  if (!p.hasPorts) return;
  const std::string forward = p.src + " " + num(p.sport) + " " + p.dst + " " + num(p.dport);
  const std::string back = p.dst + " " + num(p.dport) + " " + p.src + " " + num(p.sport);

  if (p.ipProto == 6 && (p.tcpFlags & 0x02)) {
    if (!(p.tcpFlags & 0x10)) {
      syn_.emplace(forward, now);  // a retransmitted SYN keeps the first time
    } else {
      auto it = syn_.find(back);
      if (it != syn_.end()) {
        report(p, "tcp.rtt", "connection accepted", it->second, now);
        syn_.erase(it);
      }
    }
  }

  if (const std::string* id = value(p, "dns.id")) {
    if (p.proto != "DNS") return;
    if (p.dnsRcode < 0) {
      dns_.emplace(forward + "#" + *id, now);
    } else {
      auto it = dns_.find(back + "#" + *id);
      if (it != dns_.end()) {
        report(p, "dns.time", "DNS answered", it->second, now);
        dns_.erase(it);
      }
    }
  }

  if (value(p, "http.method")) {
    std::deque<double>& waiting = http_[forward];
    if (waiting.size() < 16) waiting.push_back(now);
  } else if (const std::string* status = value(p, "http.status")) {
    auto it = http_.find(back);
    if (it != http_.end() && !it->second.empty() && *status != "100") {
      report(p, "http.time", "HTTP responded", it->second.front(), now);
      it->second.pop_front();
    }
  }
}

}  // namespace dissect
}  // namespace aperture
