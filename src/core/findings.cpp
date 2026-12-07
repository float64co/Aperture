// (C) Float64 2016 MIT license

// The security heuristics.
//
// observe() is called once per packet and fans out to one method per idea. A few
// rules hold throughout:
//
//   - Time is the packet's capture time, never the wall clock, so replaying a
//     file gives the same findings as watching it live.
//   - Every finding has a de-duplication key. Seeing it again raises its count
//     instead of adding another line.
//   - The thresholds are judgement calls. A finding is a reason to look, not
//     proof of an attack, and its text should say what innocent things look alike.

#include "core/findings.hpp"

#include <algorithm>
#include <cmath>

#include "core/store.hpp"
#include "parse/addr.hpp"
#include "parse/analyze.hpp"
#include "parse/format.hpp"

namespace aperture {
namespace {

// seconds and secondsOf convert capture times to a number for window arithmetic.
double seconds(const Captured& c) { return std::chrono::duration<double>(c.raw.ts.time_since_epoch()).count(); }
double secondsOf(TimePoint tp) { return std::chrono::duration<double>(tp.time_since_epoch()).count(); }

// days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm)
std::int64_t daysFromCivil(int y, unsigned m, unsigned d) {
  y -= m <= 2;
  const std::int64_t era = (y >= 0 ? y : y - 399) / 400;
  const unsigned yoe = static_cast<unsigned>(y - era * 400);
  const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
  const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return era * 146097 + static_cast<std::int64_t>(doe) - 719468;
}

// parseCertTime converts a certificate time to seconds since the epoch.
bool parseCertTime(const std::string& t, std::int64_t& epoch) {  // YYYYMMDDhhmmss
  if (t.size() != 14) return false;
  auto n = [&](std::size_t a, std::size_t l) { return std::atoi(t.substr(a, l).c_str()); };
  epoch = daysFromCivil(n(0, 4), static_cast<unsigned>(n(4, 2)), static_cast<unsigned>(n(6, 2))) * 86400 + n(8, 2) * 3600 + n(10, 2) * 60 + n(12, 2);
  return true;
}

// prettyDate shortens a certificate time to YYYY-MM-DD.
std::string prettyDate(const std::string& t) { return t.size() == 14 ? t.substr(0, 4) + "-" + t.substr(4, 2) + "-" + t.substr(6, 2) : t; }

// entropyBytes is Shannon entropy in bits per byte. Text scores low; encrypted,
// compressed or encoded data scores high.
double entropyBytes(const std::uint8_t* d, std::size_t n) {
  if (!n) return 0;
  int freq[256] = {0};
  for (std::size_t i = 0; i < n; ++i) ++freq[d[i]];
  double e = 0;
  for (int f : freq) if (f) { double p = static_cast<double>(f) / static_cast<double>(n); e -= p * std::log2(p); }
  return e;
}
double entropy(const std::string& s) { return entropyBytes(reinterpret_cast<const std::uint8_t*>(s.data()), s.size()); }

// Small string helpers.
std::string lowerStr(std::string s) {
  for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

bool startsWith(const std::string& s, const char* p) { return s.rfind(p, 0) == 0; }
bool contains(const std::string& s, const char* p) { return s.find(p) != std::string::npos; }

// endpoint formats one side of a packet as address:port.
std::string endpoint(const PacketInfo& i, bool src) {
  return (src ? i.src : i.dst) + (i.hasPorts ? ":" + std::to_string(src ? i.sport : i.dport) : "");
}

// "*.example.com" matches one extra label; anything else must match exactly.
bool nameMatches(const std::string& want, const std::string& pattern) {
  std::string w = lowerStr(want), p = lowerStr(pattern);
  if (p.rfind("*.", 0) == 0) {
    std::string suffix = p.substr(1);
    return w.size() > suffix.size() && w.compare(w.size() - suffix.size(), suffix.size(), suffix) == 0 && w.find('.') == w.size() - suffix.size();
  }
  return w == p;
}

}  // namespace

// severityName is the label printed for each level.
const char* severityName(Severity s) {
  switch (s) {
    case Severity::High: return "HIGH";
    case Severity::Medium: return "MEDIUM";
    case Severity::Low: return "LOW";
    default: return "INFO";
  }
}

// FindingsEngine::count counts findings at or above a severity.
std::size_t FindingsEngine::count(Severity atLeast) const {
  std::size_t n = 0;
  for (auto& f : findings_) if (f.severity >= atLeast) ++n;
  return n;
}

// FindingsEngine::report adds a finding, or updates the one with the same key.
// Its severity can rise but never fall.
Finding& FindingsEngine::report(const std::string& key, Severity sev, const std::string& kind, const std::string& title, const std::string& detail,
                                std::uint64_t pkt, std::uint32_t flow) {
  auto it = index_.find(key);
  if (it != index_.end()) {
    Finding& f = findings_[it->second];
    ++f.count;
    f.title = title;
    f.detail = detail;
    if (sev > f.severity) f.severity = sev;
    return f;
  }
  if (findings_.size() >= kMaxFindings) return overflow_ = Finding();
  Finding f;
  f.id = static_cast<std::uint32_t>(findings_.size() + 1);
  f.severity = sev; f.kind = kind; f.title = title; f.detail = detail; f.packetNo = pkt; f.flowId = flow;
  findings_.push_back(f);
  index_[key] = findings_.size() - 1;
  return findings_.back();
}

// FindingsEngine::kind classifies an address once and remembers the answer.
const FindingsEngine::IpKind& FindingsEngine::kind(const std::string& ip) {
  auto it = kindCache_.find(ip);
  if (it != kindCache_.end()) return it->second;
  if (kindCache_.size() > 200000) kindCache_.clear();
  IpKind k;
  const std::string c = classifyAddress(ip);
  k.pub = c == "public" || c == "global";
  k.priv = startsWith(c, "private") || startsWith(c, "unique-local") || c == "loopback" || c == "link-local";
  k.group = c == "multicast" || c == "broadcast";
  k.lan = startsWith(c, "private") || c == "link-local";
  k.v4 = parseIpv4(ip, k.addr);
  return kindCache_.emplace(ip, k).first->second;
}

// RAISE is report() for the current packet c.
#define RAISE(key, sev, kind, title, detail) report(key, sev, kind, title, detail, c.no, c.flowId)

// FindingsEngine::observe runs every heuristic that applies to this packet.
void FindingsEngine::observe(const Captured& c, const FlowTable& flows) {
  const PacketInfo& i = c.info;
  const double t = seconds(c);
  const Flow* f = flows.find(c.flowId);
  const bool newFlow = f && f->totalPackets() == 1;

  if (i.ipProto == 6 && (i.tcpFlags & 0x12) == 0x02) {  // SYN without ACK
    synScan(c, t);
    synFlood(c, t);
  }
  if (i.proto == "ARP") arp(c, t);
  if (i.proto == "DNS") dns(c);
  tls(c, f);

  for (auto& cr : i.credentials) {
    std::string dst = endpoint(i, false);
    RAISE("cred|" + cr.kind + "|" + dst, Severity::High, "Cleartext credential", cr.kind + " sent in cleartext to " + dst,
          "A secret travelled unencrypted and can be read by anyone on the path. Press c to see it; use the encrypted version of the protocol.");
  }
  if (i.proto == "DHCP" && (contains(i.summary, "Offer") || contains(i.summary, "ACK"))) {
    if (dhcpServers_.size() < 64) dhcpServers_.insert(i.src);
    if (dhcpServers_.size() >= 2) {
      std::string list;
      for (auto& s : dhcpServers_) list += (list.empty() ? "" : ", ") + s;
      RAISE("dhcp", Severity::High, "Rogue DHCP", "Several DHCP servers are answering: " + list,
            "Two or more machines are handing out addresses. One may be a rogue server redirecting clients (gateway/DNS hijack) or a misconfigured router.");
    }
  }
  if (i.ipProto == 1 && i.icmpType == 5)
    RAISE("redirect|" + i.src, Severity::Medium, "ICMP redirect", "ICMP redirect from " + i.src,
          "A host told this machine to use a different gateway. Attackers use redirects to reroute traffic through themselves; most OSes ignore them.");

  cleartext(c);
  bogon(c);
  ttlMix(c);
  dnsExtra(c, t);
  connection(c, f, flows, t);
  if (newFlow) { fanOut(c, t); beacon(c, t); }
  traffic(c, f);
  ndp(c);
  wrongPort(c);
  bruteForce(c, f, t);
  timing(c, f, t);
  duplicateIp(c);
  intel(c);
}

// ---- scans and floods ---------------------------------------------------------------------------

// synScan watches one source's SYNs over ten seconds: many ports on one host is
// a port scan, one port on many hosts is a sweep.
void FindingsEngine::synScan(const Captured& c, double t) {
  const PacketInfo& i = c.info;
  ScanState& st = scans_[i.src];
  const double window = 10.0;
  auto drop = [&](const Ev& e) {
    if (--st.pairs[e.host + "#" + std::to_string(e.port)] == 0) st.pairs.erase(e.host + "#" + std::to_string(e.port));
    auto& hp = st.hostPorts[e.host];
    if (--hp[e.port] == 0) hp.erase(e.port);
    if (hp.empty()) st.hostPorts.erase(e.host);
  };
  while (!st.ev.empty() && st.ev.front().t < t - window) { drop(st.ev.front()); st.ev.pop_front(); }
  st.ev.push_back({t, i.dst, i.dport});
  ++st.pairs[i.dst + "#" + std::to_string(i.dport)];
  ++st.hostPorts[i.dst][i.dport];
  while (st.ev.size() > kMaxHistory) { drop(st.ev.front()); st.ev.pop_front(); }
  if (st.pairs.size() < 15) return;

  std::string bestHost;
  std::size_t bestPorts = 0;
  for (auto& hp : st.hostPorts) if (hp.second.size() > bestPorts) { bestPorts = hp.second.size(); bestHost = hp.first; }
  if (bestPorts >= 12) {
    RAISE("scan|v|" + i.src + "|" + bestHost, Severity::High, "Port scan", i.src + " is scanning " + std::to_string(bestPorts) + " ports on " + bestHost,
          "Many connection attempts (SYN) to different ports of one host within " + std::to_string(static_cast<int>(window)) + " s: a vertical port scan, looking for open services.");
  } else if (st.hostPorts.size() >= 12) {
    RAISE("scan|h|" + i.src, Severity::High, "Host sweep", i.src + " is probing " + std::to_string(st.hostPorts.size()) + " hosts",
          "Connection attempts to many different hosts within " + std::to_string(static_cast<int>(window)) + " s: a horizontal scan looking for machines running one service.");
  }
}

// synFlood counts SYNs arriving at one address:port.
void FindingsEngine::synFlood(const Captured& c, double t) {
  const PacketInfo& i = c.info;
  const std::string target = i.dst + ":" + std::to_string(i.dport);
  FloodState& fs = floods_[target];
  const double window = 5.0;
  while (!fs.ev.empty() && fs.ev.front().first < t - window) {
    if (--fs.srcs[fs.ev.front().second] == 0) fs.srcs.erase(fs.ev.front().second);
    fs.ev.pop_front();
  }
  fs.ev.emplace_back(t, i.src);
  ++fs.srcs[i.src];
  while (fs.ev.size() > kMaxHistory) {
    if (--fs.srcs[fs.ev.front().second] == 0) fs.srcs.erase(fs.ev.front().second);
    fs.ev.pop_front();
  }
  if (fs.ev.size() >= 100)
    RAISE("flood|" + target, Severity::High, "SYN flood", "Possible SYN flood against " + target,
          std::to_string(fs.ev.size()) + " connection attempts from " + std::to_string(fs.srcs.size()) + " sources within 5 s. Many sources suggests spoofed addresses.");
}

// fanOut notices one host contacting an unusual number of others.
void FindingsEngine::fanOut(const Captured& c, double t) {
  const PacketInfo& i = c.info;
  if (i.ipProto < 0 || kind(i.dst).group) return;
  auto& dq = fanout_[i.src];
  dq.emplace_back(t, i.dst);
  trimFront(dq, kMaxHistory);
  while (!dq.empty() && dq.front().first < t - 60) dq.pop_front();
  if (dq.size() < 100 || dq.size() % 20 != 0) return;
  std::set<std::string> distinct;
  for (auto& e : dq) distinct.insert(e.second);
  if (distinct.size() >= 100)
    RAISE("fanout|" + i.src, Severity::Medium, "Wide fan-out", i.src + " contacted " + std::to_string(distinct.size()) + " different hosts in 60 s",
          "One machine talking to this many destinations is unusual for a workstation: scanning, a worm, or a misbehaving P2P/discovery tool.");
}

// ---- layer 2 / ARP / NDP --------------------------------------------------------------------------

// arp looks for scans and storms by sender, and for one IP address claimed by
// more than one MAC, the mark of ARP poisoning.
void FindingsEngine::arp(const Captured& c, double t) {
  const auto& d = c.raw.data;
  if (d.size() < 14 + 28) return;
  std::size_t base = 14;
  if (d[12] == 0x81 && d[13] == 0x00 && d.size() >= 18 + 28) base = 18;
  const std::uint8_t* p = d.data() + base;
  const unsigned op = fmt::be16(p + 6);
  if (op != 1 && op != 2) return;
  std::string ip = fmt::fmtV4(p + 14);
  std::string mac = fmt::fmtMac(p + 8);

  {  // ARP scan and ARP storm, by sender MAC
    if (op == 1) {
      auto& dq = arpReq_[mac];
      dq.emplace_back(t, fmt::fmtV4(p + 24));
      trimFront(dq, kMaxHistory);
      while (!dq.empty() && dq.front().first < t - 10) dq.pop_front();
      std::set<std::string> targets;
      for (auto& e : dq) targets.insert(e.second);
      if (targets.size() >= 30)
        RAISE("arpscan|" + mac, Severity::Medium, "ARP scan", mac + " asked who owns " + std::to_string(targets.size()) + " different addresses in 10 s",
              "Walking through a subnet with ARP requests is how hosts are discovered, by scanners and by malware spreading on the LAN.");
    }
    if (arpRate_[mac].add(t, 5.0) >= 100)
      RAISE("arpstorm|" + mac, Severity::Medium, "ARP storm", mac + " sent over 100 ARP packets in 5 s",
            "A flood of ARP traffic can be a poisoning attack, a broadcast loop, or a broken NIC.");
  }

  if (ip == "0.0.0.0") return;  // address probe
  auto& macs = arpMacs_[ip];
  if (macs.size() < kMaxMacs) macs.emplace(mac, c.no);
  if (macs.size() >= 2) {
    std::string list;
    for (auto& m : macs) list += (list.empty() ? "" : " and ") + m.first + " (packet #" + std::to_string(m.second) + ")";
    RAISE("arp|" + ip, Severity::High, "ARP spoofing", ip + " is claimed by " + std::to_string(macs.size()) + " different MAC addresses",
          ip + " answered as " + list + ". Either two machines share an IP address, or someone is poisoning ARP caches to intercept traffic.");
  }
}

// ndp is the IPv6 counterpart: competing router advertisements and conflicting
// neighbour advertisements.
void FindingsEngine::ndp(const Captured& c) {
  const PacketInfo& i = c.info;
  if (i.ipProto != 58) return;
  if (i.icmpType == 134) {  // router advertisement
    if (raSenders_.size() < 64) raSenders_.insert(i.src);
    if (raSenders_.size() >= 2) {
      std::string list;
      for (auto& s : raSenders_) list += (list.empty() ? "" : ", ") + s;
      RAISE("ra", Severity::Medium, "Rogue IPv6 router", "Several IPv6 routers are advertising: " + list,
            "Anyone on the link can announce themselves as the default IPv6 router and pull traffic through themselves. Check that each sender is a router you expect.");
    }
  }
  if (i.icmpType == 136 && i.payloadLen >= 16 && i.payloadOff + 16 <= c.raw.bytes().size()) {  // neighbor advertisement
    std::string target = fmt::fmtV6(c.raw.bytes().data() + i.payloadOff);
    std::string mac = fmt::fmtMac(c.raw.data.data() + 6);
    auto& m = ndpMacs_[target];
    if (m.size() < kMaxMacs) m.emplace(mac, c.no);
    if (m.size() >= 2) {
      std::string list;
      for (auto& e : m) list += (list.empty() ? "" : " and ") + e.first;
      RAISE("ndp|" + target, Severity::Medium, "IPv6 neighbor spoofing", target + " is advertised from " + std::to_string(m.size()) + " MAC addresses",
            "Advertised by " + list + ". The IPv6 equivalent of ARP spoofing, unless this is anycast or a failover pair.");
    }
  }
}

// duplicateIp catches two machines sending real traffic from one LAN address.
void FindingsEngine::duplicateIp(const Captured& c) {
  const PacketInfo& i = c.info;
  if (i.ipProto < 0 || i.v6 || c.raw.data.size() < 12 || !kind(i.src).lan) return;  // only addresses that belong on this LAN
  const std::string mac(reinterpret_cast<const char*>(c.raw.data.data() + 6), 6);
  auto& macs = ipMacs_[i.src];
  if (macs.size() < kMaxMacs || macs.count(mac)) ++macs[mac];
  if (macs.size() < 2) return;
  int solid = 0;
  for (auto& m : macs) solid += m.second >= 3;
  if (solid >= 2) {
    std::string list;
    for (auto& m : macs) list += (list.empty() ? "" : " and ") + fmt::fmtMac(reinterpret_cast<const std::uint8_t*>(m.first.data())) + " (" + std::to_string(m.second) + " packets)";
    RAISE("dupip|" + i.src, Severity::Medium, "Duplicate IP address", i.src + " sends from " + std::to_string(macs.size()) + " different MAC addresses",
          list + ". Two machines share one address (or a failover pair / bridged NIC). Duplicates cause intermittent connectivity and can be used to impersonate a host.");
  }
}

// bogon flags source addresses that no sender can legitimately have.
void FindingsEngine::bogon(const Captured& c) {
  const PacketInfo& i = c.info;
  if (i.ipProto < 0) return;
  std::string why;
  if (!i.v6) {
    const IpKind& k = kind(i.src);
    if (!k.v4) return;
    const std::uint32_t a = k.addr;
    unsigned first = a >> 24;
    if (first == 127 && !startsWith(i.dst, "127.")) why = "a loopback address";
    else if (a == 0 && i.proto != "DHCP" && i.dst != "255.255.255.255") why = "0.0.0.0";
    else if (first >= 224 && first <= 239) why = "a multicast address";
    else if (first >= 240) why = "a reserved/broadcast address";
  } else if (startsWith(lowerStr(i.src), "ff")) {
    why = "a multicast address";
  }
  if (!why.empty())
    RAISE("bogon|" + i.src, Severity::Medium, "Impossible source address", i.src + " used as a source address",
          "That is " + why + ", which can never be a real sender on a network. The packet is spoofed (often part of a flood or reflection attack) or a device is badly misconfigured.");
}

// ttlMix notices one address behaving like two operating systems.
void FindingsEngine::ttlMix(const Captured& c) {
  const PacketInfo& i = c.info;
  if (i.ipProto != 6 || i.ttl < 0 || kind(i.src).group) return;
  int cls = i.ttl <= 32 ? 32 : i.ttl <= 64 ? 64 : i.ttl <= 128 ? 128 : 255;
  auto& m = ttlClass_[i.src];
  ++m[cls];
  std::string seen;
  int solid = 0;
  for (auto& e : m) if (e.second >= 5) { ++solid; seen += (seen.empty() ? "" : " and ") + std::to_string(e.first); }
  if (solid >= 2)
    RAISE("ttl|" + i.src, Severity::Low, "Mixed TTLs", i.src + " sends TCP with different initial TTLs (" + seen + ")",
          "One machine uses one initial TTL. Two families (64 = Linux/macOS, 128 = Windows, 255 = network gear) behind one address suggest NAT, a spoofer, or two hosts sharing an IP.");
}

// ---- DNS ------------------------------------------------------------------------------------------------

// dns looks for data hidden in query names: very long or random-looking labels,
// or a great many subdomains of one domain.
void FindingsEngine::dns(const Captured& c) {
  const PacketInfo& i = c.info;
  if (i.summary.rfind("Query ", 0) != 0) return;
  std::size_t end = i.summary.find("  ", 6);
  std::string name = lowerStr(i.summary.substr(6, end == std::string::npos ? std::string::npos : end - 6));
  if (name.size() < 4 || name.size() > 253) return;
  for (const char* skip : {".local", ".arpa", "_tcp.", "_udp."}) if (name.find(skip) != std::string::npos) return;

  std::vector<std::string> labels;
  for (std::size_t pos = 0; pos <= name.size();) {
    std::size_t dot = name.find('.', pos);
    if (dot == std::string::npos) dot = name.size();
    labels.push_back(name.substr(pos, dot - pos));
    pos = dot + 1;
  }
  if (labels.size() < 3) return;  // need a subdomain under a registered name
  std::string parent = labels[labels.size() - 2] + "." + labels.back();
  std::string sub;
  std::size_t longest = 0;
  for (std::size_t k = 0; k + 2 < labels.size(); ++k) { sub += labels[k]; longest = std::max(longest, labels[k].size()); }

  DnsParent& p = dnsParents_[parent];
  if (!p.firstNo) p.firstNo = c.no;
  ++p.total;
  if (p.subs.size() < 2000) p.subs.insert(sub);
  const bool odd = longest >= 40 || name.size() >= 100 || (sub.size() >= 16 && entropy(sub) >= 3.3);
  if (odd) { ++p.suspicious; if (p.example.empty()) p.example = name.substr(0, 60); }
  if (p.suspicious >= 5 || p.subs.size() >= 60)
    report("dnstun|" + parent, Severity::Medium, "DNS tunneling", "Possible DNS tunneling to " + parent,
           std::to_string(p.suspicious) + " long or random-looking queries and " + std::to_string(p.subs.size()) + " distinct subdomains, e.g. " + p.example +
               ". Data can be smuggled out inside DNS names; legitimate CDNs and trackers can look similar.", p.firstNo, c.flowId);
}

// dnsExtra covers floods of failed lookups and possible DNS rebinding.
void FindingsEngine::dnsExtra(const Captured& c, double t) {
  const PacketInfo& i = c.info;
  if (i.proto != "DNS") return;
  if (i.dnsRcode == 3) {  // NXDOMAIN
    std::size_t n = nxdomain_[i.dst].add(t, 60.0);
    if (n >= 20)
      RAISE("nxdomain|" + i.dst, Severity::Low, "Many failed DNS lookups", i.dst + " received " + std::to_string(n) + " NXDOMAIN answers in 60 s",
            "Looking up lots of names that do not exist is typical of malware generating random domains (DGA), a broken search-domain setting, or typo-squat scanning.");
  }
  for (auto& a : i.dnsAnswers) {
    std::string name = lowerStr(a.name);
    if (name.find('.') == std::string::npos) continue;
    bool internal = false;
    for (const char* sfx : {".local", ".lan", ".home", ".internal", ".corp", ".localdomain", ".home.arpa", ".arpa", ".intranet"})
      internal |= name.size() > std::string(sfx).size() && name.compare(name.size() - std::string(sfx).size(), std::string(sfx).size(), sfx) == 0;
    if (internal) continue;
    int bit = kind(a.ip).pub ? 1 : kind(a.ip).priv ? 2 : 0;
    if (!bit) continue;
    int& st = nameState_[name];
    st |= bit;
    if (st == 3)
      RAISE("rebind|" + name, Severity::Medium, "DNS rebinding?", name + " resolved to both public and private addresses",
            "A public name that suddenly points inside your network is how DNS rebinding attacks reach internal services from a web page. Split-horizon DNS looks the same, so check whether that is expected.");
  }
}

// ---- TLS -------------------------------------------------------------------------------------------------

// tls judges what the handshake reveals: old versions, weak ciphers, and
// certificates that are expired, self-signed or for the wrong name.
void FindingsEngine::tls(const Captured& c, const Flow* f) {
  const PacketInfo& i = c.info;
  if (i.tlsNegotiated.empty() && !i.clientHello && i.certNotAfter.empty()) return;  // the common case: nothing TLS-specific to say
  const std::string server = endpoint(i, true);
  if (!i.tlsNegotiated.empty()) {
    if (i.tlsNegotiated == "SSL 3.0" || i.tlsNegotiated == "TLS 1.0" || i.tlsNegotiated == "TLS 1.1")
      RAISE("tlsver|" + server + "|" + i.tlsNegotiated, Severity::Medium, "Legacy TLS", server + " negotiated " + i.tlsNegotiated,
            "Versions before TLS 1.2 have known weaknesses and are deprecated. The server or client should be updated.");
    if (contains(i.tlsCipher, "(broken)") || contains(i.tlsCipher, "(weak)"))
      RAISE("tlscipher|" + server + "|" + i.tlsCipher, Severity::Medium, "Weak cipher", server + " negotiated " + i.tlsCipher,
            "This cipher suite is considered weak or broken.");
    else if (contains(i.tlsCipher, "no forward secrecy"))
      RAISE("tlsfs|" + server, Severity::Low, "No forward secrecy", server + " negotiated " + i.tlsCipher,
            "With RSA key exchange, recording this session now and stealing the server key later would reveal its contents.");
  }
  if (i.clientHello) {
    if (i.clientLegacyOnly)
      RAISE("legacyclient|" + i.src, Severity::Medium, "Legacy-only TLS client", i.src + " offers only outdated cipher suites",
            "This client proposes no modern (AEAD / forward-secret) ciphers, so any server that accepts it would negotiate something weak. Old software, an old embedded device, or a downgrade tool.");
    if (i.sni.empty())
      RAISE("nosni|" + endpoint(i, false), Severity::Info, "TLS without SNI", "TLS connection to " + endpoint(i, false) + " without a server name",
            "Browsers always send the server name. A connection to a bare IP address or from an old or custom client sends none, which also makes the destination harder to attribute.");
  }
  if (!i.certNotAfter.empty()) {
    std::int64_t na = 0, nb = 0, now = std::chrono::duration_cast<std::chrono::seconds>(c.raw.ts.time_since_epoch()).count();
    const std::string who = i.certSubject.empty() ? server : i.certSubject;
    const std::string key = who + "|" + i.certNotAfter;
    if (parseCertTime(i.certNotAfter, na)) {
      if (na < now)
        RAISE("cert-exp|" + key, Severity::High, "Expired certificate", "Certificate for " + who + " expired on " + prettyDate(i.certNotAfter),
              "The server presented a certificate that was already expired when this packet was captured. Clients should refuse it.");
      else if (na - now < 30 * 86400)
        RAISE("cert-soon|" + key, Severity::Medium, "Certificate expiring", "Certificate for " + who + " expires in " + std::to_string((na - now) / 86400) + " days (" + prettyDate(i.certNotAfter) + ")",
              "Renew it before it lapses.");
    }
    if (!i.certNotBefore.empty() && parseCertTime(i.certNotBefore, nb) && nb > now)
      RAISE("cert-early|" + key, Severity::Medium, "Certificate not yet valid", "Certificate for " + who + " is not valid until " + prettyDate(i.certNotBefore),
            "Either the certificate is misissued or a clock is wrong.");
    if (i.certSelfSigned)
      RAISE("cert-self|" + who, Severity::Low, "Self-signed certificate", "Self-signed certificate for " + who,
            "Issuer and subject are the same, so no authority vouches for it. Fine for lab gear, a red flag on the open internet.");
    else if (parseCertTime(i.certNotBefore, nb) && na - nb > 825LL * 86400)
      RAISE("cert-long|" + key, Severity::Low, "Long-lived certificate", "Certificate for " + who + " is valid for " + std::to_string((na - nb) / 86400) + " days",
            "Publicly trusted certificates are limited to about 13 months. A multi-year certificate is a private CA or something old, and a stolen key stays useful for years.");
    // Does the certificate belong to the name the client asked for?
    if (f && !f->sni.empty()) {
      std::vector<std::string> names = i.certSans;
      if (!i.certSubject.empty()) names.push_back(i.certSubject);
      bool ok = names.empty();
      for (auto& n : names) ok |= nameMatches(f->sni, n);
      if (!ok) {
        std::string list;
        for (std::size_t k = 0; k < names.size() && k < 4; ++k) list += (list.empty() ? "" : ", ") + names[k];
        RAISE("certname|" + std::to_string(f->id), Severity::Medium, "Certificate name mismatch", "Asked for " + f->sni + " but the certificate is for " + list,
              "The server answered with a certificate for a different name. Browsers refuse this; it happens with misconfigured virtual hosts, TLS interception proxies and man-in-the-middle attacks.");
      }
    }
  }
}

// ---- cleartext protocols and plain HTTP risks ------------------------------------------------------------

// cleartext reports unencrypted protocols and risky use of plain HTTP.
void FindingsEngine::cleartext(const Captured& c) {
  const PacketInfo& i = c.info;
  static const struct { const char* proto; Severity sev; const char* why; } kProtos[] = {
      {"Telnet", Severity::Medium, "Everything typed, passwords included, is readable on the wire. Use SSH."},
      {"FTP", Severity::Medium, "Logins and file contents are readable on the wire. Use SFTP or FTPS."},
      {"POP3", Severity::Medium, "Mail passwords and messages are readable on the wire. Use POP3S or IMAPS."},
      {"IMAP", Severity::Medium, "Mail passwords and messages are readable on the wire. Use IMAPS."},
      {"SMTP", Severity::Low, "Mail is readable on the wire unless STARTTLS is negotiated. Check that it is."},
      {"IRC", Severity::Low, "Chat and any server password are readable on the wire. Use TLS (port 6697)."},
  };
  for (auto& p : kProtos) {
    if (i.proto != p.proto) continue;
    std::string a = endpoint(i, true), b = endpoint(i, false);
    std::string pair = a < b ? a + " and " + b : b + " and " + a;
    RAISE(std::string("clear|") + p.proto + "|" + pair, p.sev, "Unencrypted protocol", std::string("Unencrypted ") + p.proto + " between " + pair, p.why);
  }
  if (i.httpLogin)
    RAISE("httplogin|" + endpoint(i, false), Severity::Medium, "Login over HTTP", "Login page requested over unencrypted HTTP from " + endpoint(i, false),
          "Whatever is submitted on this page, and the session it creates, can be read and replayed by anyone on the path. The site should redirect to HTTPS.");
  if (i.httpPasswordForm)
    RAISE("httpform|" + endpoint(i, true), Severity::Medium, "Password form over HTTP", "Password form served over unencrypted HTTP by " + endpoint(i, true),
          "The page asks for a password but nothing protects it in transit (and the page itself can be altered on the way).");
  if (i.httpSessionCookie)
    RAISE("httpcookie|" + endpoint(i, false), Severity::Medium, "Session cookie over HTTP", "Session cookie sent over unencrypted HTTP to " + endpoint(i, false),
          "Anyone who sees this cookie can take over the logged-in session without knowing the password (session hijacking).");
}

// wrongPort notices a protocol on a low port that belongs to something else.
void FindingsEngine::wrongPort(const Captured& c) {
  const PacketInfo& i = c.info;
  if (i.ipProto != 6 || !i.hasPorts) return;
  const unsigned lo = std::min(i.sport, i.dport);
  if (lo == 0 || lo > 1023) return;
  struct Rule { std::set<unsigned> ok; Severity sev; const char* expected; };
  static const std::map<std::string, Rule> rules = {
      {"SSH", {{22}, Severity::Medium, "22"}},
      {"HTTP", {{80}, Severity::Medium, "80 or 8080"}},
      {"HTTP2", {{80}, Severity::Medium, "80 or 8080"}},
      {"TLS", {{443, 465, 563, 636, 853, 989, 990, 992, 993, 995, 21, 25, 110, 143, 389, 587}, Severity::Low, "443 and the other TLS ports"}},
      {"IRC", {{194}, Severity::Medium, "6667 or 6697"}},
  };
  auto it = rules.find(i.proto);
  if (it == rules.end() || it->second.ok.count(lo)) return;
  std::string a = endpoint(i, true), b = endpoint(i, false);
  RAISE("wrongport|" + i.proto + "|" + std::to_string(lo) + "|" + (a < b ? a + b : b + a), it->second.sev, "Protocol on the wrong port",
        i.proto + " traffic on port " + std::to_string(lo) + " (normally " + it->second.expected + ")",
        "Moving a protocol onto a port that belongs to something else is a common way to slip past firewalls, or to hide a tunnel or a C2 channel in traffic that looks ordinary.");
}

// ---- connections and traffic shape ------------------------------------------------------------------------

// connection watches how TCP connections fare: refused, reset, unanswered, or
// mostly retransmission. The unanswered check runs once a second.
void FindingsEngine::connection(const Captured& c, const Flow* f, const FlowTable& flows, double t) {
  const PacketInfo& i = c.info;
  if (!f || i.ipProto != 6) return;
  const std::string& client = f->a;

  if ((i.tcpFlags & 0x04) && f->sawSyn && !f->sawSynAck && i.src == f->b) {
    int n = ++refused_[client];
    if (n >= 10)
      RAISE("refused|" + client, Severity::Low, "Many refused connections", client + " had " + std::to_string(n) + " connection attempts refused",
            "Hosts answered with a reset because nothing listens there: the signature of a port scan or sweep, or a client pointed at a dead service.");
  }
  if (i.tcpFlags & 0x04) {
    int n = ++resets_[i.src];
    if (n >= 20)
      RAISE("resets|" + i.src, Severity::Low, "Many connection resets", i.src + " sent " + std::to_string(n) + " TCP resets",
            "Resets mean connections are being refused or torn down abruptly: a firewall or IPS interfering, a crashing service, or scan traffic.");
  }
  if (i.src == f->a && (i.tcpFlags & 0x12) == 0x02) {
    auto& pending = pendingSyn_[client];
    if (pending.size() < kMaxHistory) pending.emplace(f->id, t);
  }

  auto& fr = flowRetrans_[f->id];
  ++fr.second;
  for (auto& e : c.expert) if (startsWith(e, "Retransmission")) ++fr.first;
  if (fr.first >= 15 && fr.first * 10 >= fr.second)
    RAISE("retrans|" + std::to_string(f->id), Severity::Medium, "Heavy retransmission", "Flow #" + std::to_string(f->id) + " resent " + std::to_string(fr.first) + " of " + std::to_string(fr.second) + " packets",
          "A large share of this connection is retransmission: packet loss, a congested or failing link, or a duplex mismatch between " + f->a + " and " + f->b + ".");

  if (t - lastSweep_ >= 1.0) {  // connection attempts that never got an answer
    lastSweep_ = t;
    for (auto& cl : pendingSyn_) {
      int silent = 0;
      for (auto it = cl.second.begin(); it != cl.second.end();) {
        const Flow* fl = flows.find(it->first);
        if (!fl || fl->sawSynAck || fl->reset || t - it->second > 120) { it = cl.second.erase(it); continue; }
        if (t - it->second >= 3.0) ++silent;
        ++it;
      }
      if (silent >= 10)
        report("unanswered|" + cl.first, Severity::Medium, "Unanswered connections", cl.first + " has " + std::to_string(silent) + " connection attempts nobody answered",
               "SYNs that get no reply at all mean the targets are down, a firewall silently drops them, or this host is scanning address space that is mostly empty.", c.no, c.flowId);
    }
  }
}

// beacon looks for connections repeating at suspiciously regular intervals.
void FindingsEngine::beacon(const Captured& c, double t) {
  const PacketInfo& i = c.info;
  if (i.ipProto < 0 || !i.hasPorts || !kind(i.dst).pub) return;
  switch (i.dport) { case 53: case 123: case 67: case 68: case 137: case 138: case 161: case 1900: case 5353: case 5355: return; default: break; }
  const std::string key = i.src + "|" + i.dst + "|" + std::to_string(i.dport) + (i.ipProto == 6 ? "/tcp" : "/udp");
  auto& v = beacons_[key];
  v.push_back(t);
  if (v.size() > 24) v.erase(v.begin());
  if (v.size() < 8) return;
  double sum = 0;
  std::vector<double> iv;
  for (std::size_t k = 1; k < v.size(); ++k) { iv.push_back(v[k] - v[k - 1]); sum += iv.back(); }
  double mean = sum / static_cast<double>(iv.size()), var = 0;
  for (double x : iv) var += (x - mean) * (x - mean);
  double sd = std::sqrt(var / static_cast<double>(iv.size()));
  if (mean >= 5 && mean <= 3600 && sd <= 0.1 * mean)
    RAISE("beacon|" + key, Severity::Medium, "Possible beaconing", i.src + " connects to " + i.dst + ":" + std::to_string(i.dport) + " every ~" + std::to_string(static_cast<long long>(mean + 0.5)) + " s",
          std::to_string(v.size()) + " connections at almost exactly regular intervals. Malware checks in with its controller like this; so do legitimate updaters, monitors and keep-alive clients, so check what the destination is.");
}

// traffic looks at volume and shape: bulk one-way uploads, heavy DNS and ping
// payloads that look like a tunnel.
void FindingsEngine::traffic(const Captured& c, const Flow* f) {
  const PacketInfo& i = c.info;
  if (f && (i.ipProto == 6 || i.ipProto == 17)) {
    const std::uint64_t up = f->dir[0].bytes, down = f->dir[1].bytes;
    if (up >= 5ull << 20 && up >= 20 * std::max<std::uint64_t>(1, down) && kind(f->b).pub)
      RAISE("upload|" + std::to_string(f->id), Severity::Medium, "Large one-way upload", f->a + " sent " + std::to_string(up >> 20) + " MB to " + f->b + " and got " + std::to_string(down >> 10) + " KB back",
            "Bulk data leaving the network in one direction looks like exfiltration (or a backup / upload you know about). Check what " + f->b + " is.");
  }
  const std::uint64_t wire = c.raw.wireLen ? c.raw.wireLen : c.raw.data.size();
  if (i.proto == "DNS" && i.dnsRcode < 0) {
    std::uint64_t& b = dnsBytes_[i.src];
    b += wire;
    if (b >= 300u << 10)
      RAISE("dnsvol|" + i.src, Severity::Medium, "Unusually large DNS traffic", i.src + " sent " + std::to_string(b >> 10) + " KB of DNS queries",
            "That is far more than name lookups need. DNS is a favourite covert channel because it is almost never blocked.");
  }
  if ((i.ipProto == 1 && (i.icmpType == 8 || i.icmpType == 0)) || (i.ipProto == 58 && (i.icmpType == 128 || i.icmpType == 129))) {
    const bool inRange = i.payloadOff + i.payloadLen <= c.raw.bytes().size();
    const bool big = i.payloadLen >= 256 || (i.payloadLen >= 64 && inRange && entropyBytes(c.raw.bytes().data() + i.payloadOff, i.payloadLen) >= 6.0);
    if (big) {
      const std::string key = i.src + "|" + i.dst;
      if (++icmpBig_[key] >= 5)
        RAISE("icmptun|" + key, Severity::Medium, "Possible ICMP tunnel", "Large or random-looking ping payloads between " + i.src + " and " + i.dst,
              "Normal pings carry about 32-64 predictable bytes. Big or high-entropy payloads are how tools like ptunnel and icmpsh smuggle data through firewalls that allow ping.");
    }
  }
}

// bruteForce counts failed logins, and for SSH, where failures are encrypted,
// counts very short sessions instead.
void FindingsEngine::bruteForce(const Captured& c, const Flow* f, double t) {
  const PacketInfo& i = c.info;
  std::string svc;
  const bool replies = i.proto == "FTP" || i.proto == "POP3" || i.proto == "SMTP" || i.proto == "HTTP" || i.proto == "IMAP";
  const std::string low = replies ? lowerStr(i.summary) : std::string();
  if (i.proto == "FTP" && startsWith(i.summary, "530")) svc = "FTP";
  else if (i.proto == "POP3" && startsWith(i.summary, "-ERR") && (contains(low.c_str(), "auth") || contains(low.c_str(), "login") || contains(low.c_str(), "password") || contains(low.c_str(), "invalid") || contains(low.c_str(), "denied"))) svc = "POP3";
  else if (i.proto == "SMTP" && startsWith(i.summary, "535")) svc = "SMTP";
  else if (i.proto == "HTTP" && contains(i.summary, " 401 ")) svc = "HTTP";
  else if (i.proto == "IMAP" && contains(i.summary, " NO ") && (contains(low.c_str(), "login") || contains(low.c_str(), "auth") || contains(low.c_str(), "fail") || contains(low.c_str(), "invalid"))) svc = "IMAP";
  if (!svc.empty()) {
    const std::string key = i.src + "|" + i.dst + "|" + svc;  // replies come from the server to the client
    std::size_t n = authFail_[key].add(t, 120.0);
    if (n >= 8)
      RAISE("brute|" + key, Severity::Medium, "Repeated failed logins", std::to_string(n) + " failed " + svc + " logins from " + i.dst + " against " + i.src + " in 2 minutes",
            "Someone is guessing passwords (or a client has a stale one saved). Lock the account, rate-limit the service, or block the source.");
  }
  if (f && i.ipProto == 6 && (f->pa == 22 || f->pb == 22) && (i.tcpFlags & 0x05) && f->sawSynAck && f->totalPackets() <= 60 && f->totalBytes() < 10000 &&
      countedFlows_.emplace(f->id, true).second) {
    const std::string client = f->pb == 22 ? f->a : f->b, server = f->pb == 22 ? f->b : f->a;
    auto& dq = sshShort_[client + "|" + server];
    dq.push_back(t);
    while (!dq.empty() && dq.front() < t - 120) dq.pop_front();
    trimFront(dq, kMaxHistory);
    if (dq.size() >= 10)
      RAISE("sshbf|" + client + "|" + server, Severity::Medium, "Possible SSH brute force", client + " opened " + std::to_string(dq.size()) + " short SSH sessions to " + server + " in 2 minutes",
            "Many SSH connections that open and close within a few packets, without transferring anything, look like automated password guessing.");
  }
}

// timing notes connections that wake after silence or stay open for hours.
void FindingsEngine::timing(const Captured& c, const Flow* f, double t) {
  const PacketInfo& i = c.info;
  if (!f || (i.ipProto != 6 && i.ipProto != 17)) return;
  auto it = lastSeen_.find(f->id);
  if (it != lastSeen_.end() && t - it->second >= 600 && f->totalPackets() >= 4)
    RAISE("idle|" + std::to_string(f->id), Severity::Info, "Flow resumed after idle", "Flow #" + std::to_string(f->id) + " (" + f->a + " <-> " + f->b + ") woke up after " + std::to_string(static_cast<long long>((t - it->second) / 60)) + " minutes of silence",
          "Long-dormant connections that suddenly carry data are how some backdoors and reverse shells behave. Also normal for idle SSH sessions and persistent app connections.");
  lastSeen_[f->id] = t;
  const double dur = t - secondsOf(f->first);
  if (i.ipProto == 6 && f->established && dur >= 3600 && longLived_.emplace(f->id, true).second)
    RAISE("longlived|" + std::to_string(f->id), Severity::Info, "Long-lived connection", "Flow #" + std::to_string(f->id) + " (" + f->a + " <-> " + f->b + ") has been open for " + std::to_string(static_cast<long long>(dur / 3600)) + " hours",
          "Hours-long TCP connections are normal for SSH, databases and messaging, and also how interactive backdoors stay connected. Worth knowing what this one is.");
}

// ---- data you bring: blocklist and GeoIP --------------------------------------------------------------------

// intel checks traffic against the user's blocklist and allowed countries.
void FindingsEngine::intel(const Captured& c) {
  const PacketInfo& i = c.info;
  if (blocklist_) {
    std::string label;
    auto listed = [&](const std::string& ip) -> const std::string& {
      auto it = blCache_.find(ip);
      if (it == blCache_.end()) { std::string l; it = blCache_.emplace(ip, blocklist_->matchIp(ip, l) ? l : std::string()).first; }
      return it->second;
    };
    if (i.ipProto >= 0) {
      for (const std::string* ip : {&i.src, &i.dst}) {
        const std::string& l = listed(*ip);
        if (!l.empty())
          RAISE("bl|ip|" + *ip, Severity::High, "Blocklisted address", "Traffic with " + *ip + ", which is on your blocklist", "Listed as: " + l + ".");
      }
    }
    std::vector<std::string> names;
    if (!i.sni.empty()) names.push_back(i.sni);
    if (!i.dnsName.empty()) names.push_back(i.dnsName);
    for (auto& a : i.dnsAnswers) names.push_back(a.name);
    for (auto& n : names)
      if (blocklist_->matchName(n, label)) RAISE("bl|name|" + lowerStr(n), Severity::High, "Blocklisted domain", n + " is on your blocklist", "Listed as: " + label + ".");
    if (!i.ja3.empty() && blocklist_->matchJa3(i.ja3, label))
      RAISE("bl|ja3|" + i.ja3, Severity::High, "Blocklisted TLS fingerprint", i.src + " uses a TLS client fingerprint (JA3 " + i.ja3 + ") on your blocklist", "Listed as: " + label + ".");
  }
  if (geo_ && !allowed_.empty() && i.ipProto >= 0) {
    for (const std::string* ip : {&i.src, &i.dst}) {
      if (!kind(*ip).pub) continue;
      auto it = geoCache_.find(*ip);
      if (it == geoCache_.end()) { GeoDb::Info gi; bool ok = geo_->lookup(*ip, gi); it = geoCache_.emplace(*ip, std::make_pair(ok, gi)).first; }
      if (it->second.first && !allowed_.count(it->second.second.country))
        RAISE("geo|" + *ip, Severity::Medium, "Unexpected country", "Traffic with " + *ip + " in " + it->second.second.country + (it->second.second.org.empty() ? "" : " (" + it->second.second.org + ")"),
              "That country is not in the allowed list you gave Aperture (" + std::to_string(allowed_.size()) + " allowed).");
    }
  }
}

}  // namespace aperture
