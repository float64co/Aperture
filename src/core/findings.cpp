#include "core/findings.hpp"

#include <algorithm>
#include <cmath>

#include "core/store.hpp"
#include "parse/format.hpp"

namespace photon {
namespace {

double seconds(const Captured& c) { return std::chrono::duration<double>(c.raw.ts.time_since_epoch()).count(); }

// days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm)
std::int64_t daysFromCivil(int y, unsigned m, unsigned d) {
  y -= m <= 2;
  const std::int64_t era = (y >= 0 ? y : y - 399) / 400;
  const unsigned yoe = static_cast<unsigned>(y - era * 400);
  const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
  const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return era * 146097 + static_cast<std::int64_t>(doe) - 719468;
}

bool parseCertTime(const std::string& t, std::int64_t& epoch) {  // YYYYMMDDhhmmss
  if (t.size() != 14) return false;
  auto n = [&](std::size_t a, std::size_t l) { return std::atoi(t.substr(a, l).c_str()); };
  epoch = daysFromCivil(n(0, 4), static_cast<unsigned>(n(4, 2)), static_cast<unsigned>(n(6, 2))) * 86400 + n(8, 2) * 3600 + n(10, 2) * 60 + n(12, 2);
  return true;
}

std::string prettyDate(const std::string& t) { return t.size() == 14 ? t.substr(0, 4) + "-" + t.substr(4, 2) + "-" + t.substr(6, 2) : t; }

double entropy(const std::string& s) {
  if (s.empty()) return 0;
  int freq[256] = {0};
  for (unsigned char c : s) ++freq[c];
  double e = 0;
  for (int f : freq) if (f) { double p = static_cast<double>(f) / static_cast<double>(s.size()); e -= p * std::log2(p); }
  return e;
}

std::string lowerStr(std::string s) {
  for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

}  // namespace

const char* severityName(Severity s) {
  switch (s) {
    case Severity::High: return "HIGH";
    case Severity::Medium: return "MEDIUM";
    case Severity::Low: return "LOW";
    default: return "INFO";
  }
}

std::size_t FindingsEngine::count(Severity atLeast) const {
  std::size_t n = 0;
  for (auto& f : findings_) if (f.severity >= atLeast) ++n;
  return n;
}

Finding& FindingsEngine::raise(const std::string& key, Severity sev, const std::string& kind, const std::string& title, const std::string& detail,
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
  Finding f;
  f.id = static_cast<std::uint32_t>(findings_.size() + 1);
  f.severity = sev; f.kind = kind; f.title = title; f.detail = detail; f.packetNo = pkt; f.flowId = flow;
  findings_.push_back(f);
  index_[key] = findings_.size() - 1;
  return findings_.back();
}

void FindingsEngine::observe(const Captured& c) {
  const PacketInfo& i = c.info;
  const double t = seconds(c);

  if (i.ipProto == 6 && (i.tcpFlags & 0x12) == 0x02) {  // SYN without ACK
    synScan(c, t);
    synFlood(c, t);
  }
  if (i.proto == "ARP") arp(c);
  if (i.proto == "DNS") dns(c);
  tls(c);

  for (auto& cr : i.credentials) {
    std::string dst = i.dst + (i.hasPorts ? ":" + std::to_string(i.dport) : "");
    raise("cred|" + cr.kind + "|" + dst, Severity::High, "Cleartext credential", cr.kind + " sent in cleartext to " + dst,
          "A secret travelled unencrypted and can be read by anyone on the path. Press c to see it; use the encrypted version of the protocol.", c.no, c.flowId);
  }
  if (i.proto == "DHCP" && (i.summary.find("Offer") != std::string::npos || i.summary.find("ACK") != std::string::npos)) {
    dhcpServers_.insert(i.src);
    if (dhcpServers_.size() >= 2) {
      std::string list;
      for (auto& s : dhcpServers_) list += (list.empty() ? "" : ", ") + s;
      raise("dhcp", Severity::High, "Rogue DHCP", "Several DHCP servers are answering: " + list,
            "Two or more machines are handing out addresses. One may be a rogue server redirecting clients (gateway/DNS hijack) or a misconfigured router.", c.no, c.flowId);
    }
  }
  if (i.ipProto == 1 && i.icmpType == 5)
    raise("redirect|" + i.src, Severity::Medium, "ICMP redirect", "ICMP redirect from " + i.src,
          "A host told this machine to use a different gateway. Attackers use redirects to reroute traffic through themselves; most OSes ignore them.", c.no, c.flowId);
}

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
  if (st.pairs.size() < 15) return;

  std::string bestHost;
  std::size_t bestPorts = 0;
  for (auto& hp : st.hostPorts) if (hp.second.size() > bestPorts) { bestPorts = hp.second.size(); bestHost = hp.first; }
  if (bestPorts >= 12) {
    raise("scan|v|" + i.src + "|" + bestHost, Severity::High, "Port scan", i.src + " is scanning " + std::to_string(bestPorts) + " ports on " + bestHost,
          "Many connection attempts (SYN) to different ports of one host within " + std::to_string(static_cast<int>(window)) + " s: a vertical port scan, looking for open services.", c.no, c.flowId);
  } else if (st.hostPorts.size() >= 12) {
    raise("scan|h|" + i.src, Severity::High, "Host sweep", i.src + " is probing " + std::to_string(st.hostPorts.size()) + " hosts",
          "Connection attempts to many different hosts within " + std::to_string(static_cast<int>(window)) + " s: a horizontal scan looking for machines running one service.", c.no, c.flowId);
  }
}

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
  if (fs.ev.size() >= 100)
    raise("flood|" + target, Severity::High, "SYN flood", "Possible SYN flood against " + target,
          std::to_string(fs.ev.size()) + " connection attempts from " + std::to_string(fs.srcs.size()) + " sources within 5 s. Many sources suggests spoofed addresses.", c.no, c.flowId);
}

void FindingsEngine::arp(const Captured& c) {
  const auto& d = c.raw.data;
  if (d.size() < 14 + 28) return;
  std::size_t base = 14;
  if (d[12] == 0x81 && d[13] == 0x00 && d.size() >= 18 + 28) base = 18;
  const std::uint8_t* p = d.data() + base;
  if (fmt::be16(p + 6) != 1 && fmt::be16(p + 6) != 2) return;
  std::string ip = fmt::fmtV4(p + 14);
  if (ip == "0.0.0.0") return;  // address probe
  std::string mac = fmt::fmtMac(p + 8);
  auto& macs = arpMacs_[ip];
  macs.emplace(mac, c.no);
  if (macs.size() >= 2) {
    std::string list;
    for (auto& m : macs) list += (list.empty() ? "" : " and ") + m.first + " (packet #" + std::to_string(m.second) + ")";
    raise("arp|" + ip, Severity::High, "ARP spoofing", ip + " is claimed by " + std::to_string(macs.size()) + " different MAC addresses",
          ip + " answered as " + list + ". Either two machines share an IP address, or someone is poisoning ARP caches to intercept traffic.", c.no, c.flowId);
  }
}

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
    raise("dnstun|" + parent, Severity::Medium, "DNS tunneling", "Possible DNS tunneling to " + parent,
          std::to_string(p.suspicious) + " long or random-looking queries and " + std::to_string(p.subs.size()) + " distinct subdomains, e.g. " + p.example +
              ". Data can be smuggled out inside DNS names; legitimate CDNs and trackers can look similar.", p.firstNo, c.flowId);
}

void FindingsEngine::tls(const Captured& c) {
  const PacketInfo& i = c.info;
  const std::string server = i.src + (i.hasPorts ? ":" + std::to_string(i.sport) : "");
  if (!i.tlsNegotiated.empty()) {
    if (i.tlsNegotiated == "SSL 3.0" || i.tlsNegotiated == "TLS 1.0" || i.tlsNegotiated == "TLS 1.1")
      raise("tlsver|" + server + "|" + i.tlsNegotiated, Severity::Medium, "Legacy TLS", server + " negotiated " + i.tlsNegotiated,
            "Versions before TLS 1.2 have known weaknesses and are deprecated. The server or client should be updated.", c.no, c.flowId);
    if (i.tlsCipher.find("(broken)") != std::string::npos || i.tlsCipher.find("(weak)") != std::string::npos)
      raise("tlscipher|" + server + "|" + i.tlsCipher, Severity::Medium, "Weak cipher", server + " negotiated " + i.tlsCipher,
            "This cipher suite is considered weak or broken.", c.no, c.flowId);
    else if (i.tlsCipher.find("no forward secrecy") != std::string::npos)
      raise("tlsfs|" + server, Severity::Low, "No forward secrecy", server + " negotiated " + i.tlsCipher,
            "With RSA key exchange, recording this session now and stealing the server key later would reveal its contents.", c.no, c.flowId);
  }
  if (!i.certNotAfter.empty()) {
    std::int64_t na = 0, nb = 0, now = std::chrono::duration_cast<std::chrono::seconds>(c.raw.ts.time_since_epoch()).count();
    const std::string who = i.certSubject.empty() ? server : i.certSubject;
    const std::string key = who + "|" + i.certNotAfter;
    if (parseCertTime(i.certNotAfter, na)) {
      if (na < now)
        raise("cert-exp|" + key, Severity::High, "Expired certificate", "Certificate for " + who + " expired on " + prettyDate(i.certNotAfter),
              "The server presented a certificate that was already expired when this packet was captured. Clients should refuse it.", c.no, c.flowId);
      else if (na - now < 30 * 86400)
        raise("cert-soon|" + key, Severity::Medium, "Certificate expiring", "Certificate for " + who + " expires in " + std::to_string((na - now) / 86400) + " days (" + prettyDate(i.certNotAfter) + ")",
              "Renew it before it lapses.", c.no, c.flowId);
    }
    if (!i.certNotBefore.empty() && parseCertTime(i.certNotBefore, nb) && nb > now)
      raise("cert-early|" + key, Severity::Medium, "Certificate not yet valid", "Certificate for " + who + " is not valid until " + prettyDate(i.certNotBefore),
            "Either the certificate is misissued or a clock is wrong.", c.no, c.flowId);
    if (i.certSelfSigned)
      raise("cert-self|" + who, Severity::Low, "Self-signed certificate", "Self-signed certificate for " + who,
            "Issuer and subject are the same, so no authority vouches for it. Fine for lab gear, a red flag on the open internet.", c.no, c.flowId);
  }
}

}  // namespace photon
