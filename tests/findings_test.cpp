#include <cassert>
#include <iostream>

#include "core/store.hpp"
#include "io/pcap_io.hpp"
#include "sample_traffic.hpp"

using namespace photon;

static Store build(const std::vector<sample::Frame>& frames) {
  Store st;
  for (auto& f : frames) {
    RawPacket r;
    r.data = f.data;
    r.wireLen = static_cast<std::uint32_t>(f.data.size());
    r.ts = std::chrono::system_clock::time_point{} + std::chrono::seconds(1767268800) +
           std::chrono::duration_cast<std::chrono::system_clock::duration>(std::chrono::duration<double>(f.t));
    PacketInfo i = decode(r.data.data(), r.data.size(), r.wireLen);
    st.add(std::move(r), std::move(i));
  }
  return st;
}

static const Finding* find(const Store& st, const std::string& kind, const std::string& contains = "") {
  for (auto& f : st.findings())
    if (f.kind == kind && (f.title.find(contains) != std::string::npos || f.detail.find(contains) != std::string::npos)) return &f;
  return nullptr;
}

int main() {
  Store st = build(sample::suspicious());
  for (auto& f : st.findings()) std::cout << "  [" << severityName(f.severity) << "] " << f.kind << ": " << f.title << "\n";

  const Finding* scan = find(st, "Port scan", "192.168.1.10");
  assert(scan && scan->severity == Severity::High && scan->title.find("10.66.6.6") != std::string::npos);
  assert(find(st, "Host sweep", "10.66.6.7"));
  const Finding* flood = find(st, "SYN flood", "192.168.1.10:80");
  assert(flood && flood->detail.find("sources") != std::string::npos);
  const Finding* arp = find(st, "ARP spoofing", "192.168.1.1");
  assert(arp && arp->detail.find("02:00:00:00:00:63") != std::string::npos);  // the second MAC (id 99)
  assert(find(st, "DNS tunneling", "evil-tunnel.net"));
  assert(find(st, "Expired certificate", "old.example.com"));
  assert(find(st, "Certificate expiring", "soon.example.com"));
  assert(find(st, "Certificate not yet valid", "selfie.example.com"));
  assert(find(st, "Self-signed certificate", "selfie.example.com"));
  assert(find(st, "Legacy TLS", "TLS 1.0"));
  assert(find(st, "Weak cipher", "RC4"));
  const Finding* dhcp = find(st, "Rogue DHCP");
  assert(dhcp && dhcp->title.find("192.168.1.250") != std::string::npos);
  assert(find(st, "ICMP redirect", "192.168.1.99"));
  assert(find(st, "Cleartext credential", "FTP"));
  assert(st.findingCount(Severity::High) == 7);  // scan, sweep, flood, ARP, expired cert, rogue DHCP, cleartext credential
  // each finding points at a real packet
  for (auto& f : st.findings()) assert(st.find(f.packetNo));

  // ordinary traffic must not trip the scan/flood/ARP/DNS detectors (false-positive guard)
  Store calm = build(sample::traffic());
  for (auto& f : calm.findings()) {
    assert(f.kind != "Port scan" && f.kind != "Host sweep" && f.kind != "SYN flood" && f.kind != "ARP spoofing" &&
           f.kind != "DNS tunneling" && f.kind != "Rogue DHCP");
  }
  assert(find(calm, "Cleartext credential", "HTTP Basic auth"));  // the sample does contain real cleartext logins

  // the recorded Go TLS 1.2 session shows its self-signed certificate
  {
    Store tls;
    PcapReader rd;
    std::string err;
    assert(rd.open(std::string(PHOTON_FIXTURES_DIR) + "/tls12_gcm128.pcap", err));
    RawPacket p;
    while (rd.next(p)) { PacketInfo i = decode(p.data.data(), p.data.size(), p.wireLen); tls.add(std::move(p), std::move(i)); p = RawPacket(); }
    assert(find(tls, "Self-signed certificate", "photon.test"));
  }
  std::cout << "ok\n";
}
