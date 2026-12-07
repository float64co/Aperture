// (C) Float64 2016 MIT license

// Tests for the security heuristics. Detecting attacks matters, and so does
// staying quiet on ordinary traffic, so both are checked.

#include <cassert>
#include <iostream>

#include "core/store.hpp"
#include <fstream>

#include "core/flow_analysis.hpp"
#include "core/intel_setup.hpp"
#include "io/pcap_io.hpp"
#include "sample_traffic.hpp"

using namespace aperture;

// build loads scripted frames into a Store.
static Store build(const std::vector<sample::Frame>& frames) {
  Store st;
  for (auto& f : frames) {
    RawPacket r;
    r.data = f.data;
    r.wireLen = f.wire ? f.wire : static_cast<std::uint32_t>(f.data.size());
    r.ts = std::chrono::system_clock::time_point{} + std::chrono::seconds(1767268800) +
           std::chrono::duration_cast<std::chrono::system_clock::duration>(std::chrono::duration<double>(f.t));
    PacketInfo i = decode(r.data.data(), r.data.size(), r.wireLen);
    st.add(std::move(r), std::move(i));
  }
  return st;
}

// find looks up a finding by kind and, optionally, title text.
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
  // ---- second wave ----
  assert(find(st, "Unencrypted protocol", "Telnet")->severity == Severity::Medium);
  assert(find(st, "Unencrypted protocol", "POP3") && find(st, "Unencrypted protocol", "IMAP") && find(st, "Unencrypted protocol", "FTP"));
  assert(find(st, "Login over HTTP", "10.2.2.4") && find(st, "Password form over HTTP", "10.2.2.4") && find(st, "Session cookie over HTTP", "10.2.2.4"));
  assert(find(st, "Wide fan-out", "192.168.1.60"));
  assert(find(st, "Unanswered connections", "192.168.1.61"));
  assert(find(st, "Many refused connections", "192.168.1.62"));
  assert(find(st, "Many connection resets", "192.168.1.63"));
  assert(find(st, "Heavy retransmission", "19 of"));
  assert(find(st, "Impossible source address", "127.0.0.5"));
  assert(find(st, "Mixed TTLs", "10.70.0.1"));
  assert(find(st, "Duplicate IP address", "192.168.1.77"));
  assert(find(st, "Many failed DNS lookups", "192.168.1.20"));
  assert(find(st, "DNS rebinding?", "rebind.example.org"));
  assert(find(st, "Unusually large DNS traffic", "192.168.1.30"));
  assert(find(st, "Legacy-only TLS client", "192.168.1.10"));
  assert(find(st, "TLS without SNI", "203.0.113.51"));
  assert(find(st, "Certificate name mismatch", "wanted.example") && find(st, "Certificate name mismatch", "other.example"));
  assert(find(st, "Long-lived certificate", "long.example"));
  assert(find(st, "Possible beaconing", "198.51.100.7") && find(st, "Possible beaconing", "30 s"));
  assert(find(st, "Large one-way upload", "203.0.113.99"));
  assert(find(st, "Possible ICMP tunnel", "203.0.113.77"));
  assert(find(st, "Rogue IPv6 router", "fe80::2"));
  assert(find(st, "IPv6 neighbor spoofing", "2001:db8::10"));
  assert(find(st, "ARP scan", "02:00:00:00:00:09") && find(st, "ARP storm", "02:00:00:00:00:0a"));
  assert(find(st, "Protocol on the wrong port", "SSH") && find(st, "Protocol on the wrong port", "HTTP") && find(st, "Protocol on the wrong port", "IRC"));
  assert(find(st, "Repeated failed logins", "FTP") && find(st, "Possible SSH brute force", "192.168.1.51"));
  assert(find(st, "Flow resumed after idle", "192.168.1.52") && find(st, "Long-lived connection", "192.168.1.52"));
  // Info-level findings never count towards the "needs attention" badge
  assert(st.findingCount(Severity::Medium) < st.findings().size());
  assert(st.findingCount(Severity::High) == 7);

  // each finding points at a real packet
  for (auto& f : st.findings()) assert(st.find(f.packetNo));

  // ordinary traffic must not trip the scan/flood/ARP/DNS detectors (false-positive guard)
  Store calm = build(sample::traffic());
  for (auto& f : calm.findings()) {
    assert(f.kind != "Port scan" && f.kind != "Host sweep" && f.kind != "SYN flood" && f.kind != "ARP spoofing" &&
           f.kind != "DNS tunneling" && f.kind != "Rogue DHCP");
  }
  assert(find(calm, "Cleartext credential", "HTTP Basic auth"));  // the sample does contain real cleartext logins
  // The calm sample is still ordinary traffic: only cleartext-protocol notices, never an attack-shaped finding.
  for (auto& f : calm.findings())
    assert(f.kind == "Cleartext credential" || f.kind == "Unencrypted protocol");
  assert(find(calm, "Unencrypted protocol", "FTP") && find(calm, "Unencrypted protocol", "IRC"));

  // the recorded Go TLS 1.2 session shows its self-signed certificate
  {
    Store tls;
    PcapReader rd;
    std::string err;
    assert(rd.open(std::string(APERTURE_FIXTURES_DIR) + "/tls12_gcm128.pcap", err));
    RawPacket p;
    while (rd.next(p)) { PacketInfo i = decode(p.data.data(), p.data.size(), p.wireLen); tls.add(std::move(p), std::move(i)); p = RawPacket(); }
    assert(find(tls, "Self-signed certificate", "aperture.test"));
  }
  // ---- the recorded real TLS sessions raise no attack-shaped findings (only the self-signed notice)
  for (const char* fx : {"tls13_aes128", "h2_tls13", "tls12_chacha", "http1_post"}) {
    Store real;
    PcapReader rd;
    std::string err;
    assert(rd.open(std::string(APERTURE_FIXTURES_DIR) + "/" + fx + ".pcap", err));
    RawPacket p;
    while (rd.next(p)) { PacketInfo i = decode(p.data.data(), p.data.size(), p.wireLen); real.add(std::move(p), std::move(i)); p = RawPacket(); }
    for (auto& f : real.findings()) assert(f.severity <= Severity::Low || f.kind == "Cleartext credential");
  }

  // ---- findings that need decryption: cookie flags and secrets in URLs, over HTTP/1.1 and HTTP/2
  for (const char* fx : {"tls13_cookies", "h2_cookies"}) {
    Store dec;
    PcapReader rd;
    std::string err;
    assert(rd.open(std::string(APERTURE_FIXTURES_DIR) + "/" + fx + ".pcap", err));
    RawPacket p;
    while (rd.next(p)) { PacketInfo i = decode(p.data.data(), p.data.size(), p.wireLen); dec.add(std::move(p), std::move(i)); p = RawPacket(); }
    std::size_t before = dec.findings().size();
    FlowAnalyzer fa;
    assert(fa.loadKeyLog(std::string(APERTURE_FIXTURES_DIR) + "/" + fx + ".keys", err));
    fa.pump(dec);
    assert(dec.findings().size() > before);
    assert(find(dec, "Cookie without Secure", "sessionid"));        // set without Secure
    assert(find(dec, "Cookie without HttpOnly", "sessionid"));      // and without HttpOnly
    for (auto& f : dec.findings()) {                                // sid does it right, theme is not a session cookie
      assert(!(f.kind.rfind("Cookie without", 0) == 0 && (f.title.find("'sid'") != std::string::npos || f.title.find("'theme'") != std::string::npos)));
    }
    assert(std::string(fx) != "tls13_cookies" || find(dec, "Secret in URL", "inside TLS"));
    for (auto& f : dec.findings()) assert(st.find(0) == nullptr || dec.find(f.packetNo));
  }
  // without the key log, none of that is visible
  {
    Store enc;
    PcapReader rd;
    std::string err;
    assert(rd.open(std::string(APERTURE_FIXTURES_DIR) + "/tls13_cookies.pcap", err));
    RawPacket p;
    while (rd.next(p)) { PacketInfo i = decode(p.data.data(), p.data.size(), p.wireLen); enc.add(std::move(p), std::move(i)); p = RawPacket(); }
    FlowAnalyzer none;
    none.pump(enc);
    assert(!find(enc, "Cookie without Secure") && !find(enc, "Secret in URL"));
  }

  // ---- blocklist and GeoIP, from files you supply
  {
    const std::string dir = std::string(APERTURE_TMP_DIR);
    pb::Bytes hello = pb::tlsClientHello("ja3.example");
    std::string ja3 = decode(pb::tcp4("10.0.0.1", "203.0.113.200", 50000, 443, 0x18, 1, 1, hello).data(), pb::tcp4("10.0.0.1", "203.0.113.200", 50000, 443, 0x18, 1, 1, hello).size()).ja3;
    assert(ja3.size() == 32);
    std::ofstream(dir + "/block.txt") << "# test list\n198.51.100.0/24   # lab range\n203.0.113.9\nevil.test   # bad domain\nja3:" << ja3 << "   # known bad client\n";
    std::ofstream(dir + "/geo.csv") << "cidr,country,asn,org\n203.0.113.0/24,XX,AS64500,TestNet, Inc\n198.51.100.0/24,US,64501,Fine Corp\n192.0.2.0/24,GB,64502,Elsewhere\n";

    Store bs;
    IntelOptions io;
    io.blocklists = {dir + "/block.txt"};
    io.geoip = dir + "/geo.csv";
    io.allowCountries = "us, gb";
    std::string err;
    assert(applyIntel(bs, io, err));
    auto feed = [&](const pb::Bytes& frame, double t) {
      RawPacket r;
      r.data = frame;
      r.wireLen = static_cast<std::uint32_t>(frame.size());
      r.ts = std::chrono::system_clock::time_point{} + std::chrono::seconds(1767268800) + std::chrono::milliseconds(static_cast<int>(t * 1000));
      PacketInfo i = decode(r.data.data(), r.data.size(), r.wireLen);
      bs.add(std::move(r), std::move(i));
    };
    feed(pb::tcp4("10.0.0.1", "198.51.100.77", 50001, 80, 0x02, 1, 0), 0.0);                              // blocklisted CIDR (and allowed country US)
    feed(pb::udp4("10.0.0.1", "10.0.0.53", 40000, 53, pb::dnsQuery(5, "www.evil.test")), 0.1);            // blocklisted domain via parent
    feed(pb::tcp4("10.0.0.1", "203.0.113.200", 50000, 443, 0x18, 1, 1, hello), 0.2);                       // blocklisted JA3, and country XX not allowed
    feed(pb::tcp4("10.0.0.1", "192.0.2.10", 50002, 443, 0x02, 1, 0), 0.3);                                 // allowed country GB: nothing to say
    feed(pb::tcp4("10.0.0.1", "203.0.113.9", 50003, 443, 0x02, 1, 0), 0.4);                                // blocklisted single address
    assert(find(bs, "Blocklisted address", "198.51.100.77") && find(bs, "Blocklisted address", "lab range"));
    assert(find(bs, "Blocklisted address", "203.0.113.9"));
    assert(find(bs, "Blocklisted domain", "www.evil.test") && find(bs, "Blocklisted domain", "bad domain"));
    assert(find(bs, "Blocklisted TLS fingerprint", ja3) && find(bs, "Blocklisted TLS fingerprint", "known bad client"));
    assert(find(bs, "Unexpected country", "XX") && find(bs, "Unexpected country", "TestNet, Inc"));
    assert(!find(bs, "Unexpected country", "192.0.2.10") && !find(bs, "Unexpected country", "198.51.100.77"));
    // country and ASN filters
    std::string ferr;
    assert(bs.setFilter("country XX", ferr) && bs.visible().size() == 2);  // the JA3 packet and the single-address packet
    assert(bs.setFilter("country gb", ferr) && bs.visible().size() == 1);
    assert(bs.setFilter("asn 64501", ferr) && bs.visible().size() == 1 && bs.setFilter("asn AS64500", ferr) && bs.visible().size() == 2);
    assert(!bs.setFilter("country", ferr) && !ferr.empty());
    // bad inputs are refused with a message, not ignored
    Store bad;
    IntelOptions b1;
    b1.blocklists = {dir + "/missing.txt"};
    assert(!applyIntel(bad, b1, err) && !err.empty());
    IntelOptions b2;
    b2.allowCountries = "US";
    assert(!applyIntel(bad, b2, err) && err.find("--geoip") != std::string::npos);
    IntelOptions b3;
    b3.geoip = dir + "/geo.csv";
    b3.allowCountries = "USA";
    assert(!applyIntel(bad, b3, err) && err.find("two-letter") != std::string::npos);
  }
  std::cout << "ok\n";
}
