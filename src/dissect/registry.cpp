// (C) Float64 2016 MIT license

// Choosing a dissector for a payload.
//
// The table is tried from the top and the first to accept wins, so protocols
// that can only be told apart by order are listed here in that order:
// port-specific binary protocols, then those recognisable from their first
// bytes, and the looser text and TLS checks last.

#include <algorithm>
#include <cctype>
#include <iterator>
#include <string>
#include <vector>

#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"
#include "parse/analyze.hpp"

namespace aperture {
namespace dissect {
namespace {

// Entry is one row of the table.
struct Entry {
  int ipProto;      // 6 TCP, 17 UDP
  bool (*run)(const u8* d, std::size_t n, PacketInfo& p, std::size_t& textOff);
  bool strings;     // also pull readable text out of the payload afterwards
};

// plain adapts the usual form of dissector to the table's.
template <Fn F>
bool plain(const u8* d, std::size_t n, PacketInfo& p, std::size_t&) { return F(d, n, p); }

bool dns(const u8* d, std::size_t n, PacketInfo& p, std::size_t&) {
  return (onPort(p, 53) || onPort(p, 5353) || onPort(p, 5355)) && analyzeDns(d, n, p);
}

// tcpDns strips the length that precedes each message on TCP.
bool tcpDns(const u8* d, std::size_t n, PacketInfo& p, std::size_t&) {
  if (!onPort(p, 53) || n < 14) return false;
  const std::size_t len = be16(d);
  return len >= 12 && analyzeDns(d + 2, std::min(len, n - 2), p);
}

bool dhcp(const u8* d, std::size_t n, PacketInfo& p, std::size_t&) { return (p.sport == 67 || p.sport == 68) && analyzeDhcp(d, n, p); }

bool ssdp(const u8* d, std::size_t n, PacketInfo& p, std::size_t& textOff) {
  if (!(onPort(p, 1900) && looksHttp(d, n))) return false;
  textOff = analyzeHttp(d, n, p, "SSDP");
  return true;
}

bool http(const u8* d, std::size_t n, PacketInfo& p, std::size_t& textOff) {
  if (!looksHttp(d, n)) return false;
  textOff = analyzeHttp(d, n, p, "HTTP");
  const bool response = startsWith(d, n, "HTTP/");
  if (response && textOff < n) {  // a password field in a page served over HTTP
    const std::string body = lower(std::string(reinterpret_cast<const char*>(d + textOff), std::min<std::size_t>(n - textOff, 8192)));
    if (body.find("type=\"password\"") != std::string::npos || body.find("type='password'") != std::string::npos || body.find("type=password") != std::string::npos)
      p.httpPasswordForm = true;
  }
  if (!response && textOff < n)
    scanFormCreds(std::string(reinterpret_cast<const char*>(d + textOff), std::min<std::size_t>(n - textOff, 4096)), p);
  // query-string secrets, e.g. GET /login?user=a&password=b
  const std::size_t q = p.summary.find('?');
  if (q != std::string::npos) {
    const std::size_t sp = p.summary.find(' ', q);
    scanFormCreds(p.summary.substr(q + 1, sp == std::string::npos ? std::string::npos : sp - q - 1), p);
  }
  return true;
}

bool ssh(const u8* d, std::size_t n, PacketInfo& p, std::size_t&) {
  if (!startsWith(d, n, "SSH-")) return false;
  std::string banner(reinterpret_cast<const char*>(d), std::min<std::size_t>(n, 255));
  banner = banner.substr(0, banner.find_first_of("\r\n"));
  p.proto = "SSH";
  p.summary = banner;
  p.notes.push_back("SSH version banner: " + banner);
  field(p, "ssh.banner", banner);
  return true;
}

bool tls(const u8* d, std::size_t n, PacketInfo& p, std::size_t&) {
  if (!looksTls(d, n)) return false;
  analyzeTls(d, n, p);
  return true;
}

const Entry kTable[] = {
    {17, plain<analyzeSnmp>, false},
    {17, plain<analyzeKerberos>, false},
    {17, plain<analyzeStun>, false},
    {17, plain<analyzeSip>, true},
    {17, dns, false},
    {17, dhcp, false},
    {17, ssdp, true},
    {17, plain<analyzeNtp>, false},
    {17, plain<analyzeQuic>, false},
    {6, plain<analyzeSip>, true},
    {6, tcpDns, false},
    {6, plain<analyzeKerberos>, false},
    {6, plain<analyzeLdap>, false},
    {6, plain<analyzeRdp>, false},
    {6, plain<analyzePgsql>, false},
    {6, plain<analyzeMysql>, false},
    {6, plain<analyzeRedis>, false},
    {6, plain<analyzeStun>, false},
    {6, http, true},
    {6, ssh, false},
    {6, plain<analyzeHttp2>, false},
    {6, plain<analyzeSmb>, false},
    {6, plain<analyzeMqtt>, false},
    {6, plain<analyzeLineProto>, false},
    {6, plain<analyzeIrc>, false},  // the messages are already spelled out in the notes
    {6, tls, true},
};

// Every field name a dissector can produce. examples/README.md lists them too.
const char* const kFields[] = {
    "cdp.device", "cdp.platform", "cdp.port", "cdp.software", "dhcp.hostname", "dhcp.type", "dns.answer", "dns.id", "dns.qname", "dns.qtype",
    "dns.rcode", "dns.time", "http.time", "tcp.rtt", "ftp.line", "http.content_type", "http.host", "http.method", "http.referer", "http.server", "http.status",
    "http.uri", "http.useragent", "icmp.orig_dport", "icmp.orig_dst", "icmp.orig_src", "icmp.type", "imap.line", "irc.command",
    "kerberos.cname", "kerberos.error", "kerberos.realm", "kerberos.sname", "kerberos.type", "ldap.dn", "ldap.op", "ldap.result",
    "lldp.chassis", "lldp.description", "lldp.port", "lldp.portdesc", "lldp.system", "mqtt.topic", "mqtt.type", "mysql.error",
    "mysql.query", "mysql.user", "mysql.version", "pgsql.database", "pgsql.error", "pgsql.query", "pgsql.user", "pop3.line",
    "rdp.security", "rdp.type", "rdp.user", "redis.command", "redis.error", "redis.key", "sip.callid", "sip.from", "sip.method",
    "sip.status", "sip.to", "sip.useragent", "smb.command", "smtp.line", "snmp.community", "snmp.oid", "snmp.pdu",
    "snmp.version", "ssh.banner", "stun.error", "stun.mapped", "stun.software", "stun.type", "stun.username", "telnet.line",
    "tls.cipher", "tls.issuer", "tls.ja3", "tls.sni", "tls.subject", "tls.version"};

// extractStrings collects runs of printable text, like strings(1), skipping runs
// with too few letters to mean anything.
void extractStrings(const u8* d, std::size_t n, PacketInfo& p) {
  const std::size_t kMin = 5, kMaxStrings = 100, kMaxLen = 600;
  std::string run;
  auto flush = [&] {
    if (run.size() >= kMin && p.strings.size() < kMaxStrings) {
      int letters = 0;
      for (char ch : run) letters += std::isalpha(static_cast<unsigned char>(ch)) ? 1 : 0;
      if (letters >= 3) p.strings.push_back(run.size() > kMaxLen ? run.substr(0, kMaxLen) + "..." : run);
    }
    run.clear();
  };
  for (std::size_t i = 0; i < n; ++i) {
    const u8 c = d[i];
    if ((c >= 0x20 && c < 0x7f) || c == '\t') run += static_cast<char>(c);
    else flush();
  }
  flush();
}

}  // namespace

std::vector<std::string> fieldNames() { return std::vector<std::string>(std::begin(kFields), std::end(kFields)); }

bool knownField(const std::string& name) {
  for (const char* f : kFields)
    if (name == f) return true;
  return false;
}

}  // namespace dissect

// analyzePayload identifies the application protocol of one payload.
void analyzePayload(const std::uint8_t* pl, std::size_t pn, PacketInfo& p) {
  using namespace dissect;
  if (pn == 0) return;
  std::size_t textOff = 0;
  bool wantStrings = true;

  std::size_t printable = 0;
  for (std::size_t i = 0; i < pn; ++i) printable += (pl[i] >= 0x20 && pl[i] < 0x7f) || pl[i] == '\r' || pl[i] == '\n' || pl[i] == '\t';
  p.notes.push_back("Payload: " + num(pn) + " bytes, " + num(printable * 100 / pn) + "% printable");

  bool claimed = false;
  for (const Entry& e : kTable)
    if (e.ipProto == p.ipProto && e.run(pl, pn, p, textOff)) {
      claimed = true;
      wantStrings = e.strings;
      break;
    }
  // The facts other parts of Aperture already keep are also filter fields.
  if (!p.sni.empty()) field(p, "tls.sni", p.sni);
  if (!p.tlsNegotiated.empty()) field(p, "tls.version", p.tlsNegotiated);
  if (!p.tlsCipher.empty()) field(p, "tls.cipher", p.tlsCipher);
  if (!p.ja3.empty()) field(p, "tls.ja3", p.ja3);
  if (!p.certSubject.empty()) field(p, "tls.subject", p.certSubject);
  if (!p.certIssuer.empty()) field(p, "tls.issuer", p.certIssuer);

  if (claimed && p.proto == "TLS" && pl[0] == 23) {
    p.notes.push_back("Encrypted application data: no readable text");
    wantStrings = false;
  }
  if (!claimed && p.ipProto == 6 && printable * 100 / pn < 30 && pn > 64) p.notes.push_back("Mostly binary: likely encrypted or compressed");

  if (wantStrings && textOff < pn) extractStrings(pl + textOff, pn - textOff, p);
  for (auto& c : p.credentials) p.notes.push_back("!! CLEARTEXT CREDENTIAL (" + c.kind + "): " + c.detail);
}

}  // namespace aperture
