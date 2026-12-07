// (C) Float64 2016 MIT license

// Loading and querying the user's blocklist and GeoIP table.

#include "core/intel.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>

#include "parse/addr.hpp"
#include "parse/format.hpp"

namespace aperture {
namespace {

// lower and trim tidy up lines read from the data files.
std::string lower(std::string s) {
  for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}
std::string trim(const std::string& s) {
  std::size_t a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");
  return a == std::string::npos ? "" : s.substr(a, b - a + 1);
}

// parseCidr parses "a.b.c.d" or "a.b.c.d/n" into a network address and mask.
bool parseCidr(const std::string& text, std::uint32_t& addr, std::uint32_t& mask) {
  std::size_t sl = text.find('/');
  std::uint32_t a;
  if (!parseIpv4(text.substr(0, sl), a)) return false;
  unsigned bits = 32;
  if (sl != std::string::npos) {
    std::string b = text.substr(sl + 1);
    if (b.empty() || b.size() > 2 || !std::all_of(b.begin(), b.end(), [](char c) { return std::isdigit(static_cast<unsigned char>(c)); })) return false;
    bits = static_cast<unsigned>(std::stoul(b));
    if (bits > 32) return false;
  }
  mask = bits == 0 ? 0 : 0xffffffffu << (32 - bits);
  addr = a & mask;
  return true;
}

}  // namespace

// Blocklist::load sorts each entry into networks, IPv6 addresses, fingerprints
// or domain names according to its shape.
bool Blocklist::load(const std::string& path, std::string& err) {
  std::ifstream in(path);
  if (!in) { err = "cannot open " + path; return false; }
  std::string line;
  while (std::getline(in, line)) {
    std::string label = "blocklist";
    std::size_t hash = line.find('#');
    if (hash != std::string::npos) {
      std::string c = trim(line.substr(hash + 1));
      if (!c.empty()) label = c;
      line.resize(hash);
    }
    std::string e = lower(trim(line));
    if (e.empty()) continue;
    if (e.rfind("ja3:", 0) == 0) { ja3_[trim(e.substr(4))] = label; continue; }
    if (e.rfind("domain:", 0) == 0) { names_[trim(e.substr(7))] = label; continue; }
    if (e.rfind("ip:", 0) == 0) e = trim(e.substr(3));
    std::uint32_t a, m;
    std::uint8_t v6[16];
    if (parseCidr(e, a, m)) nets_.push_back({a, m, label});
    else if (parseIpv6(e, v6)) ips_[fmt::fmtV6(v6)] = label;
    else names_[e] = label;
  }
  return true;
}

// Blocklist::matchIp checks IPv4 against every network, IPv6 by exact address.
bool Blocklist::matchIp(const std::string& ip, std::string& label) const {
  std::uint32_t a;
  if (parseIpv4(ip, a)) {
    for (auto& n : nets_) if ((a & n.mask) == n.addr) { label = n.label; return true; }
    return false;
  }
  auto it = ips_.find(lower(ip));
  if (it == ips_.end()) return false;
  label = it->second;
  return true;
}

// Blocklist::matchName tries the name, then each parent domain.
bool Blocklist::matchName(const std::string& name, std::string& label) const {
  std::string n = lower(name);
  while (!n.empty()) {
    auto it = names_.find(n);
    if (it != names_.end()) { label = it->second; return true; }
    std::size_t dot = n.find('.');
    if (dot == std::string::npos) break;
    n = n.substr(dot + 1);
  }
  return false;
}

bool Blocklist::matchJa3(const std::string& hash, std::string& label) const {
  auto it = ja3_.find(lower(hash));
  if (it == ja3_.end()) return false;
  label = it->second;
  return true;
}

// GeoDb::load reads the CSV and sorts the ranges by start address for lookup.
bool GeoDb::load(const std::string& path, std::string& err) {
  std::ifstream in(path);
  if (!in) { err = "cannot open " + path; return false; }
  std::string line;
  while (std::getline(in, line)) {
    line = trim(line);
    if (line.empty() || line[0] == '#') continue;
    std::vector<std::string> f;
    std::size_t pos = 0;
    for (int k = 0; k < 3; ++k) {
      std::size_t c = line.find(',', pos);
      if (c == std::string::npos) break;
      f.push_back(trim(line.substr(pos, c - pos)));
      pos = c + 1;
    }
    f.push_back(trim(line.substr(pos)));  // the rest, organisation names may contain commas
    std::uint32_t a, m;
    if (f.size() < 2 || !parseCidr(f[0], a, m)) continue;  // header or junk
    Entry e;
    e.start = a;
    e.end = a | ~m;
    e.info.country = f[1];
    for (auto& c : e.info.country) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    if (f.size() >= 3) {
      e.info.asn = f[2];
      if (e.info.asn.size() > 2 && (e.info.asn[0] == 'A' || e.info.asn[0] == 'a') && (e.info.asn[1] == 'S' || e.info.asn[1] == 's')) e.info.asn = e.info.asn.substr(2);
    }
    if (f.size() >= 4) e.info.org = f[3];
    v_.push_back(std::move(e));
  }
  std::stable_sort(v_.begin(), v_.end(), [](const Entry& a, const Entry& b) { return a.start != b.start ? a.start < b.start : a.end > b.end; });
  return true;
}

// GeoDb::lookup binary-searches, then steps back a few entries so that a small
// range nested in a larger one does not hide the larger one.
bool GeoDb::lookup(const std::string& ip, Info& out) const {
  std::uint32_t a;
  if (v_.empty() || !parseIpv4(ip, a)) return false;
  auto it = std::upper_bound(v_.begin(), v_.end(), a, [](std::uint32_t x, const Entry& e) { return x < e.start; });
  for (int back = 0; it != v_.begin() && back < 16; ++back) {  // nested ranges: nearest start that still covers the address
    --it;
    if (it->end >= a) { out = it->info; return true; }
  }
  return false;
}

}  // namespace aperture
