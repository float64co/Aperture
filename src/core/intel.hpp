// (C) Float64 2016 MIT license
#pragma once
// Data you bring: a blocklist (addresses, networks, domains, JA3 fingerprints) and a GeoIP/ASN table.
// Aperture ships no threat or location data of its own; both are plain text files.
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace aperture {

// One entry per line, '#' starts a comment and the comment becomes the label shown in findings:
//   203.0.113.0/24        # lab range
//   198.51.100.7
//   evil.example          # also matches www.evil.example
//   ja3:72a589da586844d7f0818ce684948eea   # a TLS client fingerprint
class Blocklist {
 public:
  bool load(const std::string& path, std::string& err);  // can be called again to add more files
  std::size_t size() const { return nets_.size() + ips_.size() + names_.size() + ja3_.size(); }
  bool matchIp(const std::string& ip, std::string& label) const;
  bool matchName(const std::string& name, std::string& label) const;  // the name itself or any parent domain
  bool matchJa3(const std::string& hash, std::string& label) const;

 private:
  struct Net { std::uint32_t addr, mask; std::string label; };
  std::vector<Net> nets_;
  std::map<std::string, std::string> ips_, names_, ja3_;
};

// CSV, IPv4 only:  cidr,country,asn,organisation     e.g.  8.8.8.0/24,US,15169,Google LLC
// A header line is ignored. The ASN may be written 15169 or AS15169.
class GeoDb {
 public:
  struct Info { std::string country, asn, org; };
  bool load(const std::string& path, std::string& err);
  bool lookup(const std::string& ip, Info& out) const;
  std::size_t size() const { return v_.size(); }

 private:
  struct Entry { std::uint32_t start, end; Info info; };
  std::vector<Entry> v_;
};

// IntelOptions carries the command-line choices to applyIntel().
// What the command line can ask for.
struct IntelOptions {
  std::vector<std::string> blocklists;  // --blocklist FILE (repeatable)
  std::string geoip;                    // --geoip FILE
  std::string allowCountries;           // --allow-countries US,GB,DE
  bool any() const { return !blocklists.empty() || !geoip.empty() || !allowCountries.empty(); }
};

}  // namespace aperture
