#include "core/intel_setup.hpp"

#include <cctype>

namespace aperture {

bool applyIntel(Store& store, const IntelOptions& opt, std::string& err) {
  if (!opt.blocklists.empty()) {
    auto bl = std::make_shared<Blocklist>();
    for (auto& f : opt.blocklists) if (!bl->load(f, err)) return false;
    store.setBlocklist(bl);
  }
  if (!opt.geoip.empty() || !opt.allowCountries.empty()) {
    if (opt.geoip.empty()) { err = "--allow-countries needs --geoip FILE"; return false; }
    auto geo = std::make_shared<GeoDb>();
    if (!geo->load(opt.geoip, err)) return false;
    if (geo->size() == 0) { err = opt.geoip + ": no usable lines (expected cidr,country,asn,org)"; return false; }
    std::set<std::string> allowed;
    std::string cur;
    for (char ch : opt.allowCountries + ",") {
      if (ch == ',' || ch == ' ') {
        if (cur.size() == 2) allowed.insert(cur);
        else if (!cur.empty()) { err = "--allow-countries wants two-letter codes like US,GB (got '" + cur + "')"; return false; }
        cur.clear();
      } else {
        cur += static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
      }
    }
    store.setGeo(geo, allowed);
  }
  return true;
}

}  // namespace aperture
