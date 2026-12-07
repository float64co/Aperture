// (C) Float64 2016 MIT license

// NTP.

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string>
#include <vector>

#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"

namespace aperture {
namespace dissect {
// analyzeNtp decodes the fixed NTP header: version, mode, stratum and the
// reference clock id.
bool analyzeNtp(const u8* d, std::size_t n, PacketInfo& p) {
  if (p.ipProto != 17 || (p.sport != 123 && p.dport != 123) || n < 48) return false;
  unsigned li = d[0] >> 6, vn = (d[0] >> 3) & 7, mode = d[0] & 7;
  if (vn < 1 || vn > 4 || mode == 0 || mode == 6 || mode == 7) return false;
  static const char* modes[] = {"?", "symmetric active", "symmetric passive", "client", "server", "broadcast"};
  p.proto = "NTP";
  std::string refid;
  if (d[1] <= 1) refid = std::string(reinterpret_cast<const char*>(d + 12), 4);
  else refid = fmtV4(d + 12);
  p.notes.push_back(std::string("NTP v") + num(vn) + " " + modes[mode] + "  stratum " + num(d[1]));
  p.notes.push_back("  reference id " + refid + (li == 3 ? "  clock NOT synchronized" : ""));
  p.summary = std::string(modes[mode]) + " v" + num(vn) + " stratum " + num(d[1]);
  return true;
}

}  // namespace dissect
}  // namespace aperture
