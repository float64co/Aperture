// (C) Float64 2016 MIT license

// Column lookup and counting.

#include "core/extract.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>

#include "dissect/dissectors.hpp"
#include "parse/format.hpp"

namespace aperture {
namespace {

const char* const kBuiltIn[] = {"frame.number", "frame.time", "frame.len", "ip.src", "ip.dst", "port.src", "port.dst", "proto", "info"};
constexpr std::size_t kMaxDistinct = 100000;

}  // namespace

bool parseColumns(const std::string& list, std::vector<std::string>& out, std::string& err) {
  out.clear();
  for (std::size_t from = 0; from <= list.size();) {
    std::size_t comma = list.find(',', from);
    if (comma == std::string::npos) comma = list.size();
    const std::string name = list.substr(from, comma - from);
    from = comma + 1;
    bool known = dissect::knownField(name);
    for (const char* b : kBuiltIn) known = known || name == b;
    if (!known) { err = "unknown field '" + name + "'"; return false; }
    out.push_back(name);
  }
  return !out.empty();
}

std::vector<std::string> columnValues(const std::string& column, const RawPacket& raw, const PacketInfo& i, std::uint64_t number) {
  std::vector<std::string> out;
  if (column == "frame.number") out.push_back(std::to_string(number));
  else if (column == "frame.time") {
    const long long us = std::chrono::duration_cast<std::chrono::microseconds>(raw.ts.time_since_epoch()).count();
    char b[40];
    std::snprintf(b, sizeof b, "%lld.%06lld", us / 1000000, us % 1000000);
    out.push_back(b);
  } else if (column == "frame.len") out.push_back(std::to_string(raw.wireLen));
  else if (column == "ip.src") { if (i.ipProto >= 0) out.push_back(i.src); }
  else if (column == "ip.dst") { if (i.ipProto >= 0) out.push_back(i.dst); }
  else if (column == "port.src") { if (i.hasPorts) out.push_back(std::to_string(i.sport)); }
  else if (column == "port.dst") { if (i.hasPorts) out.push_back(std::to_string(i.dport)); }
  else if (column == "proto") out.push_back(i.proto);
  else if (column == "info") out.push_back(i.summary);
  else
    for (const auto& f : i.fields)
      if (column == f.name) out.push_back(f.value);
  for (auto& v : out) {
    v = fmt::printable(v);
    std::replace(v.begin(), v.end(), '\t', ' ');  // tabs separate the columns
  }
  return out;
}

void ValueCounter::add(const std::vector<std::string>& values) {
  for (const auto& v : values) {
    auto it = counts_.find(v);
    if (it != counts_.end()) ++it->second;
    else if (counts_.size() < kMaxDistinct) counts_.emplace(v, 1);
    else ++dropped_;
  }
}

std::vector<std::pair<std::uint64_t, std::string>> ValueCounter::sorted() const {
  std::vector<std::pair<std::uint64_t, std::string>> out;
  for (const auto& kv : counts_) out.emplace_back(kv.second, kv.first);
  std::stable_sort(out.begin(), out.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
  return out;
}

}  // namespace aperture
