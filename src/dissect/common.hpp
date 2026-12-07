// (C) Float64 2016 MIT license
#pragma once
// Small helpers every dissector uses.

#include <cctype>
#include <cstddef>
#include <cstring>
#include <string>

#include "dissect/reader.hpp"
#include "parse/decode.hpp"
#include "parse/format.hpp"

namespace aperture {
namespace dissect {

using namespace fmt;

// num is shorthand for std::to_string in the string building.
inline std::string num(unsigned long long v) { return std::to_string(v); }

// upper and lower return ASCII case-changed copies.
inline std::string upper(std::string s) {
  for (auto& c : s) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  return s;
}
inline std::string lower(std::string s) {
  for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

// startsWith reports whether the bytes begin with the C string s.
inline bool startsWith(const u8* d, std::size_t n, const char* s) {
  const std::size_t l = std::strlen(s);
  return n >= l && std::memcmp(d, s, l) == 0;
}

// onPort reports whether either end uses the port.
inline bool onPort(const PacketInfo& p, unsigned port) { return p.hasPorts && (p.sport == port || p.dport == port); }

// field records a named value that display filters can test. The count is
// capped because the packet decides how many there are.
inline void field(PacketInfo& p, const char* name, std::string value) {
  if (p.fields.size() < 64) p.fields.push_back({name, std::move(value)});
}
inline void field(PacketInfo& p, const char* name, unsigned long long value) { field(p, name, std::to_string(value)); }

}  // namespace dissect
}  // namespace aperture
