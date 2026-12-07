// (C) Float64 2016 MIT license
#pragma once
// Display/capture filter language. Examples:
//   tcp and port 443          dns or (udp and port 5353)
//   host 10.0.0.2 and not arp src net 192.168.0.0/16
//   http and contains "password"        len > 1000       flag syn,ack
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "parse/decode.hpp"

namespace aperture {

// Everything a filter may look at for one packet.
struct FilterTarget {
  const PacketInfo* info = nullptr;
  const std::uint8_t* data = nullptr;
  std::size_t len = 0;
  std::uint32_t wireLen = 0;
  std::uint64_t no = 0;
  std::uint32_t flowId = 0;
  bool marked = false;
  const std::vector<std::string>* expert = nullptr;
  const std::string* comment = nullptr;  // user annotation on the packet
  std::function<std::string(const std::string&)> nameOf;  // ip -> hostname ("" if unknown); may be empty
  std::function<std::string(const std::string&)> countryOf, asnOf;  // GeoIP lookups; may be empty
};

// FNode is one node of a parsed filter expression. And, Or and Not use the child
// pointers; every other kind is a leaf that tests a single property, using
// whichever of the remaining fields that kind needs.
struct FNode {
  enum Kind { And, Or, Not, True, Proto, Port, Host, Net, Mac, Len, Ttl, Contains, Name, Flag, Flow, Marked, Expert, Comment, Country, Asn, Field };
  enum Dir { Any, Src, Dst };
  Kind kind = True;
  std::shared_ptr<FNode> a, b;
  std::string text;     // proto name / host / needle (lower-case)
  Dir dir = Any;
  unsigned lo = 0, hi = 0;  // port range, flag mask, flow id, len/ttl value (lo)
  char op = '=';            // = ! < > l(<=) g(>=); for a Field also c(contains) or ?(present)
  std::string value;        // what a Field is compared with (lower-case)
  std::uint32_t netAddr = 0, netMask = 0;
};

// Filter is a compiled expression. It is immutable once built, so one instance
// can safely be shared between the capture thread and the UI.
class Filter {
 public:
  // Empty expression compiles to "match everything". On failure returns nullptr and sets err.
  static std::shared_ptr<Filter> compile(const std::string& expr, std::string& err);

  bool matches(const FilterTarget& t) const;
  const std::shared_ptr<FNode>& root() const { return root_; }
  const std::string& text() const { return text_; }

 private:
  std::shared_ptr<FNode> root_;
  std::string text_;
};

// Preset is a named filter offered in the picker (the P key).
struct Preset {
  std::string name, expr;
};
// File format: "name: expression" per line, '#' starts a comment. Invalid lines are reported in `errors`.
std::vector<Preset> loadPresets(const std::string& path, std::vector<std::string>& errors);

}  // namespace aperture
