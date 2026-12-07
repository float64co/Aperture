// (C) Float64 2016 MIT license
#pragma once
// Pulling named values out of packets, for --fields and --count.
//
// A column is a dissector field (dns.qname) or one of the packet's own facts:
// frame.number, frame.time, frame.len, ip.src, ip.dst, port.src, port.dst,
// proto and info.

#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "capture/capture_source.hpp"
#include "parse/decode.hpp"

namespace aperture {

// parseColumns splits a comma-separated list and rejects unknown names.
bool parseColumns(const std::string& list, std::vector<std::string>& out, std::string& err);

// columnValues returns every value of a column in one packet, made safe to print.
std::vector<std::string> columnValues(const std::string& column, const RawPacket& raw, const PacketInfo& info, std::uint64_t number);

// ValueCounter tallies the values of one column.
class ValueCounter {
 public:
  void add(const std::vector<std::string>& values);
  // sorted returns (count, value), most frequent first.
  std::vector<std::pair<std::uint64_t, std::string>> sorted() const;
  std::uint64_t dropped() const { return dropped_; }  // new values refused once full

 private:
  std::map<std::string, std::uint64_t> counts_;
  std::uint64_t dropped_ = 0;
};

}  // namespace aperture
