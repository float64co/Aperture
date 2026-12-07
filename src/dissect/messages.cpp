// (C) Float64 2016 MIT license

// Message boundaries for each TCP protocol, and the assembler that uses them.

#include "dissect/messages.hpp"

#include <algorithm>
#include <cstdlib>

#include "dissect/ber.hpp"
#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"
#include "parse/analyze.hpp"

namespace aperture {
namespace dissect {
namespace {

// headerBlock sizes HTTP and SIP messages: the headers, plus the body when its
// length is given and small enough to be worth waiting for.
std::size_t headerBlock(const u8* d, std::size_t n) {
  const std::string s(reinterpret_cast<const char*>(d), std::min(n, kMaxMessage));
  const std::size_t end = s.find("\r\n\r\n");
  if (end == std::string::npos) return n + 1;
  const std::string head = lower(s.substr(0, end));
  const std::size_t at = head.find("\r\ncontent-length:");
  if (at == std::string::npos) return end + 4;
  const unsigned long long body = std::strtoull(head.c_str() + at + 17, nullptr, 10);
  return body <= 32 * 1024 ? end + 4 + static_cast<std::size_t>(body) : end + 4;
}

// respSize walks one Redis value.
std::size_t respSize(const std::string& s, std::size_t at, int depth) {
  const std::size_t eol = s.find("\r\n", at);
  if (eol == std::string::npos || depth > 4) return s.size() + 1;
  const long long v = std::strtoll(s.c_str() + at + 1, nullptr, 10);
  std::size_t end = eol + 2;
  if (s[at] == '$' && v >= 0) {
    if (v > static_cast<long long>(kMaxMessage)) return kMaxMessage + 1;
    end += static_cast<std::size_t>(v) + 2;
  } else if (s[at] == '*') {
    for (long long i = 0; i < v && i < 1024; ++i) {
      if (end >= s.size()) return s.size() + 1;
      end = respSize(s, end, depth + 1);
    }
  }
  return end;
}

}  // namespace

std::size_t messageSize(const u8* d, std::size_t n, const PacketInfo& p) {
  if (!n || !p.hasPorts || p.ipProto != 6) return 0;
  const std::string first(reinterpret_cast<const char*>(d), std::min<std::size_t>(n, 256));
  if (first.substr(0, first.find('\n')).find("SIP/2.0") != std::string::npos) return headerBlock(d, n);
  if (looksHttp(d, n)) return headerBlock(d, n);
  // TLS handshake and alert records. Application data is encrypted, so there is
  // nothing to gain by joining it.
  if ((d[0] == 21 || d[0] == 22) && (n < 2 || d[1] == 3)) return n < 5 ? n + 1 : 5u + be16(d + 3);
  if (onPort(p, 53)) return n < 2 ? n + 1 : 2u + be16(d);
  if (onPort(p, 88)) return n < 4 ? n + 1 : 4u + (be32(d) & 0xffffff);
  if (onPort(p, 389) || onPort(p, 3268)) {
    if (d[0] != 0x30) return 0;
    if (n < 2) return n + 1;
    if (d[1] < 0x80) return 2u + d[1];
    const std::size_t k = d[1] & 0x7f;
    if (k == 0 || k > 3) return 0;
    if (n < 2 + k) return n + 1;
    std::size_t len = 0;
    for (std::size_t i = 0; i < k; ++i) len = (len << 8) | d[2 + i];
    return 2 + k + len;
  }
  if (onPort(p, 3389)) return d[0] != 3 ? 0 : n < 4 ? n + 1 : be16(d + 2);
  if (onPort(p, 5432)) {
    if (d[0] == 0) return n < 4 ? n + 1 : be32(d);
    if (!std::isalpha(d[0]) && !std::isdigit(d[0])) return 0;
    return n < 5 ? n + 1 : 1u + be32(d + 1);
  }
  if (onPort(p, 3306)) return n < 4 ? n + 1 : 4u + (d[0] | (d[1] << 8) | (std::size_t(d[2]) << 16));
  if (onPort(p, 6379)) {
    if (!std::strchr("*$+-:", d[0]) || !d[0]) return 0;
    return respSize(std::string(reinterpret_cast<const char*>(d), std::min(n, kMaxMessage)), 0, 0);
  }
  if (onPort(p, 445) || onPort(p, 139)) return d[0] != 0 ? 0 : n < 4 ? n + 1 : 4u + ((std::size_t(d[1]) << 16) | be16(d + 2));
  if (onPort(p, 1883)) {
    std::size_t len = 0;
    for (std::size_t i = 1; i <= 4; ++i) {
      if (i >= n) return n + 1;
      len |= std::size_t(d[i] & 0x7f) << (7 * (i - 1));
      if (!(d[i] & 0x80)) return i + 1 + len;
    }
    return 0;
  }
  if (onPort(p, 21) || onPort(p, 25) || onPort(p, 110) || onPort(p, 143) || onPort(p, 587) || onPort(p, 6667)) {
    // Line protocols: complete once the text ends at a line break.
    return d[n - 1] == '\n' ? n : n + 1;
  }
  return 0;
}

namespace {

// complete returns how many leading bytes of data are whole messages, and sets
// partial if what follows is the start of another that can still be collected.
std::size_t complete(const u8* d, std::size_t n, const PacketInfo& p, bool& partial) {
  std::size_t used = 0;
  partial = false;
  for (int i = 0; i < 64 && used < n; ++i) {
    const std::size_t size = messageSize(d + used, n - used, p);
    if (!size || size > kMaxMessage) return used;
    if (size > n - used) { partial = true; return used; }
    used += size;
  }
  return used;
}

}  // namespace

std::size_t MessageAssembler::add(const u8* frame, std::size_t len, std::size_t wireLen, PacketInfo& p) {
  if (p.ipProto != 6 || !p.hasPorts || p.fragment) return 0;
  const std::string key = p.src + " " + num(p.sport) + " " + p.dst + " " + num(p.dport);
  auto it = pending_.find(key);
  if ((p.tcpFlags & 0x06) && it != pending_.end()) {  // SYN or RST: a new or dead connection
    pending_.erase(it);
    it = pending_.end();
  }
  if (!p.payloadLen || p.payloadOff + p.payloadLen > len) return 0;
  const u8* payload = frame + p.payloadOff;

  if (it == pending_.end()) {  // does a message start here and run past the end?
    bool partial = false;
    const std::size_t used = complete(payload, p.payloadLen, p, partial);
    if (partial) {
      Pending& fresh = pending_[key];
      fresh.data.assign(reinterpret_cast<const char*>(payload) + used, p.payloadLen - used);
      fresh.next = p.tcpSeq + static_cast<std::uint32_t>(p.payloadLen);
      fresh.segments = 1;
    }
    return 0;
  }

  Pending& have = it->second;
  const std::int32_t ahead = static_cast<std::int32_t>(p.tcpSeq - have.next);
  if (ahead < 0) return 0;  // a retransmission
  if (ahead > 0 || have.data.size() + p.payloadLen > kMaxMessage) {
    pending_.erase(it);
    return 0;
  }
  have.data.append(reinterpret_cast<const char*>(payload), p.payloadLen);
  have.next += static_cast<std::uint32_t>(p.payloadLen);
  ++have.segments;
  const u8* data = reinterpret_cast<const u8*>(have.data.data());
  bool partial = false;
  const std::size_t used = complete(data, have.data.size(), p, partial);
  if (!used) {
    if (!partial) pending_.erase(it);
    return 0;
  }
  const std::size_t segments = have.segments;
  PacketInfo whole = decode(frame, len, wireLen, false);
  analyze(frame, len, wireLen, whole, data, used);
  whole.notes.push_back("TCP: message of " + num(used) + " bytes reassembled from " + num(segments) + " segments");
  p = std::move(whole);
  if (partial) {
    have.data.erase(0, used);
    have.segments = 1;
  } else {
    pending_.erase(it);
  }
  return segments;
}

}  // namespace dissect
}  // namespace aperture
