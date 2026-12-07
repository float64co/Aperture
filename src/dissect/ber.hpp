// (C) Float64 2016 MIT license
#pragma once
// Just enough BER/DER to walk SNMP, LDAP and Kerberos.

#include <cstdint>
#include <string>

#include "dissect/reader.hpp"

namespace aperture {
namespace dissect {

// berNext reads one tag-length-value. body is limited to what was captured.
// Multi-byte tags and indefinite lengths are not used by these protocols.
inline bool berNext(Reader& r, unsigned& tag, Reader& body) {
  tag = r.u8();
  std::size_t len = r.u8();
  if (len & 0x80) {
    const std::size_t k = len & 0x7f;
    if (k == 0 || k > 4) return false;
    len = 0;
    for (std::size_t i = 0; i < k; ++i) len = (len << 8) | r.u8();
  }
  if (!r.ok() || (tag & 0x1f) == 0x1f) return false;
  body = r.sub(len);
  return true;
}

// berUint and berString read a body as a number or as text.
inline unsigned long long berUint(Reader body) {
  unsigned long long v = 0;
  for (int i = 0; i < 8 && body.left(); ++i) v = (v << 8) | body.u8();
  return v;
}
inline std::string berString(Reader body, std::size_t max = 200) { return body.str(body.left() < max ? body.left() : max); }

}  // namespace dissect
}  // namespace aperture
