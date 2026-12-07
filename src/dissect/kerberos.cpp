// (C) Float64 2016 MIT license

// Kerberos: who is asking for a ticket to what, and why it failed.

#include <string>

#include "dissect/ber.hpp"
#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"

namespace aperture {
namespace dissect {

namespace {

// member finds the context-tagged member [n] of a SEQUENCE and returns the value
// wrapped inside it.
bool member(Reader seq, unsigned n, unsigned& tag, Reader& value) {
  for (int i = 0; i < 32 && seq.left(); ++i) {
    unsigned outer = 0;
    Reader body(value);
    if (!berNext(seq, outer, body)) return false;
    if (outer == (0xa0u | n)) return berNext(body, tag, value);
  }
  return false;
}

// principal joins the parts of a PrincipalName.
std::string principal(Reader name) {
  Reader parts(name);
  unsigned tag = 0;
  if (!member(name, 1, tag, parts)) return "";
  std::string out;
  for (int i = 0; i < 8 && parts.left(); ++i) {
    Reader one(parts);
    Reader part(parts);
    if (!berNext(parts, tag, part)) break;
    out += (out.empty() ? "" : "/") + berString(part, 100);
  }
  return out;
}

}  // namespace

bool analyzeKerberos(const u8* d, std::size_t n, PacketInfo& p) {
  if (!onPort(p, 88)) return false;
  Reader r(d, n);
  if (p.ipProto == 6) r.skip(4);  // record length
  Reader app(r), seq(r), value(r);
  unsigned tag = 0, kind = 0;
  if (!berNext(r, kind, app) || (kind & 0xe0) != 0x60 || !berNext(app, tag, seq) || tag != 0x30) return false;
  const unsigned type = kind & 0x1f;
  const char* name = type == 10 ? "AS-REQ" : type == 11 ? "AS-REP" : type == 12 ? "TGS-REQ" : type == 13 ? "TGS-REP"
                     : type == 14 ? "AP-REQ" : type == 15 ? "AP-REP" : type == 30 ? "KRB-ERROR" : nullptr;
  if (!name) return false;
  p.proto = "KRB5";
  p.summary = name;
  field(p, "kerberos.type", std::string(name));
  p.notes.push_back(std::string("Kerberos ") + name);
  auto add = [&](const char* key, const char* label, const std::string& v) {
    if (v.empty()) return;
    field(p, key, v);
    p.notes.push_back(std::string("  ") + label + ": " + v);
    p.summary += "  " + v;
  };
  if (type == 10 || type == 12) {  // request: [4] req-body { [1] cname, [2] realm, [3] sname }
    Reader body(seq);
    if (!member(seq, 4, tag, body)) return true;
    if (member(body, 1, tag, value)) add("kerberos.cname", "client", principal(value));
    if (member(body, 2, tag, value)) add("kerberos.realm", "realm", berString(value));
    if (member(body, 3, tag, value)) add("kerberos.sname", "service", principal(value));
  } else if (type == 11 || type == 13) {  // reply: [3] crealm, [4] cname
    if (member(seq, 4, tag, value)) add("kerberos.cname", "client", principal(value));
    if (member(seq, 3, tag, value)) add("kerberos.realm", "realm", berString(value));
  } else if (type == 30) {  // error: [6] error-code, [9] realm, [10] sname
    if (member(seq, 6, tag, value)) {
      const unsigned long long code = berUint(value);
      add("kerberos.error", "error code", num(code));
      if (code == 24) p.notes.push_back("  pre-authentication failed (wrong password)");
    }
    if (member(seq, 9, tag, value)) add("kerberos.realm", "realm", berString(value));
  }
  return true;
}

}  // namespace dissect
}  // namespace aperture
