// (C) Float64 2016 MIT license

// The filter language: tokenizer, recursive-descent parser and evaluator.
//
// Grammar, from loosest to tightest binding:
//
//     or      := and { "or" and }
//     and     := not { "and" not }
//     not     := ("not" | "!") not | primary
//     primary := "(" or ")" | term [arguments]
//
// Expressions come from the keyboard, the command line and preset files. Errors
// name the column, and the input size is bounded.

#include "filter/filter.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>

#include "dissect/dissectors.hpp"
#include "parse/addr.hpp"
#include "parse/format.hpp"

namespace aperture {
namespace {

// lower returns an ASCII lower-cased copy; matching is case-insensitive.
std::string lower(std::string s) {
  for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

// ---- tokenizer ------------------------------------------------------------

constexpr std::size_t kMaxTokens = 1000;

// Tok is one lexical token and the column it started at.
struct Tok {
  enum Type { Word, Str, LParen, RParen, Op, Not, End } type = End;
  std::string text;
  std::size_t col = 0;
};

// tokenize splits s into tokens, always ending with an End token. "&&" and "||"
// are rewritten as the words "and" and "or".
bool tokenize(const std::string& s, std::vector<Tok>& out, std::string& err) {
  // strchr() below also matches the terminating NUL, so an embedded one would never be consumed.
  if (s.find('\0') != std::string::npos) { err = "filter contains a NUL byte"; return false; }
  std::size_t i = 0;
  while (i < s.size()) {
    // The parser, evaluator and destructor all recurse over the tree: bound its depth.
    if (out.size() >= kMaxTokens) { err = "filter is too long"; return false; }
    char c = s[i];
    if (std::isspace(static_cast<unsigned char>(c))) { ++i; continue; }
    Tok t;
    t.col = i + 1;
    if (c == '(') { t.type = Tok::LParen; ++i; }
    else if (c == ')') { t.type = Tok::RParen; ++i; }
    else if (c == '"') {
      std::size_t j = i + 1;
      while (j < s.size() && s[j] != '"') ++j;
      if (j >= s.size()) { err = "col " + std::to_string(t.col) + ": unterminated string"; return false; }
      t.type = Tok::Str;
      t.text = s.substr(i + 1, j - i - 1);
      i = j + 1;
    } else if (c == '<' || c == '>' || c == '=' || c == '!') {
      std::size_t j = i;
      while (j < s.size() && std::strchr("<>=!", s[j])) ++j;
      t.text = s.substr(i, j - i);
      t.type = t.text == "!" ? Tok::Not : Tok::Op;
      i = j;
    } else if (c == '&' || c == '|') {
      if (i + 1 >= s.size() || s[i + 1] != c) { err = "col " + std::to_string(t.col) + ": use && or ||"; return false; }
      t.type = Tok::Word;
      t.text = c == '&' ? "and" : "or";
      i += 2;
    } else {
      std::size_t j = i;
      while (j < s.size() && !std::isspace(static_cast<unsigned char>(s[j])) && !std::strchr("()\"<>=!&|", s[j])) ++j;
      t.type = Tok::Word;
      t.text = s.substr(i, j - i);
      i = j;
    }
    out.push_back(t);
  }
  Tok e;
  e.col = s.size() + 1;
  out.push_back(e);
  return true;
}

// integer reads a whole decimal number of sensible size.
bool integer(const std::string& s, long long& v) {
  if (s.empty() || s.size() > 18 || !std::all_of(s.begin(), s.end(), [](char c) { return std::isdigit(static_cast<unsigned char>(c)); })) return false;
  v = std::stoll(s);
  return true;
}

// ---- parser ---------------------------------------------------------------

using NodeP = std::shared_ptr<FNode>;

// mk allocates a node of the given kind.
NodeP mk(FNode::Kind k) {
  auto n = std::make_shared<FNode>();
  n->kind = k;
  return n;
}

// Parser builds the node tree. A null result means err_ has been set.
class Parser {
 public:
  Parser(std::vector<Tok> t, std::string& err) : t_(std::move(t)), err_(err) {}

  NodeP parse() {
    NodeP n = orExpr();
    if (!n) return nullptr;
    if (cur().type != Tok::End) { fail("unexpected '" + describe(cur()) + "'"); return nullptr; }
    return n;
  }

 private:
  std::vector<Tok> t_;
  std::size_t i_ = 0;
  std::string& err_;

  const Tok& cur() const { return t_[i_]; }
  const Tok& next() { return t_[i_ < t_.size() - 1 ? i_++ : i_]; }
  static std::string describe(const Tok& t) {
    switch (t.type) {
      case Tok::LParen: return "(";
      case Tok::RParen: return ")";
      case Tok::End: return "end of filter";
      default: return t.text;
    }
  }
  void fail(const std::string& m) { if (err_.empty()) err_ = "col " + std::to_string(cur().col) + ": " + m; }
  bool isWord(const char* w) const { return cur().type == Tok::Word && lower(cur().text) == w; }

  NodeP orExpr() {
    NodeP l = andExpr();
    while (l && isWord("or")) {
      next();
      NodeP r = andExpr();
      if (!r) return nullptr;
      NodeP n = mk(FNode::Or);
      n->a = l; n->b = r;
      l = n;
    }
    return l;
  }
  NodeP andExpr() {
    NodeP l = notExpr();
    while (l && isWord("and")) {
      next();
      NodeP r = notExpr();
      if (!r) return nullptr;
      NodeP n = mk(FNode::And);
      n->a = l; n->b = r;
      l = n;
    }
    return l;
  }
  NodeP notExpr() {
    if (cur().type == Tok::Not || isWord("not")) {
      next();
      NodeP c = notExpr();
      if (!c) return nullptr;
      NodeP n = mk(FNode::Not);
      n->a = c;
      return n;
    }
    return primary();
  }

  // number parses an unsigned decimal no larger than max.
  bool number(const std::string& s, unsigned& v, unsigned max) {
    if (s.empty() || s.size() > 9 || !std::all_of(s.begin(), s.end(), [](char c) { return std::isdigit(static_cast<unsigned char>(c)); })) return false;
    v = static_cast<unsigned>(std::stoul(s));
    return v <= max;
  }

  // wantWord consumes the argument of a term, or reports what was expected.
  bool wantWord(std::string& out, const char* what) {
    if (cur().type != Tok::Word && cur().type != Tok::Str) { fail(std::string("expected ") + what); return false; }
    out = next().text;
    return true;
  }

  // The xxxTerm functions each parse the argument of one kind of term and validate
  // it now, so that mistakes surface while the user is still typing.
  NodeP portTerm(FNode::Dir dir) {
    std::string w;
    if (!wantWord(w, "a port number or range (e.g. 443 or 8000-8100)")) return nullptr;
    auto n = mk(FNode::Port);
    n->dir = dir;
    std::size_t dash = w.find('-');
    bool ok = dash == std::string::npos ? number(w, n->lo, 65535) && (n->hi = n->lo, true)
                                        : number(w.substr(0, dash), n->lo, 65535) && number(w.substr(dash + 1), n->hi, 65535) && n->lo <= n->hi;
    if (!ok) { err_ = "col " + std::to_string(t_[i_ - 1].col) + ": bad port '" + w + "'"; return nullptr; }
    return n;
  }
  NodeP hostTerm(FNode::Dir dir) {
    std::string w;
    if (!wantWord(w, "an address or hostname")) return nullptr;
    auto n = mk(FNode::Host);
    n->dir = dir;
    n->text = lower(w);
    std::uint8_t b[16];
    if (parseIpv6(n->text, b)) n->text = fmt::fmtV6(b);  // canonical form so it equals what we print
    return n;
  }
  NodeP netTerm(FNode::Dir dir) {
    std::string w;
    if (!wantWord(w, "a CIDR network (e.g. 10.0.0.0/8)")) return nullptr;
    std::size_t sl = w.find('/');
    std::uint32_t a;
    unsigned bits = 32;
    if (!parseIpv4(w.substr(0, sl), a) || (sl != std::string::npos && !number(w.substr(sl + 1), bits, 32))) {
      err_ = "col " + std::to_string(t_[i_ - 1].col) + ": bad IPv4 network '" + w + "'";
      return nullptr;
    }
    auto n = mk(FNode::Net);
    n->dir = dir;
    n->netMask = bits == 0 ? 0 : 0xffffffffu << (32 - bits);
    n->netAddr = a & n->netMask;
    return n;
  }
  NodeP macTerm(FNode::Dir dir) {
    std::string w;
    if (!wantWord(w, "a MAC address")) return nullptr;
    unsigned m[6];
    char tail;
    if (std::sscanf(w.c_str(), "%x:%x:%x:%x:%x:%x%c", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5], &tail) != 6) {
      err_ = "col " + std::to_string(t_[i_ - 1].col) + ": bad MAC '" + w + "'";
      return nullptr;
    }
    auto n = mk(FNode::Mac);
    n->dir = dir;
    n->text = lower(w);
    return n;
  }
  NodeP cmpTerm(FNode::Kind k, const char* what) {
    auto n = mk(k);
    n->op = '=';
    if (cur().type == Tok::Op) {
      std::string o = next().text;
      if (o == "=" || o == "==") n->op = '=';
      else if (o == "!=") n->op = '!';
      else if (o == ">") n->op = '>';
      else if (o == "<") n->op = '<';
      else if (o == ">=") n->op = 'g';
      else if (o == "<=") n->op = 'l';
      else { err_ = "col " + std::to_string(t_[i_ - 1].col) + ": unknown operator '" + o + "'"; return nullptr; }
    }
    std::string w;
    if (!wantWord(w, what)) return nullptr;
    if (!number(w, n->lo, 100000000)) { err_ = "col " + std::to_string(t_[i_ - 1].col) + ": '" + w + "' is not a number"; return nullptr; }
    return n;
  }

  // fieldTerm parses "name", "name <op> value" or "name contains value", where
  // name is a dissector field such as http.status.
  NodeP fieldTerm(const Tok& w, const std::string& name) {
    if (!dissect::knownField(name)) { err_ = "col " + std::to_string(w.col) + ": unknown field '" + w.text + "'"; return nullptr; }
    auto n = mk(FNode::Field);
    n->text = name;
    n->op = '?';
    if (cur().type == Tok::Op) {
      const std::string o = next().text;
      n->op = o == "=" || o == "==" ? '=' : o == "!=" ? '!' : o == ">" ? '>' : o == "<" ? '<' : o == ">=" ? 'g' : o == "<=" ? 'l' : 0;
      if (!n->op) { err_ = "col " + std::to_string(t_[i_ - 1].col) + ": unknown operator '" + o + "'"; return nullptr; }
    } else if (isWord("contains")) {
      next();
      n->op = 'c';
    } else {
      return n;
    }
    std::string v;
    if (!wantWord(v, "a value")) return nullptr;
    n->value = lower(v);
    long long number = 0;
    if (std::strchr("<>lg", n->op) && !integer(v, number)) { err_ = "col " + std::to_string(t_[i_ - 1].col) + ": '" + v + "' is not a number"; return nullptr; }
    return n;
  }

  // primary parses a parenthesised expression or a single term.
  NodeP primary() {
    if (cur().type == Tok::LParen) {
      next();
      NodeP n = orExpr();
      if (!n) return nullptr;
      if (cur().type != Tok::RParen) { fail("missing ')'"); return nullptr; }
      next();
      return n;
    }
    if (cur().type != Tok::Word) { fail("expected a filter term, got '" + describe(cur()) + "'"); return nullptr; }
    const Tok w = next();
    const std::string k = lower(w.text);

    static const char* protos[] = {"tcp", "udp", "icmp", "icmpv6", "arp", "ip", "ipv6", "dns", "mdns", "http", "tls", "ssh",
                                   "irc", "dhcp", "quic", "ntp", "smb", "mqtt", "ftp", "pop3", "smtp", "imap", "telnet",
                                   "ssdp", "http2", "snmp", "ldap", "krb5", "stun", "sip", "rdp", "pgsql", "mysql", "redis",
                                   "lldp", "cdp"};
    std::string pk = k == "icmp6" ? "icmpv6" : k == "ip4" || k == "ipv4" ? "ip" : k == "ip6" ? "ipv6" : k == "ssl" ? "tls" : k == "kerberos" ? "krb5" : k == "postgres" ? "pgsql" : k;
    for (auto p : protos)
      if (pk == p) { auto n = mk(FNode::Proto); n->text = pk; return n; }

    if (k == "true" || k == "all" || k == "any") return mk(FNode::True);
    if (k == "marked") return mk(FNode::Marked);
    if (k == "country" || k == "asn") {
      auto n = mk(k == "country" ? FNode::Country : FNode::Asn);
      std::string v;
      if (!wantWord(v, k == "country" ? "a two-letter country code, e.g. US" : "an AS number, e.g. 15169")) return nullptr;
      if (k == "country") { for (auto& c : v) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c))); n->text = v; }
      else { n->text = lower(v); if (n->text.rfind("as", 0) == 0) n->text = n->text.substr(2); }
      return n;
    }
    if (k == "comment") {
      auto n = mk(FNode::Comment);
      if (cur().type == Tok::Str) n->text = lower(next().text);
      return n;
    }
    if (k == "expert") {
      auto n = mk(FNode::Expert);
      if (cur().type == Tok::Str) n->text = lower(next().text);
      return n;
    }
    if (k == "port") return portTerm(FNode::Any);
    if (k == "sport" || k == "srcport") return portTerm(FNode::Src);
    if (k == "dport" || k == "dstport") return portTerm(FNode::Dst);
    if (k == "host") return hostTerm(FNode::Any);
    if (k == "net") return netTerm(FNode::Any);
    if (k == "mac") return macTerm(FNode::Any);
    if (k == "src" || k == "dst") {
      FNode::Dir d = k == "src" ? FNode::Src : FNode::Dst;
      if (cur().type != Tok::Word) { fail("expected port, host, net or mac after '" + k + "'"); return nullptr; }
      std::string what = lower(next().text);
      if (what == "port") return portTerm(d);
      if (what == "host") return hostTerm(d);
      if (what == "net") return netTerm(d);
      if (what == "mac") return macTerm(d);
      err_ = "col " + std::to_string(t_[i_ - 1].col) + ": expected port, host, net or mac after '" + k + "'";
      return nullptr;
    }
    if (k == "len" || k == "length" || k == "size") return cmpTerm(FNode::Len, "a byte count");
    if (k == "ttl" || k == "hop") return cmpTerm(FNode::Ttl, "a TTL value");
    if (k == "flow") {
      auto n = mk(FNode::Flow);
      std::string s;
      if (!wantWord(s, "a flow number") || !number(s, n->lo, 0xffffffffu)) { if (err_.empty()) err_ = "col " + std::to_string(t_[i_ - 1].col) + ": bad flow number"; return nullptr; }
      return n;
    }
    if (k == "contains" || k == "text" || k == "name" || k == "domain") {
      auto n = mk(k == "name" || k == "domain" ? FNode::Name : FNode::Contains);
      std::string s;
      if (!wantWord(s, "text to look for")) return nullptr;
      n->text = lower(s);
      return n;
    }
    if (k == "flag" || k == "flags") {
      auto n = mk(FNode::Flag);
      std::string s;
      if (!wantWord(s, "TCP flag names, e.g. syn or syn,ack")) return nullptr;
      std::size_t pos = 0;
      while (pos <= s.size()) {
        std::size_t c = s.find(',', pos);
        std::string f = lower(s.substr(pos, c == std::string::npos ? std::string::npos : c - pos));
        unsigned bit = f == "fin" ? 1 : f == "syn" ? 2 : f == "rst" ? 4 : f == "psh" ? 8 : f == "ack" ? 16 : f == "urg" ? 32 : 0;
        if (!bit) { err_ = "col " + std::to_string(t_[i_ - 1].col) + ": unknown TCP flag '" + f + "'"; return nullptr; }
        n->lo |= bit;
        if (c == std::string::npos) break;
        pos = c + 1;
      }
      return n;
    }
    if (k.find('.') != std::string::npos) return fieldTerm(w, k);
    err_ = "col " + std::to_string(w.col) + ": unknown term '" + w.text + "'";
    return nullptr;
  }
};

// ---- evaluation -----------------------------------------------------------

// cmp applies a comparison operator code.
bool cmp(char op, unsigned long v, unsigned long k) {
  switch (op) {
    case '=': return v == k;
    case '!': return v != k;
    case '<': return v < k;
    case '>': return v > k;
    case 'l': return v <= k;
    case 'g': return v >= k;
  }
  return false;
}

// icontains and ibytes search case-insensitively. The needle is already
// lower-case.
bool icontains(const std::string& hay, const std::string& needle) {
  return std::search(hay.begin(), hay.end(), needle.begin(), needle.end(), [](char a, char b) {
           return std::tolower(static_cast<unsigned char>(a)) == b;
         }) != hay.end();
}

bool ibytes(const std::uint8_t* d, std::size_t n, const std::string& needle) {
  return std::search(d, d + n, needle.begin(), needle.end(), [](std::uint8_t a, char b) {
           return std::tolower(a) == static_cast<unsigned char>(b);
         }) != d + n;
}

// nameMatches accepts the name itself or any subdomain of it.
bool nameMatches(const std::string& name, const std::string& want) {
  if (name.empty()) return false;
  std::string n = lower(name);
  return n == want || (n.size() > want.size() && n.compare(n.size() - want.size(), want.size(), want) == 0 &&
                       n[n.size() - want.size() - 1] == '.');
}

// fieldMatches tests a field term. A packet may hold a name several times: it
// matches if any value does, except != which requires that none is equal.
bool fieldMatches(const FNode& n, const PacketInfo& i) {
  bool present = false;
  for (const auto& f : i.fields) {
    if (n.text != f.name) continue;
    present = true;
    if (n.op == '?') return true;
    if (n.op == 'c') {
      if (icontains(f.value, n.value)) return true;
      continue;
    }
    long long a = 0, b = 0;
    const bool numeric = integer(f.value, a) && integer(n.value, b);
    const bool equal = numeric ? a == b : lower(f.value) == n.value;
    if (n.op == '=' && equal) return true;
    if (n.op == '!' && equal) return false;
    if (numeric && ((n.op == '>' && a > b) || (n.op == '<' && a < b) || (n.op == 'g' && a >= b) || (n.op == 'l' && a <= b))) return true;
  }
  return n.op == '!' && present;
}

// eval walks the tree for one packet. And and Or short-circuit.
bool eval(const FNode& n, const FilterTarget& t) {
  const PacketInfo& i = *t.info;
  switch (n.kind) {
    case FNode::True: return true;
    case FNode::And: return eval(*n.a, t) && eval(*n.b, t);
    case FNode::Or: return eval(*n.a, t) || eval(*n.b, t);
    case FNode::Not: return !eval(*n.a, t);
    case FNode::Proto: {
      const std::string& p = n.text;
      if (p == "tcp") return i.ipProto == 6;
      if (p == "udp") return i.ipProto == 17;
      if (p == "icmp") return i.ipProto == 1 && !i.v6;
      if (p == "icmpv6") return i.ipProto == 58 && i.v6;
      if (p == "arp") return i.proto == "ARP";
      if (p == "ip") return i.ipProto >= 0 && !i.v6;
      if (p == "ipv6") return i.v6;
      return lower(i.proto) == p;
    }
    case FNode::Port: {
      if (!i.hasPorts) return false;
      auto in = [&](unsigned x) { return x >= n.lo && x <= n.hi; };
      return n.dir == FNode::Src ? in(i.sport) : n.dir == FNode::Dst ? in(i.dport) : in(i.sport) || in(i.dport);
    }
    case FNode::Host: {
      auto one = [&](const std::string& addr) {
        if (addr.empty()) return false;
        if (lower(addr) == n.text) return true;
        if (t.nameOf && i.ipProto >= 0) return nameMatches(t.nameOf(addr), n.text);
        return false;
      };
      return n.dir == FNode::Src ? one(i.src) : n.dir == FNode::Dst ? one(i.dst) : one(i.src) || one(i.dst);
    }
    case FNode::Net: {
      if (i.ipProto < 0 && i.proto != "ARP") return false;
      auto one = [&](const std::string& addr) {
        std::uint32_t a;
        return parseIpv4(addr, a) && (a & n.netMask) == n.netAddr;
      };
      return n.dir == FNode::Src ? one(i.src) : n.dir == FNode::Dst ? one(i.dst) : one(i.src) || one(i.dst);
    }
    case FNode::Mac: {
      if (t.len < 12) return false;
      auto one = [&](const std::uint8_t* m) { return fmt::fmtMac(m) == n.text; };
      return n.dir == FNode::Src ? one(t.data + 6) : n.dir == FNode::Dst ? one(t.data) : one(t.data) || one(t.data + 6);
    }
    case FNode::Len: return cmp(n.op, t.wireLen ? t.wireLen : t.len, n.lo);
    case FNode::Ttl: return i.ttl >= 0 && cmp(n.op, static_cast<unsigned>(i.ttl), n.lo);
    case FNode::Contains: {
      if (icontains(i.summary, n.text) || icontains(i.proto, n.text) || icontains(i.src, n.text) || icontains(i.dst, n.text)) return true;
      for (auto& s : i.notes) if (icontains(s, n.text)) return true;
      for (auto& s : i.strings) if (icontains(s, n.text)) return true;
      if (i.payloadLen && i.payloadOff + i.payloadLen <= t.len) return ibytes(t.data + i.payloadOff, i.payloadLen, n.text);
      return false;
    }
    case FNode::Name: {
      if (icontains(i.sni, n.text)) return true;
      for (const auto& f : i.fields)
        if ((!std::strcmp(f.name, "dns.qname") || !std::strcmp(f.name, "http.host")) && icontains(f.value, n.text)) return true;
      if (t.nameOf && i.ipProto >= 0) return icontains(t.nameOf(i.src), n.text) || icontains(t.nameOf(i.dst), n.text);
      return false;
    }
    case FNode::Field: return fieldMatches(n, i);
    case FNode::Flag: return i.ipProto == 6 && (i.tcpFlags & n.lo) == n.lo;
    case FNode::Flow: return t.flowId == n.lo;
    case FNode::Marked: return t.marked;
    case FNode::Country:
    case FNode::Asn: {
      const auto& f = n.kind == FNode::Country ? t.countryOf : t.asnOf;
      return f && i.ipProto >= 0 && (f(i.src) == n.text || f(i.dst) == n.text);
    }
    case FNode::Comment: return t.comment && !t.comment->empty() && (n.text.empty() || icontains(*t.comment, n.text));
    case FNode::Expert: {
      if (!t.expert || t.expert->empty()) return false;
      if (n.text.empty()) return true;
      for (auto& e : *t.expert) if (icontains(e, n.text)) return true;
      return false;
    }
  }
  return false;
}

}  // namespace

// Filter::compile tokenizes and parses expr.
std::shared_ptr<Filter> Filter::compile(const std::string& expr, std::string& err) {
  err.clear();
  auto f = std::make_shared<Filter>();
  f->text_ = expr;
  std::vector<Tok> toks;
  if (!tokenize(expr, toks, err)) return nullptr;
  if (toks.size() == 1) return f;  // only End: empty = match all
  Parser p(std::move(toks), err);
  f->root_ = p.parse();
  if (!f->root_) { if (err.empty()) err = "invalid filter"; return nullptr; }
  return f;
}

bool Filter::matches(const FilterTarget& t) const { return !root_ || eval(*root_, t); }

// loadPresets reads the preset file, skipping (and reporting) bad lines so one
// typo does not lose the rest.
std::vector<Preset> loadPresets(const std::string& path, std::vector<std::string>& errors) {
  std::vector<Preset> out;
  std::ifstream in(path);
  std::string line;
  int ln = 0;
  while (std::getline(in, line)) {
    ++ln;
    if (!line.empty() && line.back() == '\r') line.pop_back();
    std::size_t a = line.find_first_not_of(" \t");
    if (a == std::string::npos || line[a] == '#') continue;
    std::size_t colon = line.find(':', a);
    if (colon == std::string::npos) { errors.push_back(path + ":" + std::to_string(ln) + ": expected 'name: expression'"); continue; }
    Preset p;
    p.name = line.substr(a, colon - a);
    while (!p.name.empty() && std::isspace(static_cast<unsigned char>(p.name.back()))) p.name.pop_back();
    std::size_t b = line.find_first_not_of(" \t", colon + 1);
    p.expr = b == std::string::npos ? "" : line.substr(b);
    std::string err;
    if (!Filter::compile(p.expr, err)) { errors.push_back(path + ":" + std::to_string(ln) + ": " + err); continue; }
    out.push_back(p);
  }
  return out;
}

}  // namespace aperture
