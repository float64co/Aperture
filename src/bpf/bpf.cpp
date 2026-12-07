// (C) Float64 2016 MIT license

// Compiling filters to classic BPF so the kernel can discard unwanted packets
// before they are copied to us.
//
// It works in two stages:
//
//  1. lower() turns the filter tree into a tree of simple load-and-compare
//     tests. Terms the kernel cannot express (names, text search, flows) are
//     replaced by "true", so the program may keep too much but never too little.
//  2. Gen emits instructions with symbolic jump labels, which are then resolved
//     to the relative offsets BPF requires.

#include "bpf/bpf.hpp"

#include <memory>

#include "parse/addr.hpp"

namespace aperture {
namespace {

// ---- kernel-side expression tree -------------------------------------------

struct K;
using KP = std::shared_ptr<K>;

// K is a node of the intermediate tree.
struct K {
  enum T { And, Or, Not, True, Cmp } t = True;
  KP a, b;
  // Cmp:
  enum Load { Abs, Ind, Len } load = Abs;
  int size = 1;           // 1,2,4
  std::uint32_t off = 0;  // absolute offset (Ind: offset added to X)
  std::uint32_t mask = 0; // 0 = none
  char op = '=';
  std::uint32_t k = 0;
};

// mkK and the helpers below it are shorthand for building that tree.
KP mkK(K::T t, KP a = nullptr, KP b = nullptr) {
  auto n = std::make_shared<K>();
  n->t = t; n->a = std::move(a); n->b = std::move(b);
  return n;
}
KP AND(KP a, KP b) { return mkK(K::And, std::move(a), std::move(b)); }
KP OR(KP a, KP b) { return mkK(K::Or, std::move(a), std::move(b)); }
KP NOT(KP a) { return mkK(K::Not, std::move(a)); }

KP cmpAbs(int size, std::uint32_t off, char op, std::uint32_t k, std::uint32_t mask = 0) {
  auto n = mkK(K::Cmp);
  n->load = K::Abs; n->size = size; n->off = off; n->op = op; n->k = k; n->mask = mask;
  return n;
}
KP cmpInd(int size, std::uint32_t off, char op, std::uint32_t k, std::uint32_t mask = 0) {
  auto n = cmpAbs(size, off, op, k, mask);
  n->load = K::Ind;
  return n;
}
KP cmpLen(char op, std::uint32_t k) {
  auto n = mkK(K::Cmp);
  n->load = K::Len; n->op = op; n->k = k; n->size = 4;
  return n;
}

// The offsets used from here on assume an Ethernet frame: EtherType at 12, the
// IPv4 header or IPv6 header at 14.
KP ip4() { return cmpAbs(2, 12, '=', 0x0800); }
KP ip6() { return cmpAbs(2, 12, '=', 0x86dd); }
KP arp() { return cmpAbs(2, 12, '=', 0x0806); }
KP proto4(unsigned p) { return AND(ip4(), cmpAbs(1, 23, '=', p)); }
KP proto6(unsigned p) { return AND(ip6(), cmpAbs(1, 20, '=', p)); }
KP notFrag() { return cmpAbs(2, 20, '=', 0, 0x1fff); }
KP l4Ports4() { return OR(OR(proto4(6), proto4(17)), proto4(132)); }
KP l4Ports6() { return OR(OR(proto6(6), proto6(17)), proto6(132)); }

// range tests a 16-bit field against an inclusive port range.
KP range(bool ind, std::uint32_t off, unsigned lo, unsigned hi) {
  auto one = [&](char op, unsigned v) { return ind ? cmpInd(2, off, op, v) : cmpAbs(2, off, op, v); };
  if (lo == hi) return one('=', lo);
  return AND(one('g', lo), one('l', hi));
}

// portNode matches ports on IPv4 (whose header length varies, hence indirect
// loads, and where later fragments have no ports) and on IPv6.
KP portNode(const FNode& n) {
  auto v4 = [&](std::uint32_t off) { return AND(AND(l4Ports4(), notFrag()), range(true, off, n.lo, n.hi)); };
  auto v6 = [&](std::uint32_t off) { return AND(l4Ports6(), range(false, off, n.lo, n.hi)); };
  auto src = [&] { return OR(v4(14), v6(54)); };
  auto dst = [&] { return OR(v4(16), v6(56)); };
  return n.dir == FNode::Src ? src() : n.dir == FNode::Dst ? dst() : OR(src(), dst());
}

// be32 reads a big-endian word from an address.
std::uint32_t be32(const std::uint8_t* p) {
  return (std::uint32_t(p[0]) << 24) | (std::uint32_t(p[1]) << 16) | (std::uint32_t(p[2]) << 8) | p[3];
}

// lowerLeaf translates a single term, or returns nullptr if it cannot run in the
// kernel.
// Returns nullptr when the term can't be expressed in BPF (caller treats it as "maybe").
KP lowerLeaf(const FNode& n) {
  switch (n.kind) {
    case FNode::Proto: {
      const std::string& p = n.text;
      if (p == "tcp") return OR(proto4(6), proto6(6));
      if (p == "udp") return OR(proto4(17), proto6(17));
      if (p == "icmp") return proto4(1);
      if (p == "icmpv6") return proto6(58);
      if (p == "arp") return cmpAbs(2, 12, '=', 0x0806);
      if (p == "ip") return ip4();
      if (p == "ipv6") return ip6();
      return nullptr;
    }
    case FNode::Port: return portNode(n);
    case FNode::Host: {
      std::uint32_t a4;
      std::uint8_t a6[16];
      auto side4 = [&](std::uint32_t off) { return cmpAbs(4, off, '=', a4); };
      auto side6 = [&](std::uint32_t off) {
        KP r;
        for (int i = 0; i < 4; ++i) {
          KP c = cmpAbs(4, off + 4 * i, '=', be32(a6 + 4 * i));
          r = r ? AND(r, c) : c;
        }
        return r;
      };
      if (parseIpv4(n.text, a4)) {
        auto pick = [&](std::uint32_t s, std::uint32_t d) {
          return n.dir == FNode::Src ? side4(s) : n.dir == FNode::Dst ? side4(d) : OR(side4(s), side4(d));
        };
        return OR(AND(ip4(), pick(26, 30)), AND(arp(), pick(28, 38)));
      }
      if (parseIpv6(n.text, a6)) {
        KP s = side6(22), d = side6(38);
        return AND(ip6(), n.dir == FNode::Src ? s : n.dir == FNode::Dst ? d : OR(s, d));
      }
      return nullptr;  // hostname: resolved later in userspace
    }
    case FNode::Net: {
      auto side = [&](std::uint32_t off) {
        return n.netMask ? cmpAbs(4, off, '=', n.netAddr, n.netMask) : mkK(K::True);
      };
      auto pick = [&](std::uint32_t s, std::uint32_t d) {
        return n.dir == FNode::Src ? side(s) : n.dir == FNode::Dst ? side(d) : OR(side(s), side(d));
      };
      return OR(AND(ip4(), pick(26, 30)), AND(arp(), pick(28, 38)));
    }
    case FNode::Mac: {
      unsigned m[6];
      std::sscanf(n.text.c_str(), "%x:%x:%x:%x:%x:%x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]);
      auto side = [&](std::uint32_t off) {
        return AND(cmpAbs(4, off, '=', (m[0] << 24) | (m[1] << 16) | (m[2] << 8) | m[3]), cmpAbs(2, off + 4, '=', (m[4] << 8) | m[5]));
      };
      KP d = side(0), s = side(6);
      return n.dir == FNode::Src ? s : n.dir == FNode::Dst ? d : OR(d, s);
    }
    case FNode::Len: return cmpLen(n.op, n.lo);
    case FNode::Ttl: return OR(AND(ip4(), cmpAbs(1, 22, n.op, n.lo)), AND(ip6(), cmpAbs(1, 21, n.op, n.lo)));
    case FNode::Flag:
      return OR(AND(AND(proto4(6), notFrag()), cmpInd(1, 27, '=', n.lo, n.lo)), AND(proto6(6), cmpAbs(1, 67, '=', n.lo, n.lo)));
    default: return nullptr;
  }
}

// Lowered is a translated subtree. exact is false when it accepts more than the
// original, which also means it must never be negated.
struct Lowered { KP k; bool exact; };

// lower translates a subtree and counts how many terms made it into the kernel.
Lowered lower(const FNode& n, int& pushed, int& total) {
  switch (n.kind) {
    case FNode::True: return {mkK(K::True), true};
    case FNode::And: {
      Lowered a = lower(*n.a, pushed, total), b = lower(*n.b, pushed, total);
      if (a.k->t == K::True) return {b.k, b.exact && a.exact};
      if (b.k->t == K::True) return {a.k, a.exact && b.exact};
      return {AND(a.k, b.k), a.exact && b.exact};
    }
    case FNode::Or: {
      Lowered a = lower(*n.a, pushed, total), b = lower(*n.b, pushed, total);
      if (a.k->t == K::True || b.k->t == K::True) return {mkK(K::True), false};
      return {OR(a.k, b.k), a.exact && b.exact};
    }
    case FNode::Not: {
      Lowered a = lower(*n.a, pushed, total);
      if (!a.exact) return {mkK(K::True), false};
      return {NOT(a.k), true};
    }
    default: {
      ++total;
      KP k = lowerLeaf(n);
      if (!k) return {mkK(K::True), false};
      ++pushed;
      return {k, true};
    }
  }
}

// ---- code generation ---------------------------------------------------------

enum : std::uint16_t {
  LD_W_ABS = 0x20, LD_H_ABS = 0x28, LD_B_ABS = 0x30, LD_W_IND = 0x40, LD_H_IND = 0x48, LD_B_IND = 0x50,
  LD_W_LEN = 0x80, LDX_MSH = 0xb1, AND_K = 0x54, JA = 0x05, JEQ = 0x15, JGT = 0x25, JGE = 0x35, RET_K = 0x06
};

// Insn is an instruction whose jump targets are still labels.
struct Insn {
  BpfInsn raw{};
  int jt = -1, jf = -1, ja = -1;  // label ids
};

// Gen emits code for the tree. gen() is told where to jump on true and on false,
// which gives short-circuit And, Or and Not without extra instructions.
class Gen {
 public:
  std::vector<Insn> code;
  std::vector<int> pos;

  int label() { pos.push_back(-1); return static_cast<int>(pos.size()) - 1; }
  void bind(int l) { pos[static_cast<std::size_t>(l)] = static_cast<int>(code.size()); }
  void emit(std::uint16_t c, std::uint32_t k, int jt = -1, int jf = -1, int ja = -1) {
    Insn i;
    i.raw = {c, 0, 0, k};
    i.jt = jt; i.jf = jf; i.ja = ja;
    code.push_back(i);
  }

  void gen(const K& n, int lt, int lf) {
    switch (n.t) {
      case K::True: emit(JA, 0, -1, -1, lt); break;
      case K::And: { int m = label(); gen(*n.a, m, lf); bind(m); gen(*n.b, lt, lf); break; }
      case K::Or: { int m = label(); gen(*n.a, lt, m); bind(m); gen(*n.b, lt, lf); break; }
      case K::Not: gen(*n.a, lf, lt); break;
      case K::Cmp: {
        if (n.load == K::Len) emit(LD_W_LEN, 0);
        else {
          if (n.load == K::Ind) emit(LDX_MSH, 14);
          bool ind = n.load == K::Ind;
          emit(n.size == 4 ? (ind ? LD_W_IND : LD_W_ABS) : n.size == 2 ? (ind ? LD_H_IND : LD_H_ABS) : (ind ? LD_B_IND : LD_B_ABS), n.off);
        }
        if (n.mask) emit(AND_K, n.mask);
        switch (n.op) {
          case '=': emit(JEQ, n.k, lt, lf); break;
          case '!': emit(JEQ, n.k, lf, lt); break;
          case '>': emit(JGT, n.k, lt, lf); break;
          case 'g': emit(JGE, n.k, lt, lf); break;
          case '<': emit(JGE, n.k, lf, lt); break;
          case 'l': emit(JGT, n.k, lf, lt); break;
        }
        break;
      }
    }
  }
};

}  // namespace

// beyondKernel matches frames whose real headers are not at the fixed offsets
// the program reads: VLAN tags, IP fragments and IPv6 extension headers. The
// kernel passes them all, and the filter is applied again in userspace.
KP beyondKernel() {
  KP vlan = OR(OR(cmpAbs(2, 12, '=', 0x8100), cmpAbs(2, 12, '=', 0x88a8)), cmpAbs(2, 12, '=', 0x9100));
  KP frag4 = AND(ip4(), NOT(cmpAbs(2, 20, '=', 0, 0x3fff)));
  KP ext = cmpAbs(1, 20, '=', 0);
  for (unsigned h : {43u, 44u, 51u, 60u}) ext = OR(ext, cmpAbs(1, 20, '=', h));
  return OR(OR(vlan, frag4), AND(ip6(), ext));
}

// compileBpf runs both stages and resolves the jumps.
bool compileBpf(const Filter& f, BpfProgram& out, std::string& err) {
  out = {};
  if (!f.root()) return true;  // match everything
  Lowered lo = lower(*f.root(), out.pushed, out.total);
  out.exact = lo.exact;
  if (lo.k->t == K::True) { out.exact = lo.exact; return true; }  // nothing useful to push down

  Gen g;
  int acc = g.label(), rej = g.label();
  g.gen(*OR(beyondKernel(), lo.k), acc, rej);
  g.bind(acc);
  g.emit(RET_K, 262144);
  g.bind(rej);
  g.emit(RET_K, 0);

  // Conditional jumps only reach 255 instructions. Expand any that don't into
  //   cond jt=0 jf=1 ; ja TRUE ; ja FALSE      (JA has a 32-bit offset)
  // and repeat, since every expansion shifts later labels.
  for (bool changed = true; changed;) {
    changed = false;
    for (std::size_t i = 0; i < g.code.size() && !changed; ++i) {
      if (g.code[i].jt < 0) continue;
      auto far = [&](int l) { return g.pos[static_cast<std::size_t>(l)] - static_cast<int>(i) - 1 > 255; };
      if (!far(g.code[i].jt) && !far(g.code[i].jf)) continue;
      Insn t, f;
      t.raw = {JA, 0, 0, 0};
      t.ja = g.code[i].jt;
      f.raw = {JA, 0, 0, 0};
      f.ja = g.code[i].jf;
      g.code[i].raw.jt = 0;
      g.code[i].raw.jf = 1;
      g.code[i].jt = g.code[i].jf = -1;
      g.code.insert(g.code.begin() + static_cast<std::ptrdiff_t>(i) + 1, {t, f});
      for (auto& pp : g.pos) if (pp > static_cast<int>(i)) pp += 2;
      changed = true;
    }
  }

  for (std::size_t i = 0; i < g.code.size(); ++i) {
    Insn& in = g.code[i];
    auto off = [&](int l) { return g.pos[static_cast<std::size_t>(l)] - static_cast<int>(i) - 1; };
    if (in.ja >= 0) in.raw.k = static_cast<std::uint32_t>(off(in.ja));
    if (in.jt >= 0) {
      int o = off(in.jt), p = off(in.jf);
      if (o < 0 || o > 255 || p < 0 || p > 255) { err = "filter too large for a kernel BPF program (jump over 255 instructions)"; return false; }
      in.raw.jt = static_cast<std::uint8_t>(o);
      in.raw.jf = static_cast<std::uint8_t>(p);
    }
    out.insns.push_back(in.raw);
  }
  if (out.insns.size() > 4096) { err = "BPF program too long"; out.insns.clear(); return false; }
  return true;
}

}  // namespace aperture
