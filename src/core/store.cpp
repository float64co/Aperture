// (C) Float64 2016 MIT license

// The Store: ingesting packets, grouping them into flows, TCP expert analysis,
// statistics, filtering, marking and text search.

#include "core/store.hpp"

#include <algorithm>
#include <cctype>

namespace aperture {
namespace {

// icontains searches case-insensitively for an already lower-cased needle.
bool icontains(const std::string& hay, const std::string& needle) {
  return std::search(hay.begin(), hay.end(), needle.begin(), needle.end(), [](char a, char b) {
           return std::tolower(static_cast<unsigned char>(a)) == b;
         }) != hay.end();
}

// num is shorthand for std::to_string.
std::string num(std::uint64_t v) { return std::to_string(v); }

}  // namespace

// Store::target gathers what a filter may inspect. The lookup callbacks borrow
// this Store, so the result must not outlive it.
FilterTarget Store::target(const Captured& c) const {
  FilterTarget t;
  t.info = &c.info;
  t.data = c.raw.bytes().data();
  t.len = c.raw.bytes().size();
  t.wireLen = c.raw.wireLen;
  t.no = c.no;
  t.flowId = c.flowId;
  t.marked = c.marked;
  t.expert = &c.expert;
  t.comment = &c.raw.comment;
  t.nameOf = [this](const std::string& ip) { return nameFor(ip); };
  if (geo_) {
    t.countryOf = [this](const std::string& ip) { GeoDb::Info g; return geo_->lookup(ip, g) ? g.country : std::string(); };
    t.asnOf = [this](const std::string& ip) { GeoDb::Info g; return geo_->lookup(ip, g) ? g.asn : std::string(); };
  }
  return t;
}

// Store::passes reports whether a packet belongs in the visible list.
bool Store::passes(const Captured& c) const {
  if (c.flowId && hidden_.count(c.flowId)) return false;
  return !filter_ || filter_->matches(target(c));
}

// Store::find is a constant-time lookup: the numbers in the deque are
// consecutive, so the number gives the index.
const Captured* Store::find(std::uint64_t no) const {
  if (pkts_.empty() || no < pkts_.front().no || no > pkts_.back().no) return nullptr;
  return &pkts_[static_cast<std::size_t>(no - pkts_.front().no)];
}
Captured* Store::findMutable(std::uint64_t no) { return const_cast<Captured*>(find(no)); }

// Store::add ingests one packet: learn names and credentials from it, place it
// in a flow, update statistics, run the security heuristics, evict the oldest
// packet if full, and show it if it passes the filter.
void Store::add(RawPacket&& raw, PacketInfo&& info) {
  Captured c;
  c.no = nextNo_++;
  c.raw = std::move(raw);
  c.info = std::move(info);
  if (c.no == 1) firstTs_ = c.raw.ts;

  for (auto& a : c.info.dnsAnswers) names_[a.ip] = {a.name, c.no};
  for (auto& cr : c.info.credentials) addCredential({c.no, cr.kind, cr.detail, c.info.src, c.info.dst});

  trackFlow(c);
  trackQuic(c);
  for (auto it = c.expert.rbegin(); it != c.expert.rend(); ++it) c.info.notes.insert(c.info.notes.begin(), "EXPERT: " + *it);
  updateStats(c);

  pkts_.push_back(std::move(c));
  findings_.observe(pkts_.back(), flows_);
  if (pkts_.size() > max_) evictOldest();
  if (passes(pkts_.back())) visible_.push_back(pkts_.back().no);
}

// Store::evictOldest forgets the oldest packet and everything that existed only
// because of it, including its flow if that was the flow's last packet.
void Store::evictOldest() {
  const Captured& old = pkts_.front();
  marks_.erase(old.no);
  if (old.flowId && flows_.find(old.flowId)) {
    Flow& f = flows_.at(old.flowId);
    if (!f.packets.empty() && f.packets.front() == old.no) f.packets.pop_front();
    if (f.packets.empty()) {
      flowIndex_.erase(f.key);
      hidden_.erase(old.flowId);
      flows_.erase(old.flowId);
    }
  }
  pkts_.pop_front();
  const std::uint64_t first = pkts_.empty() ? nextNo_ : pkts_.front().no;
  while (!visible_.empty() && visible_.front() < first) visible_.pop_front();
}

// Store::trackFlow finds or creates the packet's flow. The key orders the two
// endpoints, so both directions land in the same flow.
void Store::trackFlow(Captured& c) {
  const PacketInfo& i = c.info;
  if (i.ipProto < 0) return;
  std::string e1 = i.src + "#" + std::to_string(i.hasPorts ? i.sport : 0);
  std::string e2 = i.dst + "#" + std::to_string(i.hasPorts ? i.dport : 0);
  std::string key = std::to_string(i.ipProto) + "|" + (e1 < e2 ? e1 + "|" + e2 : e2 + "|" + e1);
  auto it = flowIndex_.find(key);
  if (it == flowIndex_.end()) {
    Flow f;
    f.id = nextFlowId_++;
    f.key = key;
    f.ipProto = i.ipProto;
    f.v6 = i.v6;
    f.a = i.src; f.b = i.dst;
    f.pa = i.hasPorts ? i.sport : 0;
    f.pb = i.hasPorts ? i.dport : 0;
    f.first = c.raw.ts;
    f.state = i.ipProto == 6 ? "" : i.ipProto == 17 ? "UDP" : i.ipProto == 1 || i.ipProto == 58 ? "ICMP" : "IP";
    flows_.add(f);
    it = flowIndex_.emplace(key, f.id).first;
  }
  Flow& f = flows_.at(it->second);
  c.flowId = f.id;
  int d = (i.src == f.a && (i.hasPorts ? i.sport : 0) == f.pa) ? 0 : 1;
  f.last = c.raw.ts;
  f.dir[d].packets++;
  f.dir[d].bytes += c.raw.wireLen ? c.raw.wireLen : c.raw.data.size();
  f.packets.push_back(c.no);
  if (i.proto == "TLS") f.tls = true;
  if (!i.sni.empty() && f.sni.empty()) f.sni = i.sni;
  if (i.ipProto == 6 && i.hasPorts && !i.fragment) trackTcp(f, d, c);
  f.expertCount += static_cast<int>(c.expert.size());
}

// QUIC Initial packets are readable by anyone: pull the server name out of the client's ClientHello.
void Store::trackQuic(Captured& c) {
  PacketInfo& i = c.info;
  if (i.proto != "QUIC" || i.dport != 443 || !c.flowId || i.payloadLen == 0 || i.payloadOff + i.payloadLen > c.raw.bytes().size()) return;
  QuicHello hello;
  auto r = quic_.feed(c.raw.bytes().data() + i.payloadOff, i.payloadLen, hello);
  using R = QuicInitialTracker::Result;
  if (r == R::Fragment) {
    i.notes.push_back("QUIC Initial decrypted (keys derive from the connection ID): ClientHello continues in the next packet");
  } else if (r == R::Undecryptable) {
    i.notes.push_back("QUIC Initial could not be decrypted");
  } else if (r == R::HelloComplete) {
    i.notes.push_back("QUIC Initial decrypted: the TLS ClientHello is readable");
    for (auto& n : hello.notes) i.notes.push_back(n);
    if (!hello.sni.empty()) {
      i.sni = hello.sni;
      i.summary = "Initial  SNI " + hello.sni;
      Flow& f = flows_.at(c.flowId);
      f.sni = hello.sni;
      f.tls = false;
      for (std::uint64_t no : f.packets)  // earlier fragments of the same flow learn the name too
        if (Captured* e = findMutable(no)) e->info.sni = hello.sni;
    }
  }
}

// Store::trackTcp compares each segment with what its direction should send next
// and records anything odd as an "expert" note. Sequence numbers wrap, so they
// are compared through signed 32-bit differences. It also drives the flow's
// connection state.
void Store::trackTcp(Flow& f, int d, Captured& c) {
  const PacketInfo& i = c.info;
  FlowDir& me = f.dir[d];
  FlowDir& other = f.dir[1 - d];
  const unsigned fl = i.tcpFlags;
  const bool syn = fl & 0x02, ack = fl & 0x10, fin = fl & 0x01, rst = fl & 0x04;
  const std::uint32_t seq = i.tcpSeq;
  const std::size_t len = i.payloadLen;
  auto flag = [&](const std::string& s) { c.expert.push_back(s); };

  if (rst) { flag("Connection reset (RST)"); f.reset = true; f.state = "Reset"; }
  if (i.tcpWin == 0 && !rst && !syn) flag("Zero window: receiver's buffer is full, sender must pause");

  if (syn) {
    if (me.seen && !ack && seq + 1 == me.nextSeq) flag("SYN retransmission: no answer to the first SYN yet");
    me.seen = true;
    me.nextSeq = seq + 1;
    if (!ack) { if (!f.sawSyn) f.state = "SYN sent"; f.sawSyn = true; }
    else { f.sawSynAck = true; if (!f.established) f.state = "SYN/ACK"; }
  } else if (len > 0 || fin) {
    std::uint32_t end = seq + static_cast<std::uint32_t>(len) + (fin ? 1 : 0);
    if (!me.seen) {
      me.seen = true;
      me.nextSeq = end;
      if (!f.sawSyn && !f.established) { f.established = true; f.state = "Established (midstream)"; }
    } else {
      std::int32_t diff = static_cast<std::int32_t>(seq - me.nextSeq);
      if (len <= 1 && diff == -1 && !fin) {
        flag("Keep-alive probe");
      } else if (diff == 0) {
        me.nextSeq = end;
      } else if (diff < 0) {
        if (static_cast<std::int32_t>(end - me.nextSeq) <= 0) flag("Retransmission: " + num(len) + " bytes already seen at seq " + num(seq));
        else { flag("Partial retransmission: overlaps data already seen"); me.nextSeq = end; }
      } else {
        flag("Out-of-order or lost segment: " + num(static_cast<std::uint32_t>(diff)) + " bytes missing before this one");
        me.nextSeq = end;
      }
    }
  }

  if (ack && !syn && !fin && !rst && len == 0) {
    bool outstanding = other.seen && static_cast<std::int32_t>(other.nextSeq - i.tcpAck) > 0;
    if (me.haveAck && i.tcpAck == me.lastAck && i.tcpWin == me.lastWin && outstanding) {
      ++me.dupAcks;
      flag("Duplicate ACK #" + std::to_string(me.dupAcks) + ": receiver is missing data (loss or reordering)");
    } else {
      me.dupAcks = 0;
    }
  } else if (len > 0) {
    me.dupAcks = 0;
  }
  if (ack) { me.lastAck = i.tcpAck; me.haveAck = true; me.lastWin = i.tcpWin; }

  if (ack && d == 0 && f.sawSynAck && !f.established && !syn) { f.established = true; f.state = "Established"; }
  if (fin) {
    me.fin = true;
    if (!f.reset) f.state = (f.dir[0].fin && f.dir[1].fin) ? "Closed" : "Closing";
  }
  if (f.state.empty()) f.state = "TCP";
}

// Store::updateStats feeds the statistics screen. The host and service tables
// are capped so that a scan cannot grow them without limit, and the per-second
// counts live in a fixed ring.
void Store::updateStats(const Captured& c) {
  const std::uint64_t bytes = c.raw.wireLen ? c.raw.wireLen : c.raw.data.size();
  stats_.packets++;
  stats_.bytes += bytes;
  stats_.last = c.raw.ts;
  auto& pc = stats_.byProto[c.info.proto];
  pc.packets++; pc.bytes += bytes;
  if (c.info.ipProto >= 0 && stats_.hosts.size() < 50000) {
    for (const std::string* h : {&c.info.src, &c.info.dst}) { auto& x = stats_.hosts[*h]; x.packets++; x.bytes += bytes; }
  }
  if (c.info.hasPorts && stats_.services.size() < 50000) {
    unsigned p = std::min(c.info.sport, c.info.dport);
    if (p == 0) p = std::max(c.info.sport, c.info.dport);
    auto& x = stats_.services[num(p) + (c.info.ipProto == 6 ? "/tcp" : "/udp")];
    x.packets++; x.bytes += bytes;
  }
  std::int64_t sec = std::chrono::duration_cast<std::chrono::seconds>(c.raw.ts.time_since_epoch()).count();
  std::size_t slot = static_cast<std::size_t>(((sec % kRing) + kRing) % kRing);
  if (ringSec_[slot] != sec) { ringSec_[slot] = sec; ringCount_[slot] = 0; }
  ringCount_[slot]++;
  if (sec > lastSec_ || stats_.packets == 1) lastSec_ = sec;
}

// Store::top returns the n biggest entries by bytes.
std::vector<std::pair<std::string, Counter>> Store::top(const std::unordered_map<std::string, Counter>& m, std::size_t n) const {
  std::vector<std::pair<std::string, Counter>> v(m.begin(), m.end());
  std::sort(v.begin(), v.end(), [](auto& a, auto& b) { return a.second.bytes != b.second.bytes ? a.second.bytes > b.second.bytes : a.first < b.first; });
  if (v.size() > n) v.resize(n);
  return v;
}

// Store::packetsPerSecond reads the ring for the traffic graph.
std::vector<unsigned> Store::packetsPerSecond(int seconds) const {
  std::vector<unsigned> out;
  if (seconds > kRing) seconds = kRing;
  for (int i = seconds - 1; i >= 0; --i) {
    std::int64_t s = lastSec_ - i;
    std::size_t slot = static_cast<std::size_t>(((s % kRing) + kRing) % kRing);
    out.push_back(stats_.packets && ringSec_[slot] == s ? ringCount_[slot] : 0);
  }
  return out;
}

// Store::addCredential records a credential once.
bool Store::addCredential(const Credential& c) {
  std::string key = std::to_string(c.no) + '\x01' + c.kind + '\x01' + c.detail;
  if (creds_.size() >= kMaxCredentials || !credKeys_.insert(key).second) return false;
  creds_.push_back(c);
  return true;
}

// Store::learnedFrom and nameFor translate an address to a hostname, preferring
// what DNS answers in the capture said over live reverse lookups.
std::string Store::learnedFrom(const std::string& ip, std::uint64_t* no) const {
  const Learned* l = names_.get(ip);
  if (!l) return "";
  if (no) *no = l->no;
  return l->name;
}

std::string Store::nameFor(const std::string& ip) const {
  std::string n = learnedFrom(ip);
  if (n.empty() && reverse_) n = reverse_(ip);
  return n;
}

// Store::setFilter applies a new display filter. A bad expression leaves the old
// one in force.
bool Store::setFilter(const std::string& expr, std::string& err) {
  auto f = Filter::compile(expr, err);
  if (!f) return false;
  filter_ = f->root() ? f : nullptr;
  filterText_ = expr;
  refilter();
  return true;
}

void Store::refilter() {
  visible_.clear();
  for (auto& c : pkts_) if (passes(c)) visible_.push_back(c.no);
}

// Marks, comments and hidden flows. Each re-runs the filter only if the change
// could alter what is visible.
void Store::toggleMark(std::uint64_t no) {
  Captured* c = findMutable(no);
  if (!c) return;
  c->marked = !c->marked;
  if (c->marked) marks_.insert(no); else marks_.erase(no);
  if (filterText_.find("marked") != std::string::npos) refilter();
}

void Store::setComment(std::uint64_t no, const std::string& text) {
  Captured* c = findMutable(no);
  if (!c) return;
  c->raw.comment = text;
  if (filterText_.find("comment") != std::string::npos) refilter();
}

std::size_t Store::markedCount() const { return marks_.size(); }

void Store::hideFlow(std::uint32_t id) { if (id) { hidden_.insert(id); refilter(); } }
void Store::unhideAll() { if (!hidden_.empty()) { hidden_.clear(); refilter(); } }

// Store::findText is the "find" command: it searches everything readable about a
// packet, then the raw payload bytes.
int Store::findText(const std::string& needle, int from, int dir) const {
  if (needle.empty() || visible_.empty()) return -1;
  std::string n = needle;
  for (auto& ch : n) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  const int count = static_cast<int>(visible_.size());
  for (int step = 1; step <= count; ++step) {
    int idx = ((from + dir * step) % count + count) % count;
    const Captured* c = find(visible_[static_cast<std::size_t>(idx)]);
    if (!c) continue;
    const PacketInfo& i = c->info;
    bool hit = icontains(c->raw.comment, n) || icontains(i.summary, n) || icontains(i.proto, n) || icontains(i.src, n) || icontains(i.dst, n) || icontains(i.sni, n);
    for (auto* v : {&i.notes, &i.strings}) for (auto& s : *v) if (!hit && icontains(s, n)) hit = true;
    if (!hit && i.payloadLen && i.payloadOff + i.payloadLen <= c->raw.bytes().size()) {
      const std::uint8_t* d = c->raw.bytes().data() + i.payloadOff;
      hit = std::search(d, d + i.payloadLen, n.begin(), n.end(), [](std::uint8_t a, char b) { return std::tolower(a) == static_cast<unsigned char>(b); }) != d + i.payloadLen;
    }
    if (hit) return idx;
  }
  return -1;
}

}  // namespace aperture
