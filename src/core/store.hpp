// (C) Float64 2016 MIT license
#pragma once
// The packet database behind the UI: packets, flows, TCP expert analysis, stats,
// learned hostnames, credentials, marks and the display filter. No terminal code in here.
#include <array>
#include <chrono>
#include <deque>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include "app/quic_initial.hpp"
#include "capture/capture_source.hpp"
#include "core/capped.hpp"
#include "core/findings.hpp"
#include "core/intel.hpp"
#include "filter/filter.hpp"
#include "parse/decode.hpp"

namespace aperture {

using TimePoint = std::chrono::system_clock::time_point;

// Captured is one packet as the Store keeps it: the bytes, what was decoded from
// them, and what has been learned about it since.
struct Captured {
  std::uint64_t no = 0;  // 1-based capture number, stable even after old packets are evicted
  RawPacket raw;
  PacketInfo info;
  std::uint32_t flowId = 0;        // 0 = not part of a flow (ARP, non-IP)
  std::vector<std::string> expert;  // TCP problems spotted (retransmissions, resets, ...)
  bool marked = false;
};

// FlowDir is the TCP bookkeeping for one direction of a flow, enough to spot
// retransmissions, gaps and duplicate acknowledgements.
struct FlowDir {
  bool seen = false, haveAck = false, fin = false;
  std::uint32_t nextSeq = 0, lastAck = 0;
  unsigned lastWin = 0;
  int dupAcks = 0;
  std::uint64_t packets = 0, bytes = 0;
};

// Flow is one conversation, identified by protocol and the two address:port
// pairs, regardless of direction.
struct Flow {
  std::uint32_t id = 0;
  int ipProto = -1;
  bool v6 = false;
  std::string a, b;  // endpoint addresses; a sent the first packet seen
  unsigned pa = 0, pb = 0;
  FlowDir dir[2];  // [0] a -> b, [1] b -> a
  TimePoint first, last;
  std::string state;
  bool sawSyn = false, sawSynAck = false, established = false, reset = false;
  bool tls = false;  // carries TLS records (candidate for decryption)
  std::string sni;   // server name, from the TLS ClientHello or a decrypted QUIC Initial
  int expertCount = 0;
  std::deque<std::uint64_t> packets;   // capture numbers still held by the Store
  std::string key;                     // the Store's lookup key for this flow
  std::uint64_t totalPackets() const { return dir[0].packets + dir[1].packets; }
  std::uint64_t totalBytes() const { return dir[0].bytes + dir[1].bytes; }
};

// Credential is a secret seen in the clear, with where and when it was seen.
struct Credential {
  std::uint64_t no = 0;
  std::string kind, detail, src, dst;
};

// Counter totals packets and bytes.
struct Counter {
  std::uint64_t packets = 0, bytes = 0;
};

// FlowTable holds the flows that still have packets, by id. Ids only increase
// and are never reused. Iterating yields the flows themselves, oldest first.
class FlowTable {
 public:
  class const_iterator {
   public:
    explicit const_iterator(std::map<std::uint32_t, Flow>::const_iterator it) : it_(it) {}
    const Flow& operator*() const { return it_->second; }
    const_iterator& operator++() { ++it_; return *this; }
    bool operator!=(const const_iterator& o) const { return it_ != o.it_; }

   private:
    std::map<std::uint32_t, Flow>::const_iterator it_;
  };
  const_iterator begin() const { return const_iterator(m_.begin()); }
  const_iterator end() const { return const_iterator(m_.end()); }
  std::size_t size() const { return m_.size(); }
  const Flow* find(std::uint32_t id) const { auto it = m_.find(id); return it == m_.end() ? nullptr : &it->second; }
  Flow& at(std::uint32_t id) { return m_.at(id); }
  Flow& add(Flow f) { const std::uint32_t id = f.id; return m_[id] = std::move(f); }
  void erase(std::uint32_t id) { m_.erase(id); }

 private:
  std::map<std::uint32_t, Flow> m_;
};

// Store holds the capture in memory.
//
// Memory is bounded: past the limit, the oldest packets are evicted. Capture
// numbers are never reused, so a number held elsewhere either still means the
// same packet or is no longer found. Statistics totals outlive eviction; a flow
// is forgotten once none of its packets remain.
//
// A Store is not thread-safe; only the UI (or batch) thread touches it.
class Store {
 public:
  explicit Store(std::size_t maxPackets = 200000) : max_(maxPackets) {}

  void add(RawPacket&& raw, PacketInfo&& info);

  // ---- packets -----------------------------------------------------------
  const std::deque<Captured>& packets() const { return pkts_; }
  const Captured* find(std::uint64_t no) const;
  Captured* findMutable(std::uint64_t no);
  std::uint64_t totalSeen() const { return nextNo_ - 1; }
  std::uint64_t firstNo() const { return pkts_.empty() ? nextNo_ : pkts_.front().no; }
  TimePoint firstTime() const { return firstTs_; }

  // ---- display filter, hiding, marks ---------------------------------------
  bool setFilter(const std::string& expr, std::string& err);
  const std::string& filterText() const { return filterText_; }
  const std::deque<std::uint64_t>& visible() const { return visible_; }
  void toggleMark(std::uint64_t no);
  std::size_t markedCount() const;
  void setComment(std::uint64_t no, const std::string& text);  // empty text removes the comment
  void hideFlow(std::uint32_t id);
  void unhideAll();
  std::size_t hiddenFlows() const { return hidden_.size(); }
  void refilter();

  // ---- flows ---------------------------------------------------------------
  const FlowTable& flows() const { return flows_; }
  const Flow* flow(std::uint32_t id) const { return flows_.find(id); }

  // ---- stats ---------------------------------------------------------------
  struct Stats {
    std::uint64_t packets = 0, bytes = 0;
    std::map<std::string, Counter> byProto;
    std::unordered_map<std::string, Counter> hosts;     // both ends of every IP packet
    std::unordered_map<std::string, Counter> services;  // "443/tcp"
    TimePoint last;
  };
  const Stats& stats() const { return stats_; }
  std::vector<std::pair<std::string, Counter>> top(const std::unordered_map<std::string, Counter>& m, std::size_t n) const;
  std::vector<unsigned> packetsPerSecond(int seconds) const;  // oldest first, ending at the newest packet

  // ---- names ---------------------------------------------------------------
  // Hostnames learned from DNS answers in the capture, then (optionally) reverse lookups.
  std::string nameFor(const std::string& ip) const;
  std::string learnedFrom(const std::string& ip, std::uint64_t* no = nullptr) const;
  void setReverseLookup(std::function<std::string(const std::string&)> fn) { reverse_ = std::move(fn); }

  // ---- security findings ------------------------------------------------
  const std::vector<Finding>& findings() const { return findings_.list(); }
  std::size_t findingCount(Severity atLeast) const { return findings_.count(atLeast); }
  // Raise a finding from outside (e.g. found inside decrypted traffic). `key` dedupes repeats.
  void reportFinding(const std::string& key, Severity sev, const std::string& kind, const std::string& title, const std::string& detail,
                     std::uint64_t pkt, std::uint32_t flow) { findings_.report(key, sev, kind, title, detail, pkt, flow); }
  // Optional data you supply: blocklist (IPs, domains, JA3), and GeoIP with the countries you expect to talk to.
  void setBlocklist(std::shared_ptr<const Blocklist> b) { findings_.setBlocklist(std::move(b)); }
  void setGeo(std::shared_ptr<const GeoDb> g, std::set<std::string> allowedCountries) { geo_ = g; findings_.setGeo(std::move(g), std::move(allowedCountries)); }
  const GeoDb* geo() const { return geo_.get(); }

  // ---- credentials -----------------------------------------------------------
  const std::vector<Credential>& credentials() const { return creds_; }
  // Adds a credential found after the fact (e.g. inside decrypted TLS). Returns false if it was already known.
  bool addCredential(const Credential& c);

  // ---- search ----------------------------------------------------------------
  // Searches the visible list from `from` (exclusive) in direction dir (+1/-1), wrapping. Returns index or -1.
  int findText(const std::string& needle, int from, int dir) const;

  FilterTarget target(const Captured& c) const;

 private:
  void evictOldest();
  void trackFlow(Captured& c);
  void trackQuic(Captured& c);
  void trackTcp(Flow& f, int d, Captured& c);
  bool passes(const Captured& c) const;
  void updateStats(const Captured& c);

  std::size_t max_;
  std::deque<Captured> pkts_;
  std::uint64_t nextNo_ = 1;
  TimePoint firstTs_{};

  std::shared_ptr<Filter> filter_;
  std::string filterText_;
  std::deque<std::uint64_t> visible_;
  std::set<std::uint32_t> hidden_;
  std::set<std::uint64_t> marks_;

  FlowTable flows_;
  std::uint32_t nextFlowId_ = 1;
  std::unordered_map<std::string, std::uint32_t> flowIndex_;

  Stats stats_;
  static constexpr int kRing = 180;
  std::array<std::int64_t, kRing> ringSec_{};
  std::array<unsigned, kRing> ringCount_{};
  std::int64_t lastSec_ = 0;

  struct Learned { std::string name; std::uint64_t no; };
  static constexpr std::size_t kMaxNames = 50000, kMaxCredentials = 10000;
  Capped<std::string, Learned, kMaxNames> names_;
  std::function<std::string(const std::string&)> reverse_;
  std::vector<Credential> creds_;
  std::set<std::string> credKeys_;
  QuicInitialTracker quic_;
  FindingsEngine findings_;
  std::shared_ptr<const GeoDb> geo_;
};

}  // namespace aperture
