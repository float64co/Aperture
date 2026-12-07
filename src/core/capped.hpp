// (C) Float64 2016 MIT license
#pragma once
// Size limits for the tables that remember things about network traffic.
//
// Anyone on the network chooses how many distinct addresses, names and
// connections we see, so every such table needs a ceiling or a long capture (or
// a hostile one) can exhaust memory.

#include <cstddef>
#include <deque>
#include <map>
#include <utility>

namespace aperture {

// Capped is a map that holds at most Max entries, discarding the oldest inserted
// to make room. It offers only the operations its users need.
//
// A reference or iterator stays valid until its own entry is erased or evicted,
// so do not hold one across the insertion of another key.
template <class K, class V, std::size_t Max>
class Capped {
 public:
  using Map = std::map<K, V>;
  using iterator = typename Map::iterator;

  iterator begin() { return m_.begin(); }
  iterator end() { return m_.end(); }
  iterator find(const K& k) { return m_.find(k); }
  // get returns the value stored for k, or nullptr, without inserting.
  const V* get(const K& k) const { auto it = m_.find(k); return it == m_.end() ? nullptr : &it->second; }
  std::size_t size() const { return m_.size(); }

  V& operator[](const K& k) { return emplace(k, V()).first->second; }

  std::pair<iterator, bool> emplace(const K& k, V v) {
    auto it = m_.find(k);
    if (it != m_.end()) return {it, false};
    while (m_.size() >= Max && !order_.empty()) {
      m_.erase(order_.front());
      order_.pop_front();
    }
    // erase() leaves stale keys in order_; drop them before they pile up.
    if (order_.size() >= 2 * Max) {
      std::deque<K> live;
      for (auto& key : order_)
        if (m_.count(key)) live.push_back(key);
      order_.swap(live);
    }
    order_.push_back(k);
    return m_.emplace(k, std::move(v));
  }

  iterator erase(iterator it) { return m_.erase(it); }
  void clear() { m_.clear(); order_.clear(); }

 private:
  Map m_;
  std::deque<K> order_;
};

// trimFront drops the oldest elements of a history until at most max remain.
template <class Q>
void trimFront(Q& q, std::size_t max) {
  while (q.size() > max) q.pop_front();
}

}  // namespace aperture
