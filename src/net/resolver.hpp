// (C) Float64 2016 MIT license
#pragma once
// Background reverse-DNS lookups. Disabled by default: every lookup is a DNS query that
// leaves this machine (and shows up on the network you're sniffing).
#include <atomic>
#include <condition_variable>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <thread>

#include "core/capped.hpp"

namespace aperture {

// Resolver looks names up on its own thread, because a lookup can block for
// seconds.
class Resolver {
 public:
  Resolver();
  ~Resolver();
  void setEnabled(bool on) { enabled_ = on; }
  bool enabled() const { return enabled_; }
  // Returns a cached name or "". When enabled and not yet asked, queues a lookup.
  std::string lookup(const std::string& ip);

 private:
  void run();
  std::atomic<bool> enabled_{false}, stop_{false};
  std::mutex mu_;
  std::condition_variable cv_;
  std::deque<std::string> queue_;
  Capped<std::string, std::string, 10000> cache_;  // "" = looked up, no name
  std::thread th_;
};

}  // namespace aperture
