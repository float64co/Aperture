// (C) Float64 2016 MIT license
#pragma once
// Per-flow deep analysis on demand: TLS decryption (when a key log is loaded) and application decoding
// (HTTP/1.x, HTTP/2). Results are cached and refreshed as the flow grows.
#include <chrono>
#include <map>
#include <string>
#include <vector>

#include "app/appdecode.hpp"
#include "core/store.hpp"
#include "core/tls_decrypt.hpp"

namespace aperture {

// FlowAnalysis is the cached result for one flow.
struct FlowAnalysis {
  std::size_t packetCount = 0;
  std::chrono::steady_clock::time_point computed{};
  TlsDecrypted tls;
  AppDecoded app;
  bool appFromTls = false;  // `app` was decoded from decrypted TLS data
};

// FlowAnalyzer does the expensive per-flow work only when asked, and remembers
// the answer.
class FlowAnalyzer {
 public:
  bool loadKeyLog(const std::string& path, std::string& err);
  bool hasKeyLog() const { return !keys_.path().empty(); }
  const KeyLog& keyLog() const { return keys_; }

  // Returns the (possibly slightly stale: refreshed at most once a second) analysis of a flow.
  const FlowAnalysis& get(const Store& store, std::uint32_t flowId);

  // Housekeeping to call about once a second: reloads the key log, decodes TLS flows, and adds credentials
  // found inside decrypted traffic to the store. Returns true if anything new was found.
  bool pump(Store& store);

  // Every downloadable HTTP object in the capture (plain HTTP and decrypted TLS).
  std::vector<HttpObject> allObjects(const Store& store);

  void invalidate() { cache_.clear(); }

 private:
  KeyLog keys_;
  std::map<std::uint32_t, FlowAnalysis> cache_;
};

}  // namespace aperture
