#include "core/flow_analysis.hpp"

#include <algorithm>

#include "core/stream.hpp"

namespace photon {
namespace {

bool looksLikeClient(const std::string& d) {
  static const char* pre[] = {"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ", "PRI * HTTP/2.0"};
  for (auto p : pre) if (d.compare(0, std::string(p).size(), p) == 0) return true;
  return false;
}

}  // namespace

bool FlowAnalyzer::loadKeyLog(const std::string& path, std::string& err) {
  if (!keys_.load(path, err)) return false;
  invalidate();
  return true;
}

const FlowAnalysis& FlowAnalyzer::get(const Store& store, std::uint32_t flowId) {
  static const FlowAnalysis kEmpty;
  const Flow* f = store.flow(flowId);
  if (!f) return kEmpty;
  const auto now = std::chrono::steady_clock::now();
  auto it = cache_.find(flowId);
  if (it != cache_.end()) {
    FlowAnalysis& c = it->second;
    if (c.packetCount == f->packets.size() || now - c.computed < std::chrono::seconds(1)) return c;
  }
  FlowAnalysis fa;
  fa.packetCount = f->packets.size();
  fa.computed = now;
  if (f->ipProto == 6) {
    Reassembled ra = reassemble(store, flowId);
    if (f->tls && hasKeyLog()) {
      fa.tls = decryptStreams(ra.dir, keys_);
      if (fa.tls.decrypted) {
        fa.app = decodeApplication(fa.tls.app[0], fa.tls.app[1]);
        fa.appFromTls = true;
      }
    }
    if (!fa.appFromTls && !f->tls) {
      // The initiator is usually the client; a capture that began midstream may have it the other way round.
      bool swap = !looksLikeClient(ra.dir[0].data) && looksLikeClient(ra.dir[1].data);
      fa.app = decodeApplication(ra.dir[swap ? 1 : 0], ra.dir[swap ? 0 : 1]);
    }
    for (auto& o : fa.app.objects) o.flowId = flowId;
  }
  return cache_[flowId] = std::move(fa);
}

bool FlowAnalyzer::pump(Store& store) {
  bool any = false;
  if (keys_.refresh()) invalidate();
  if (!hasKeyLog()) return false;
  for (const Flow& f : store.flows()) {
    if (!f.tls) continue;
    const FlowAnalysis& fa = get(store, f.id);
    if (!fa.appFromTls) continue;
    for (auto& c : fa.app.creds) {
      Credential cr;
      cr.no = c.no;
      cr.kind = c.kind + " (inside TLS)";
      cr.detail = c.detail;
      cr.src = f.a;
      cr.dst = f.b;
      any |= store.addCredential(cr);
    }
  }
  return any;
}

std::vector<HttpObject> FlowAnalyzer::allObjects(const Store& store) {
  std::vector<HttpObject> out;
  for (const Flow& f : store.flows()) {
    if (f.ipProto != 6 || f.totalBytes() < 150) continue;
    const FlowAnalysis& fa = get(store, f.id);
    out.insert(out.end(), fa.app.objects.begin(), fa.app.objects.end());
  }
  return out;
}

}  // namespace photon
