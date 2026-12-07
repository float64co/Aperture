// (C) Float64 2016 MIT license

// Tying reassembly, TLS decryption and HTTP decoding together.

#include "core/flow_analysis.hpp"

#include <algorithm>

#include "core/stream.hpp"

namespace aperture {
namespace {

// looksLikeClient reports whether a stream starts like an HTTP request.
bool looksLikeClient(const std::string& d) {
  static const char* pre[] = {"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ", "PRI * HTTP/2.0"};
  for (auto p : pre) if (d.compare(0, std::string(p).size(), p) == 0) return true;
  return false;
}

}  // namespace

// FlowAnalyzer::loadKeyLog loads the secrets and discards cached results, which
// may now be decryptable.
bool FlowAnalyzer::loadKeyLog(const std::string& path, std::string& err) {
  if (!keys_.load(path, err)) return false;
  invalidate();
  return true;
}

// FlowAnalyzer::get recomputes a flow only if it has grown, and then at most
// once a second, so a busy flow cannot stall the UI.
const FlowAnalysis& FlowAnalyzer::get(const Store& store, std::uint32_t flowId) {
  static const FlowAnalysis kEmpty;
  const Flow* f = store.flow(flowId);
  if (!f) return kEmpty;
  const auto now = std::chrono::steady_clock::now();
  auto it = cache_.find(flowId);
  if (it != cache_.end()) {
    FlowAnalysis& c = it->second;
    if (c.packetCount == f->totalPackets() || now - c.computed < std::chrono::seconds(1)) return c;
  }
  FlowAnalysis fa;
  fa.packetCount = static_cast<std::size_t>(f->totalPackets());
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

// FlowAnalyzer::pump turns what decryption revealed into findings and
// credentials.
bool FlowAnalyzer::pump(Store& store) {
  bool any = false;
  if (keys_.refresh()) invalidate();
  for (auto it = cache_.begin(); it != cache_.end();)  // results for flows the Store has forgotten
    it = store.flow(it->first) ? std::next(it) : cache_.erase(it);
  if (!hasKeyLog()) return false;
  for (const Flow& f : store.flows()) {
    if (!f.tls) continue;
    const FlowAnalysis& fa = get(store, f.id);
    if (!fa.appFromTls) continue;
    for (auto& ck : fa.app.cookies) {  // cookie hygiene is only meaningful for traffic that was inside TLS
      std::string n = ck.name;
      for (auto& ch : n) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
      bool sensitive = false;
      for (const char* k : {"sess", "sid", "auth", "token", "jwt", "login", "remember"}) sensitive |= n.find(k) != std::string::npos;
      if (!sensitive) continue;
      std::string where = ck.host.empty() ? f.b : ck.host;
      if (!ck.secure)
        store.reportFinding("cookie-secure|" + where + "|" + ck.name, Severity::Low, "Cookie without Secure", "Cookie '" + ck.name + "' from " + where + " is set without the Secure flag",
                            "Without Secure the browser also sends this cookie over plain HTTP, where anyone on the path can read it and hijack the session.", ck.no, f.id);
      if (!ck.httpOnly)
        store.reportFinding("cookie-httponly|" + where + "|" + ck.name, Severity::Low, "Cookie without HttpOnly", "Session cookie '" + ck.name + "' from " + where + " is readable by page scripts",
                            "Without HttpOnly, any script on the page (including an injected one) can steal the cookie.", ck.no, f.id);
    }
    for (auto& c : fa.app.creds) {
      if (c.inUrl)
        store.reportFinding("urlsecret|" + c.kind + "|" + f.b, Severity::Medium, "Secret in URL", c.kind + " sent in the URL to " + f.b + " (inside TLS)",
                            "Secrets in a URL end up in server logs, browser history and Referer headers even though the connection is encrypted. Use a request header or body instead.", c.no, f.id);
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

// FlowAnalyzer::allObjects gathers downloads from every flow big enough to hold
// one.
std::vector<HttpObject> FlowAnalyzer::allObjects(const Store& store) {
  std::vector<HttpObject> out;
  for (const Flow& f : store.flows()) {
    if (f.ipProto != 6 || f.totalBytes() < 150) continue;
    const FlowAnalysis& fa = get(store, f.id);
    out.insert(out.end(), fa.app.objects.begin(), fa.app.objects.end());
  }
  return out;
}

}  // namespace aperture
