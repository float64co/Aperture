// (C) Float64 2016 MIT license

// Fuzzes everything that happens to a capture file: reading, reassembling
// fragments, decoding, tracking flows, findings, TLS decryption, HTTP object
// extraction and export. Built by tools/fuzz_afl.sh, or as a libFuzzer target.
//
// APERTURE_FUZZ_KEYS may name a TLS key log, so that decryption is reached.
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#ifdef _WIN32
#include <process.h>
#define getpid _getpid
#else
#include <unistd.h>
#endif

#include "core/export.hpp"
#include "core/flow_analysis.hpp"
#include "core/store.hpp"
#include "core/triage.hpp"
#include "dissect/timing.hpp"
#include "dissect/messages.hpp"
#include "io/pcap_io.hpp"
#include "parse/decode.hpp"
#include "parse/defrag.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  using namespace aperture;
  // The reader takes a path, so the input goes to a scratch file first.
  static const std::string base = "/dev/shm/aperture-fuzz-" + std::to_string(getpid());
  const std::string path = base + ".pcap";
  std::FILE* f = std::fopen(path.c_str(), "wb");
  if (!f) return 0;
  std::fwrite(data, 1, size, f);
  std::fclose(f);

  PcapReader reader;
  std::string err;
  if (!reader.open(path, err)) return 0;
  Store store(2000);
  Defragmenter defrag;
  dissect::MessageAssembler messages;
  dissect::Timing timing;
  RawPacket raw;
  for (int n = 0; n < 4000 && reader.next(raw); ++n) {
    const std::size_t pieces = defrag.add(raw.data.data(), raw.data.size(),
                                          std::chrono::duration<double>(raw.ts.time_since_epoch()).count(), raw.whole);
    if (!pieces) raw.whole.clear();
    PacketInfo info = decode(raw.bytes().data(), raw.bytes().size(), pieces ? 0 : raw.wireLen);
    messages.add(raw.bytes().data(), raw.bytes().size(), pieces ? 0 : raw.wireLen, info);
    timing.add(std::chrono::duration<double>(raw.ts.time_since_epoch()).count(), info);
    store.add(std::move(raw), std::move(info));
    raw = RawPacket();
  }
  FlowAnalyzer analyzer;
  if (const char* keys = std::getenv("APERTURE_FUZZ_KEYS")) analyzer.loadKeyLog(keys, err);
  analyzer.pump(store);
  analyzer.allObjects(store);
  store.setFilter("tcp or dns or contains \"password\" or http.status >= 400 or dns.qname contains \"x\"", err);
  triage(store);
  const std::string out = base + ".json";
  exportPackets(store, out, false, err);
  return 0;
}
