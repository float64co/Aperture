// (C) Float64 2016 MIT license

// libFuzzer harness (clang):  cmake -B build-fuzz -DAPERTURE_FUZZ=ON -DCMAKE_CXX_COMPILER=clang++
//                             build-fuzz/fuzz_decode corpus/ -max_len=1600
// Seed corpus: run `mksample` and split examples/sample.pcap into files, or just start empty.
#include <cstddef>
#include <cstdint>

#include "bpf/bpf.hpp"
#include "filter/filter.hpp"
#include "parse/decode.hpp"

// LLVMFuzzerTestOneInput treats the input first as a frame, then as a filter
// expression. It must return without crashing for any bytes at all.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  aperture::PacketInfo info = aperture::decode(data, size, size);
  static const char* exprs[] = {"tcp and port 443", "http or tls or dns", "contains \"password\"", "host 10.0.0.1 and not arp",
                                "flag syn and len > 60", "net 192.168.0.0/16 and udp"};
  for (const char* e : exprs) {
    std::string err;
    auto f = aperture::Filter::compile(e, err);
    aperture::FilterTarget t;
    t.info = &info; t.data = data; t.len = size; t.wireLen = static_cast<std::uint32_t>(size);
    f->matches(t);
  }
  // The same bytes as a filter expression exercise the tokenizer and parser.
  std::string text(reinterpret_cast<const char*>(data), size > 200 ? 200 : size), err;
  if (auto f = aperture::Filter::compile(text, err)) {
    aperture::BpfProgram prog;
    aperture::compileBpf(*f, prog, err);
  }
  return 0;
}
