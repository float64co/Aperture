// (C) Float64 2016 MIT license

// Writes the scripted sample capture to a pcap file:  mksample examples/sample.pcap
#include <iostream>

#include "../tests/sample_traffic.hpp"
#include "io/pcap_io.hpp"

// The traffic itself is scripted in tests/sample_traffic.hpp.
int main(int argc, char** argv) {
  if (argc != 2 && argc != 3) { std::cerr << "usage: mksample sample.pcap [suspicious.pcap]\n"; return 2; }
  const auto base = std::chrono::system_clock::time_point{} + std::chrono::seconds(1767268800);  // 2026-01-01 12:00:00 UTC
  auto write = [&](const char* path, const std::vector<sample::Frame>& frames) {
    aperture::PcapWriter w;
    std::string err;
    if (!w.open(path, err)) { std::cerr << err << "\n"; return false; }
    for (auto& f : frames) {
      aperture::RawPacket p;
      p.ts = base + std::chrono::duration_cast<std::chrono::system_clock::duration>(std::chrono::duration<double>(f.t));
      p.data = f.data;
      p.wireLen = f.wire ? f.wire : static_cast<std::uint32_t>(f.data.size());
      w.write(p);
    }
    return true;
  };
  if (!write(argv[1], sample::traffic())) return 1;
  if (argc == 3 && !write(argv[2], sample::suspicious())) return 1;
  return 0;
}
