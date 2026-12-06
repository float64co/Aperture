// Writes the scripted sample capture to a pcap file:  mksample examples/sample.pcap
#include <iostream>

#include "../tests/sample_traffic.hpp"
#include "io/pcap_io.hpp"

int main(int argc, char** argv) {
  if (argc != 2) { std::cerr << "usage: mksample out.pcap\n"; return 2; }
  photon::PcapWriter w;
  std::string err;
  if (!w.open(argv[1], err)) { std::cerr << err << "\n"; return 1; }
  const auto base = std::chrono::system_clock::time_point{} + std::chrono::seconds(1767268800);  // 2026-01-01 12:00:00 UTC
  for (auto& f : sample::traffic()) {
    photon::RawPacket p;
    p.ts = base + std::chrono::duration_cast<std::chrono::system_clock::duration>(std::chrono::duration<double>(f.t));
    p.data = f.data;
    p.wireLen = static_cast<std::uint32_t>(f.data.size());
    w.write(p);
  }
  return 0;
}
