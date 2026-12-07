// (C) Float64 2016 MIT license

// Throughput check: how many packets/second can decode() and Store::add() sustain?
#include <chrono>
#include <cstdio>

#include "core/store.hpp"
#include "parse/decode.hpp"
#include "sample_traffic.hpp"

// Prints the rate; there is no pass or fail.
int main() {
  auto frames = sample::traffic();
  const int rounds = 40000;  // x ~44 frames
  using clk = std::chrono::steady_clock;
  std::size_t total = 0, bytes = 0;

  auto t0 = clk::now();
  for (int r = 0; r < rounds; ++r)
    for (auto& f : frames) { aperture::PacketInfo i = aperture::decode(f.data.data(), f.data.size(), f.data.size()); total += i.proto.size(); bytes += f.data.size(); }
  double dec = std::chrono::duration<double>(clk::now() - t0).count();
  std::size_t n = static_cast<std::size_t>(rounds) * frames.size();
  std::printf("decode only        : %.2f M packets/s  (%.0f MB/s of frames)  [%zu]\n", static_cast<double>(n) / dec / 1e6, static_cast<double>(bytes) / dec / 1e6, total);

  aperture::Store store(200000);
  t0 = clk::now();
  std::size_t k = 0;
  for (int r = 0; r < rounds / 4; ++r)
    for (auto& f : frames) {
      aperture::RawPacket raw;
      raw.data = f.data;
      raw.wireLen = static_cast<std::uint32_t>(f.data.size());
      raw.ts = std::chrono::system_clock::time_point{} + std::chrono::microseconds(++k * 50);
      aperture::PacketInfo i = aperture::decode(raw.data.data(), raw.data.size(), raw.wireLen);
      store.add(std::move(raw), std::move(i));
    }
  double add = std::chrono::duration<double>(clk::now() - t0).count();
  std::printf("decode + store.add : %.2f M packets/s  (flows tracked: %zu)\n", static_cast<double>(k) / add / 1e6, store.flows().size());
}
