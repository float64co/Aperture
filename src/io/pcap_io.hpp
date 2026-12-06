#pragma once
// Reads classic pcap (both byte orders, micro/nanosecond) and pcapng; writes classic pcap.
// Ethernet link type only.
#include <fstream>
#include <string>
#include <vector>

#include "capture/capture_source.hpp"

namespace photon {

class PcapReader {
 public:
  bool open(const std::string& path, std::string& err);
  bool next(RawPacket& out);  // false at EOF or on a corrupt record (see error())
  const std::string& error() const { return err_; }

 private:
  struct Iface { unsigned link = 1; double tick = 1e-6; };
  bool nextClassic(RawPacket& out);
  bool nextNg(RawPacket& out);
  std::uint32_t u32(const unsigned char* p) const;
  std::uint16_t u16(const unsigned char* p) const;

  std::ifstream in_;
  bool ng_ = false, swap_ = false, nano_ = false;
  std::vector<Iface> ifaces_;
  std::string err_;
};

class PcapWriter {
 public:
  bool open(const std::string& path, std::string& err);
  void write(const RawPacket& p);
  void close();
  ~PcapWriter() { close(); }

 private:
  std::ofstream out_;
};

}  // namespace photon
