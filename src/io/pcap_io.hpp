// (C) Float64 2016 MIT license
#pragma once
// Reads classic pcap (both byte orders, micro/nanosecond) and pcapng; writes classic pcap.
// Other link types that carry IP are converted to Ethernet while reading.
#include <cctype>
#include <fstream>
#include <string>
#include <vector>

#include "capture/capture_source.hpp"

namespace aperture {

// PcapReader reads a capture file one packet at a time.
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
  unsigned link_ = 1;  // classic pcap's one link type
  std::string err_;
};

// pcapng writer: nanosecond timestamps and per-packet comments.
class PcapngWriter {
 public:
  bool open(const std::string& path, std::string& err);
  void write(const RawPacket& p);
  void flush() { out_.flush(); }
  void close();
  std::uint64_t bytesWritten() const { return bytes_; }
  ~PcapngWriter() { close(); }

 private:
  std::ofstream out_;
  std::uint64_t bytes_ = 0;
};

// PcapWriter writes classic pcap, the most widely readable format.
class PcapWriter {
 public:
  bool open(const std::string& path, std::string& err);
  void write(const RawPacket& p);
  void flush() { out_.flush(); }
  void close();
  std::uint64_t bytesWritten() const { return bytes_; }
  ~PcapWriter() { close(); }

 private:
  std::ofstream out_;
  std::uint64_t bytes_ = 0;
};

// wantsPcapng decides the output format from the file extension.
inline bool wantsPcapng(const std::string& path) {
  auto dot = path.rfind('.');
  if (dot == std::string::npos) return false;
  std::string ext = path.substr(dot);
  for (auto& c : ext) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return ext == ".pcapng";
}

// Saves packets to a file whose format follows its extension (.pcapng keeps comments, anything else is classic pcap).
class AnyWriter {
 public:
  bool open(const std::string& path, std::string& err);
  void write(const RawPacket& p) { if (ng_) pcapng_.write(p); else pcap_.write(p); }
  void flush() { if (ng_) pcapng_.flush(); else pcap_.flush(); }
  void close() { pcapng_.close(); pcap_.close(); }
  std::uint64_t bytesWritten() const { return ng_ ? pcapng_.bytesWritten() : pcap_.bytesWritten(); }

 private:
  bool ng_ = false;
  PcapngWriter pcapng_;
  PcapWriter pcap_;
};

}  // namespace aperture
