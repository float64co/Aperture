// (C) Float64 2016 MIT license
#pragma once
// Capture to disk, optionally rotating (like tcpdump -C/-G/-W): a new file after N bytes or N seconds,
// keeping at most M files (a ring), so a long unattended capture cannot fill the disk.
#include <cstdint>
#include <deque>
#include <string>

#include "io/pcap_io.hpp"

namespace aperture {

struct RecorderOptions {
  std::string path;            // "capture.pcap" or "capture.pcapng" (the extension picks the format)
  std::uint64_t maxBytes = 0;  // rotate after this many bytes (0 = never)
  double maxSeconds = 0;       // rotate after this many seconds (0 = never)
  unsigned maxFiles = 0;       // keep only the newest N files (0 = keep all); needs rotation
};

class Recorder {
 public:
  bool open(const RecorderOptions& opt, std::string& err);
  bool write(const RawPacket& p);  // false on I/O error (see error())
  void flush() { writer_.flush(); }
  void close();
  bool active() const { return active_; }
  const std::string& currentFile() const { return current_; }
  std::uint64_t packets() const { return packets_; }
  std::uint64_t totalBytes() const { return total_ + (active_ ? writer_.bytesWritten() : 0); }
  unsigned filesWritten() const { return fileCount_; }
  const std::string& error() const { return err_; }
  ~Recorder() { close(); }

 private:
  bool startFile(const RawPacket* first);
  std::string nextName(const RawPacket* first);

  RecorderOptions opt_;
  AnyWriter writer_;
  bool active_ = false;
  std::string current_, err_;
  std::deque<std::string> files_;
  std::uint64_t packets_ = 0, total_ = 0;
  unsigned fileCount_ = 0;
  std::chrono::system_clock::time_point fileStart_{};
};

}  // namespace aperture
