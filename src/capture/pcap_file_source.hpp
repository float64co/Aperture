// (C) Float64 2016 MIT license
#pragma once
// The file backend: a capture file presented as if it were an interface.

#include "capture/capture_source.hpp"
#include "io/pcap_io.hpp"

namespace aperture {

// Replays a pcap/pcapng file as fast as the consumer takes it. Works on every platform, needs no privileges.
class PcapFileSource final : public CaptureSource {
 public:
  bool open(const std::string& path, std::string& err) override {
    path_ = path;
    return reader_.open(path, err);
  }
  bool next(RawPacket& out, int) override {
    if (done_) return false;
    if (reader_.next(out)) return true;
    done_ = true;
    return false;
  }
  void close() override { done_ = true; }
  bool finished() const override { return done_; }
  std::string describe() const override { return "file " + path_; }
  const std::string& error() const { return reader_.error(); }

 private:
  PcapReader reader_;
  std::string path_;
  bool done_ = false;
};

}  // namespace aperture
