// (C) Float64 2016 MIT license
#pragma once
// A running capture: opens a live interface or a pcap file, applies the capture filter
// (in the kernel where possible), and decodes packets on a worker thread so the UI never has to.
#include <atomic>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "capture/capture_source.hpp"
#include "capture/remote_source.hpp"
#include "dissect/messages.hpp"
#include "dissect/timing.hpp"
#include "filter/filter.hpp"
#include "io/recorder.hpp"
#include "parse/defrag.hpp"
#include "parse/decode.hpp"

namespace aperture {

// SessionOptions says what to capture and how.
struct SessionOptions {
  std::string iface;          // live capture interface ("" = backend default / all)
  std::string readFile;       // replay this pcap/pcapng instead of capturing live
  std::string captureFilter;  // filter expression applied before packets are kept
  unsigned ringMb = 64;       // kernel capture buffer; bigger absorbs bursts
  RecorderOptions record;     // write accepted packets to disk (path empty = off)
  RemoteOptions remote;       // capture on another machine (host empty = off)
};

// DecodedPacket is what the capture thread hands to the consumer.
struct DecodedPacket {
  RawPacket raw;
  PacketInfo info;
};

// Session owns the capture thread. The consumer polls drain().
class Session {
 public:
  ~Session() { stop(); }
  bool start(const SessionOptions& opt, std::string& err);
  void stop();

  // Moves up to `max` decoded packets into `out`; returns how many.
  std::size_t drain(std::vector<DecodedPacket>& out, std::size_t max);
  std::size_t buffered() const;
  bool eof() const { return eof_; }  // file replay finished (and everything was drained)
  std::uint64_t drops() const { return src_ ? src_->drops() : 0; }
  std::uint64_t rejectedByFilter() const { return rejected_; }
  const std::string& describe() const { return desc_; }
  const std::string& note() const { return note_; }  // e.g. how much of the capture filter runs in the kernel

  // Recording can be started and stopped while capturing.
  bool startRecording(const RecorderOptions& opt, std::string& err);
  void stopRecording();
  struct RecStatus { bool active = false; std::string file; std::uint64_t packets = 0, bytes = 0; unsigned files = 0; std::string error; };
  RecStatus recording() const;

 private:
  void run();

  std::unique_ptr<CaptureSource> src_;
  Defragmenter defrag_;  // used only by the capture thread
  dissect::MessageAssembler messages_;  // likewise
  dissect::Timing timing_;              // likewise
  std::shared_ptr<Filter> filter_;
  std::thread th_;
  std::atomic<bool> running_{false}, eof_{false};
  std::atomic<std::uint64_t> rejected_{0};
  mutable std::mutex mu_;
  std::deque<DecodedPacket> inbox_;
  std::string desc_, note_;
  mutable std::mutex recMu_;
  Recorder recorder_;
  std::atomic<bool> recording_{false};
  std::string recError_;
  static constexpr std::size_t kMaxInbox = 100000;  // backpressure: the capture waits (kernel buffers) instead of eating RAM
};

}  // namespace aperture
