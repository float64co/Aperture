// (C) Float64 2016 MIT license

// The capture thread: read, decode, filter, record, queue.

#include "session/session.hpp"

#include <chrono>

#include "bpf/bpf.hpp"
#include "capture/pcap_file_source.hpp"
#include "capture/privileges.hpp"

namespace aperture {

// Session::start opens the source, pushes as much of the capture filter as it
// can into the kernel, and launches the thread.
bool Session::start(const SessionOptions& opt, std::string& err) {
  if (!opt.captureFilter.empty()) {
    filter_ = Filter::compile(opt.captureFilter, err);
    if (!filter_) { err = "capture filter: " + err; return false; }
  }
  if (!opt.remote.host.empty()) {
    src_ = makeRemoteSource(opt.remote);
    if (!src_) { err = "remote capture is not available on this platform"; return false; }
    if (!src_->open("", err)) return false;
  } else if (!opt.readFile.empty()) {
    auto f = std::make_unique<PcapFileSource>();
    if (!f->open(opt.readFile, err)) return false;
    src_ = std::move(f);
  } else {
    src_ = makeCaptureSource();
    if (!src_) { err = "no live capture backend for this platform yet; use -r FILE to read a capture file"; return false; }
    src_->setBufferMegabytes(opt.ringMb);
    if (!src_->open(opt.iface, err)) return false;
    if (filter_ && filter_->root()) {
      BpfProgram prog;
      std::string e;
      if (!compileBpf(*filter_, prog, e)) note_ = "kernel filter not used: " + e;
      else if (prog.insns.empty()) note_ = "capture filter runs after capture (nothing in it can run in the kernel)";
      else if (!src_->setKernelFilter(prog.insns, e)) note_ = "kernel filter not attached: " + e;
      else note_ = "capture filter: " + std::to_string(prog.pushed) + " of " + std::to_string(prog.total) + " terms run in the kernel" +
                   (prog.exact ? "" : ", the rest right after capture");
    }
  }
  desc_ = src_->describe();
  // The capture is open: shed privileges before any packet is read, any thread is
  // started or any file is created.
  if (opt.readFile.empty() && opt.remote.host.empty() && !dropPrivileges(err)) { src_->close(); return false; }
  if (!opt.record.path.empty() && !startRecording(opt.record, err)) { src_->close(); return false; }
  running_ = true;
  th_ = std::thread([this] { run(); });
  return true;
}

// Session::stop joins the thread before closing what it uses.
void Session::stop() {
  running_ = false;
  if (src_) src_->interrupt();
  if (th_.joinable()) th_.join();
  stopRecording();
  if (src_) src_->close();
}

// Session::run is the thread body. The kernel filter may let extra packets
// through, so the full filter is applied again here.
void Session::run() {
  while (running_) {
    if (buffered() >= kMaxInbox) {  // UI is behind: wait rather than grow without bound
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
      continue;
    }
    RawPacket raw;
    if (!src_->next(raw, 100)) {
      if (src_->finished()) break;
      continue;
    }
    DecodedPacket dp;
    const std::size_t pieces = defrag_.add(raw.data.data(), raw.data.size(),
                                           std::chrono::duration<double>(raw.ts.time_since_epoch()).count(), raw.whole);
    if (!pieces) raw.whole.clear();
    dp.info = decode(raw.bytes().data(), raw.bytes().size(), pieces ? 0 : raw.wireLen);
    if (pieces) dp.info.detail.push_back("IP: datagram reassembled from " + std::to_string(pieces) + " fragments");
    messages_.add(raw.bytes().data(), raw.bytes().size(), pieces ? 0 : raw.wireLen, dp.info);
    timing_.add(std::chrono::duration<double>(raw.ts.time_since_epoch()).count(), dp.info);
    // A lone fragment lacks the headers a filter looks at, so fragments are always
    // kept; dropping one would leave a recording with an incomplete datagram.
    if (filter_ && filter_->root() && !dp.info.fragment && !pieces) {
      FilterTarget t;
      t.info = &dp.info;
      t.data = raw.bytes().data();
      t.len = raw.bytes().size();
      t.wireLen = raw.wireLen;
      t.comment = &raw.comment;
      if (!filter_->matches(t)) { ++rejected_; continue; }
    }
    if (recording_) {
      std::lock_guard<std::mutex> rl(recMu_);
      if (!recorder_.write(raw)) { recError_ = recorder_.error().empty() ? "write failed" : recorder_.error(); recording_ = false; }
    }
    dp.raw = std::move(raw);
    std::lock_guard<std::mutex> lk(mu_);
    inbox_.push_back(std::move(dp));
  }
  eof_ = src_->finished();
}

// Session::drain moves queued packets to the caller.
std::size_t Session::drain(std::vector<DecodedPacket>& out, std::size_t max) {
  std::lock_guard<std::mutex> lk(mu_);
  std::size_t n = 0;
  while (n < max && !inbox_.empty()) {
    out.push_back(std::move(inbox_.front()));
    inbox_.pop_front();
    ++n;
  }
  return n;
}

// Recording state is shared with the capture thread and guarded by recMu_.
bool Session::startRecording(const RecorderOptions& opt, std::string& err) {
  std::lock_guard<std::mutex> lk(recMu_);
  recError_.clear();
  if (!recorder_.open(opt, err)) return false;
  recording_ = true;
  return true;
}

void Session::stopRecording() {
  std::lock_guard<std::mutex> lk(recMu_);
  recording_ = false;
  recorder_.close();
}

Session::RecStatus Session::recording() const {
  std::lock_guard<std::mutex> lk(recMu_);
  RecStatus r;
  r.active = recording_;
  r.file = recorder_.currentFile();
  r.packets = recorder_.packets();
  r.bytes = recorder_.totalBytes();
  r.files = recorder_.filesWritten();
  r.error = recError_;
  return r;
}

std::size_t Session::buffered() const {
  std::lock_guard<std::mutex> lk(mu_);
  return inbox_.size();
}

}  // namespace aperture
