// (C) Float64 2016 MIT license

// Writing the capture to disk as it happens, with optional rotation.

#include "io/recorder.hpp"

#include <cstdio>
#include <ctime>
#include <filesystem>

namespace aperture {

// Recorder::open resets the counters and starts the first file.
bool Recorder::open(const RecorderOptions& opt, std::string& err) {
  close();
  opt_ = opt;
  if (opt_.path.empty()) { err = "no file name given"; return false; }
  packets_ = total_ = 0;
  fileCount_ = 0;
  files_.clear();
  if (!startFile(nullptr)) { err = err_; return false; }
  active_ = true;
  return true;
}

// Recorder::nextName numbers and timestamps rotated files.
std::string Recorder::nextName(const RawPacket* first) {
  if (!opt_.maxBytes && opt_.maxSeconds <= 0) return opt_.path;
  namespace fs = std::filesystem;
  fs::path p(opt_.path);
  std::time_t t = first ? std::chrono::system_clock::to_time_t(first->ts) : std::time(nullptr);
  char stamp[32];
  std::strftime(stamp, sizeof stamp, "%Y%m%d%H%M%S", std::localtime(&t));
  char num[16];
  std::snprintf(num, sizeof num, "%05u", fileCount_ + 1);
  fs::path out = p.parent_path() / (p.stem().string() + "_" + num + "_" + stamp + p.extension().string());
  return out.string();
}

// Recorder::startFile switches files and deletes those beyond the ring size.
// Only files this run created are ever deleted.
bool Recorder::startFile(const RawPacket* first) {
  writer_.close();
  std::string name = nextName(first);
  if (!writer_.open(name, err_)) return false;
  current_ = name;
  files_.push_back(name);
  ++fileCount_;
  fileStart_ = first ? first->ts : std::chrono::system_clock::now();
  if (opt_.maxFiles) {
    while (files_.size() > opt_.maxFiles) {
      std::error_code ec;
      std::filesystem::remove(files_.front(), ec);
      files_.pop_front();
    }
  }
  return true;
}

// Recorder::write rotates if due, then writes the packet.
bool Recorder::write(const RawPacket& p) {
  if (!active_) return false;
  const bool bySize = opt_.maxBytes && writer_.bytesWritten() >= opt_.maxBytes;
  const bool byTime = opt_.maxSeconds > 0 && std::chrono::duration<double>(p.ts - fileStart_).count() >= opt_.maxSeconds;
  if (bySize || byTime) {
    total_ += writer_.bytesWritten();
    if (!startFile(&p)) { active_ = false; return false; }
  }
  writer_.write(p);
  ++packets_;
  return true;
}

void Recorder::close() {
  if (active_) total_ += writer_.bytesWritten();
  writer_.close();
  active_ = false;
}

}  // namespace aperture
