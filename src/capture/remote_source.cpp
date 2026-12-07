// (C) Float64 2016 MIT license

// Running ssh and reading what it sends.
//
// ssh is started directly, never through a local shell, and in batch mode: it
// cannot stop to ask for a password while the screen belongs to the UI. The
// remote side does run a shell, so each word sent there is quoted.

#include "capture/remote_source.hpp"

#ifndef _WIN32
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

#include "io/pcap_io.hpp"
#endif

namespace aperture {
namespace {

// shellQuote wraps a word in single quotes for a POSIX shell.
std::string shellQuote(const std::string& s) {
  std::string out = "'";
  for (char c : s) {
    if (c == '\'') out += "'\\''";
    else out += c;
  }
  return out + "'";
}

}  // namespace

std::string remoteCommand(const RemoteOptions& opt) {
  std::string cmd = std::string(opt.sudo ? "exec sudo -n " : "exec ") + "tcpdump -U -n -s 0 -w - -i " + shellQuote(opt.iface);
  if (!opt.filter.empty()) cmd += " -- " + shellQuote(opt.filter);
  return cmd;
}

#ifdef _WIN32

std::unique_ptr<CaptureSource> makeRemoteSource(const RemoteOptions&) { return nullptr; }

#else

namespace {

class RemoteSource final : public CaptureSource {
 public:
  explicit RemoteSource(const RemoteOptions& opt) : opt_(opt) {}
  ~RemoteSource() override { close(); }

  bool open(const std::string&, std::string& err) override {
    if (opt_.host.empty() || opt_.host[0] == '-') { err = "bad remote host '" + opt_.host + "'"; return false; }
    int out[2], errs[2];
    if (pipe(out) || pipe(errs)) { err = std::string("pipe: ") + std::strerror(errno); return false; }
    const std::string command = remoteCommand(opt_);
    pid_ = fork();
    if (pid_ < 0) { err = std::string("fork: ") + std::strerror(errno); return false; }
    if (pid_ == 0) {
      const int none = ::open("/dev/null", O_RDONLY);
      dup2(none, 0);
      dup2(out[1], 1);
      dup2(errs[1], 2);
      ::close(out[0]); ::close(out[1]); ::close(errs[0]); ::close(errs[1]);
      execlp("ssh", "ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "--", opt_.host.c_str(), command.c_str(), static_cast<char*>(nullptr));
      std::perror("ssh");
      _exit(127);
    }
    ::close(out[1]);
    ::close(errs[1]);
    out_ = out[0];
    errs_ = errs[0];
    // The reader returns once the pcap header arrives, or ssh gives up.
    std::string readErr;
    if (!reader_.open("/dev/fd/" + std::to_string(out_), readErr)) {
      std::string said;
      char buf[512];
      ssize_t n;
      while (said.size() < 600 && (n = read(errs_, buf, sizeof buf)) > 0) said.append(buf, static_cast<std::size_t>(n));
      for (char& c : said)
        if (c == '\n' || c == '\r') c = ' ';
      err = "remote capture on " + opt_.host + " failed: " + (said.empty() ? readErr : said) +
            " (needs key-based ssh login and permission to run tcpdump there)";
      close();
      return false;
    }
    // From here nobody reads stderr, so it must never block the child.
    fcntl(errs_, F_SETFL, O_NONBLOCK);
    return true;
  }

  bool next(RawPacket& out, int) override {  // blocks; interrupt() ends the wait
    if (done_) return false;
    char discard[256];
    while (read(errs_, discard, sizeof discard) > 0) {}
    if (reader_.next(out)) return true;
    done_ = true;
    return false;
  }

  void interrupt() override {
    if (pid_ > 0) kill(pid_, SIGTERM);
  }

  void close() override {
    done_ = true;
    if (pid_ > 0) {
      kill(pid_, SIGTERM);
      int status = 0;
      waitpid(pid_, &status, 0);
      pid_ = -1;
    }
    if (out_ >= 0) ::close(out_);
    if (errs_ >= 0) ::close(errs_);
    out_ = errs_ = -1;
  }

  bool finished() const override { return done_; }
  std::string describe() const override { return "remote " + opt_.host + " " + opt_.iface; }

 private:
  RemoteOptions opt_;
  PcapReader reader_;
  pid_t pid_ = -1;
  int out_ = -1, errs_ = -1;
  bool done_ = false;
};

}  // namespace

std::unique_ptr<CaptureSource> makeRemoteSource(const RemoteOptions& opt) { return std::make_unique<RemoteSource>(opt); }

#endif

}  // namespace aperture
