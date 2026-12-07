// (C) Float64 2016 MIT license

// See bpf_source.hpp. Compiled on macOS only.

#if defined(__APPLE__)
#include "capture/bpf_source.hpp"

#include <fcntl.h>
#include <ifaddrs.h>
#include <net/bpf.h>
#include <net/if.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <set>

#include "parse/linktype.hpp"

namespace aperture {

static_assert(sizeof(BpfInsn) == sizeof(bpf_insn), "BpfInsn must match bpf_insn");

// listInterfaces returns each interface once; getifaddrs lists one per address.
std::vector<InterfaceInfo> listInterfaces() {
  std::vector<InterfaceInfo> out;
  ifaddrs* list = nullptr;
  if (getifaddrs(&list) != 0) return out;
  std::set<std::string> seen;
  for (ifaddrs* a = list; a; a = a->ifa_next) {
    if (!a->ifa_name || !seen.insert(a->ifa_name).second) continue;
    InterfaceInfo i;
    i.name = a->ifa_name;
    i.up = a->ifa_flags & IFF_UP;
    i.description = (a->ifa_flags & IFF_LOOPBACK) ? "loopback" : "";
    out.push_back(i);
  }
  freeifaddrs(list);
  return out;
}

bool BpfSource::open(const std::string& iface, std::string& err) {
  std::string dev = iface;
  if (dev.empty()) {  // BPF has no "all interfaces": take the first usable one
    for (const InterfaceInfo& i : listInterfaces())
      if (i.up && i.description != "loopback") { dev = i.name; break; }
    if (dev.empty()) { err = "no interface is up; name one with -i"; return false; }
  }
  for (int n = 0; n < 256 && fd_ < 0; ++n) {
    fd_ = ::open(("/dev/bpf" + std::to_string(n)).c_str(), O_RDONLY);
    if (fd_ < 0 && errno != EBUSY) break;
  }
  if (fd_ < 0) { err = std::string("/dev/bpf: ") + std::strerror(errno) + " (run with sudo)"; return false; }

  auto fail = [&](const char* what) {
    err = std::string(what) + " " + dev + ": " + std::strerror(errno);
    close();
    return false;
  };
  unsigned size = megabytes_ << 20;
  ioctl(fd_, BIOCSBLEN, &size);  // best effort: the system may allow less
  ifreq req{};
  std::strncpy(req.ifr_name, dev.c_str(), sizeof req.ifr_name - 1);
  if (ioctl(fd_, BIOCSETIF, &req) < 0) return fail("cannot capture on");
  unsigned on = 1;
  if (ioctl(fd_, BIOCIMMEDIATE, &on) < 0) return fail("BIOCIMMEDIATE");
  ioctl(fd_, BIOCPROMISC);
  unsigned link = 0;
  if (ioctl(fd_, BIOCGDLT, &link) < 0) return fail("BIOCGDLT");
  if (!linkSupported(link)) { err = dev + ": unsupported link type"; close(); return false; }
  link_ = link;
  if (ioctl(fd_, BIOCGBLEN, &size) < 0) return fail("BIOCGBLEN");
  buf_.assign(size, 0);
  pos_ = have_ = 0;
  desc_ = "BPF " + dev;
  return true;
}

bool BpfSource::next(RawPacket& out, int timeoutMs) {
  if (fd_ < 0) return false;
  if (pos_ >= have_) {  // refill
    pollfd p{fd_, POLLIN, 0};
    if (::poll(&p, 1, timeoutMs) <= 0) return false;
    const ssize_t n = ::read(fd_, buf_.data(), buf_.size());
    if (n <= 0) return false;
    pos_ = 0;
    have_ = static_cast<std::size_t>(n);
  }
  bpf_hdr h;
  if (pos_ + sizeof h > have_) { pos_ = have_; return false; }
  std::memcpy(&h, buf_.data() + pos_, sizeof h);
  const std::size_t start = pos_ + h.bh_hdrlen;
  if (start + h.bh_caplen > have_) { pos_ = have_; return false; }
  out.data.assign(buf_.begin() + static_cast<std::ptrdiff_t>(start), buf_.begin() + static_cast<std::ptrdiff_t>(start + h.bh_caplen));
  out.wireLen = h.bh_datalen;
  out.whole.clear();
  out.ts = std::chrono::system_clock::time_point{} + std::chrono::duration_cast<std::chrono::system_clock::duration>(
                                                         std::chrono::seconds(h.bh_tstamp.tv_sec) + std::chrono::microseconds(h.bh_tstamp.tv_usec));
  pos_ += BPF_WORDALIGN(h.bh_hdrlen + h.bh_caplen);
  return toEthernet(link_, out.data, out.wireLen);
}

bool BpfSource::setKernelFilter(const std::vector<BpfInsn>& prog, std::string& err) {
  if (fd_ < 0) { err = "capture is not open"; return false; }
  if (link_ != 1 && !prog.empty()) { err = "kernel filters need an Ethernet interface"; return false; }
  BpfInsn all = {0x06, 0, 0, 262144};  // ret #262144: accept everything
  bpf_program p{};
  p.bf_len = prog.empty() ? 1u : static_cast<unsigned>(prog.size());
  p.bf_insns = reinterpret_cast<bpf_insn*>(prog.empty() ? &all : const_cast<BpfInsn*>(prog.data()));
  if (ioctl(fd_, BIOCSETF, &p) < 0) { err = std::string("BIOCSETF: ") + std::strerror(errno); return false; }
  return true;
}

std::uint64_t BpfSource::drops() const {
  bpf_stat st{};
  return fd_ >= 0 && ioctl(fd_, BIOCGSTATS, &st) == 0 ? st.bs_drop : 0;
}

void BpfSource::close() {
  if (fd_ >= 0) ::close(fd_);
  fd_ = -1;
}

}  // namespace aperture
#endif  // __APPLE__
