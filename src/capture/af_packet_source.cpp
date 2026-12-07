// (C) Float64 2016 MIT license

// Live capture on Linux.
//
// The preferred path is a TPACKET_V3 ring: memory shared with the kernel, which
// fills it block by block. A block belongs to the kernel until its status says
// it is ours, and must be handed back when we are done with it.

#include "capture/af_packet_source.hpp"

#include <arpa/inet.h>
#include <net/if_arp.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/filter.h>
#include <net/if.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

#include "parse/linktype.hpp"

namespace aperture {

static_assert(sizeof(BpfInsn) == sizeof(sock_filter), "BpfInsn must match sock_filter");

namespace {
using Clock = std::chrono::system_clock;

// hasEthernet reports whether an interface type delivers Ethernet headers.
bool hasEthernet(unsigned hatype) { return hatype == ARPHRD_ETHER || hatype == ARPHRD_LOOPBACK; }
}

// AfPacketSource::open creates the socket, sets up the ring and binds to the
// interface.
bool AfPacketSource::open(const std::string& iface, std::string& err) {
  fd_ = ::socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
  if (fd_ < 0) {
    err = std::string("socket(AF_PACKET): ") + std::strerror(errno);
    if (errno == EPERM || errno == EACCES) err += " (run as root, or: sudo setcap cap_net_raw+eip ./aperture)";
    return false;
  }
  loIndex_ = static_cast<int>(if_nametoindex("lo"));
  ringV3_ = setupRing();  // must happen before bind()
  if (!iface.empty()) {
    sockaddr_ll sll{};
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = static_cast<int>(if_nametoindex(iface.c_str()));
    if (sll.sll_ifindex == 0) {
      err = "no such interface: " + iface;
      close();
      return false;
    }
    if (::bind(fd_, reinterpret_cast<sockaddr*>(&sll), sizeof sll) < 0) {
      err = std::string("bind: ") + std::strerror(errno);
      close();
      return false;
    }
  }
  if (promiscuous_ && !iface.empty()) {
    packet_mreq mr{};
    mr.mr_ifindex = static_cast<int>(if_nametoindex(iface.c_str()));
    mr.mr_type = PACKET_MR_PROMISC;
    ::setsockopt(fd_, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof mr);  // undone when the socket closes
  }
  if (!ringV3_) {
    int on = 1;
    ::setsockopt(fd_, SOL_SOCKET, SO_TIMESTAMPNS, &on, sizeof on);  // kernel timestamps for the fallback path
  }
  desc_ = "AF_PACKET " + (iface.empty() ? std::string("(all interfaces)") : iface) + (ringV3_ ? ", TPACKET_V3 ring " + std::to_string(ringMb_) + " MiB" : ", recvmsg");
  lastStats_ = std::chrono::steady_clock::now();
  return true;
}

// AfPacketSource::setupRing allocates and maps the ring, undoing the attempt if
// either step fails.
bool AfPacketSource::setupRing() {
  int ver = TPACKET_V3;
  if (::setsockopt(fd_, SOL_PACKET, PACKET_VERSION, &ver, sizeof ver) < 0) return false;
  tpacket_req3 req{};
  req.tp_block_size = 1u << 20;
  req.tp_block_nr = ringMb_;  // 1 MiB blocks
  req.tp_frame_size = 2048;
  req.tp_frame_nr = (req.tp_block_size / req.tp_frame_size) * req.tp_block_nr;
  req.tp_retire_blk_tov = 50;  // ms: hand over partially filled blocks so the UI stays live on quiet links
  if (::setsockopt(fd_, SOL_PACKET, PACKET_RX_RING, &req, sizeof req) < 0) {
    ver = TPACKET_V1;
    ::setsockopt(fd_, SOL_PACKET, PACKET_VERSION, &ver, sizeof ver);
    return false;
  }
  ringBytes_ = static_cast<std::size_t>(req.tp_block_size) * req.tp_block_nr;
  void* m = ::mmap(nullptr, ringBytes_, PROT_READ | PROT_WRITE, MAP_SHARED, fd_, 0);
  if (m == MAP_FAILED) {
    // Can't map: drop the ring (re-create the socket state is awkward, so just disable it).
    tpacket_req3 none{};
    ::setsockopt(fd_, SOL_PACKET, PACKET_RX_RING, &none, sizeof none);
    ver = TPACKET_V1;
    ::setsockopt(fd_, SOL_PACKET, PACKET_VERSION, &ver, sizeof ver);
    return false;
  }
  ring_ = static_cast<char*>(m);
  blockSize_ = req.tp_block_size;
  blockCount_ = req.tp_block_nr;
  curBlock_ = 0;
  return true;
}

// AfPacketSource::releaseBlock returns the current block to the kernel.
void AfPacketSource::releaseBlock() {
  if (!blk_) return;
  __atomic_store_n(&blk_->hdr.bh1.block_status, static_cast<__u32>(TP_STATUS_KERNEL), __ATOMIC_RELEASE);
  curBlock_ = (curBlock_ + 1) % blockCount_;
  blk_ = nullptr;
  pkt_ = nullptr;
  left_ = 0;
}

// AfPacketSource::pollStats reads the drop counter once a second.
void AfPacketSource::pollStats() {
  auto now = std::chrono::steady_clock::now();
  if (now - lastStats_ < std::chrono::seconds(1)) return;
  updateStats();
}

// AfPacketSource::updateStats reads the counter immediately.
void AfPacketSource::updateStats() {
  if (fd_ < 0) return;
  lastStats_ = std::chrono::steady_clock::now();
  tpacket_stats_v3 st{};
  socklen_t len = sizeof st;
  if (ringV3_ && ::getsockopt(fd_, SOL_PACKET, PACKET_STATISTICS, &st, &len) == 0) {
    drops_ += st.tp_drops;  // reading resets the kernel's counter, so accumulate
  } else if (!ringV3_) {
    tpacket_stats s1{};
    len = sizeof s1;
    if (::getsockopt(fd_, SOL_PACKET, PACKET_STATISTICS, &s1, &len) == 0) drops_ += s1.tp_drops;
  }
}

// AfPacketSource::next fetches one packet by whichever path is active.
bool AfPacketSource::next(RawPacket& out, int timeoutMs) {
  if (fd_ < 0) return false;
  bool ok = ringV3_ ? nextRing(out, timeoutMs) : nextPlain(out, timeoutMs);
  pollStats();
  return ok;
}

// AfPacketSource::nextRing takes the next packet from the ring, waiting once if
// none is ready, and copies it out so the block can be reused.
bool AfPacketSource::nextRing(RawPacket& out, int timeoutMs) {
  for (int tries = 0; tries < 2; ++tries) {
    if (!blk_) {
      auto* bd = reinterpret_cast<tpacket_block_desc*>(ring_ + static_cast<std::size_t>(curBlock_) * blockSize_);
      if (!(__atomic_load_n(&bd->hdr.bh1.block_status, __ATOMIC_ACQUIRE) & TP_STATUS_USER)) {
        if (tries == 1) return false;
        pollfd pfd{fd_, POLLIN | POLLERR, 0};
        ::poll(&pfd, 1, timeoutMs);
        continue;
      }
      blk_ = bd;
      left_ = bd->hdr.bh1.num_pkts;
      pkt_ = reinterpret_cast<tpacket3_hdr*>(reinterpret_cast<char*>(bd) + bd->hdr.bh1.offset_to_first_pkt);
    }
    if (left_ == 0) { releaseBlock(); continue; }

    // On loopback every packet is seen twice (as outgoing and as incoming); keep only one copy.
    const auto* sll = reinterpret_cast<const sockaddr_ll*>(reinterpret_cast<const char*>(pkt_) + TPACKET_ALIGN(sizeof(tpacket3_hdr)));
    if (sll->sll_pkttype == PACKET_OUTGOING && static_cast<int>(sll->sll_ifindex) == loIndex_) {
      if (--left_ > 0) pkt_ = reinterpret_cast<tpacket3_hdr*>(reinterpret_cast<char*>(pkt_) + pkt_->tp_next_offset);
      else releaseBlock();
      tries = -1;  // keep looking within this call
      continue;
    }
    const auto* base = reinterpret_cast<const std::uint8_t*>(pkt_) + pkt_->tp_mac;
    const bool framed = hasEthernet(sll->sll_hatype);
    out.data.assign(base, base + pkt_->tp_snaplen);
    out.wireLen = pkt_->tp_len;
    out.whole.clear();
    out.unfiltered = !framed;
    const bool usable = framed || toEthernet(101, out.data, out.wireLen);  // tunnels deliver bare IP
    if ((pkt_->tp_status & TP_STATUS_VLAN_VALID) && out.data.size() >= 12) {
      // The kernel strips VLAN tags into the header; put the tag back so decoding sees what was on the wire.
      unsigned tpid = (pkt_->tp_status & TP_STATUS_VLAN_TPID_VALID) ? pkt_->hv1.tp_vlan_tpid : 0x8100;
      unsigned tci = pkt_->hv1.tp_vlan_tci;
      const std::uint8_t tag[4] = {static_cast<std::uint8_t>(tpid >> 8), static_cast<std::uint8_t>(tpid),
                                   static_cast<std::uint8_t>(tci >> 8), static_cast<std::uint8_t>(tci)};
      out.data.insert(out.data.begin() + 12, tag, tag + 4);
      out.wireLen += 4;
    }
    out.ts = Clock::time_point{} + std::chrono::duration_cast<Clock::duration>(std::chrono::seconds(pkt_->tp_sec) + std::chrono::nanoseconds(pkt_->tp_nsec));
    if (--left_ > 0) pkt_ = reinterpret_cast<tpacket3_hdr*>(reinterpret_cast<char*>(pkt_) + pkt_->tp_next_offset);
    else releaseBlock();
    if (!usable) { tries = -1; continue; }  // not Ethernet and not IP
    return true;
  }
  return false;
}

// AfPacketSource::nextPlain is the fallback: one recvmsg() per packet.
bool AfPacketSource::nextPlain(RawPacket& out, int timeoutMs) {
  pollfd pfd{fd_, POLLIN, 0};
  if (::poll(&pfd, 1, timeoutMs) <= 0 || !(pfd.revents & POLLIN)) return false;
  iovec iov{buf_.data(), buf_.size()};
  alignas(cmsghdr) char ctl[256];
  sockaddr_ll from{};
  msghdr msg{};
  msg.msg_name = &from;
  msg.msg_namelen = sizeof from;
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = ctl;
  msg.msg_controllen = sizeof ctl;
  ssize_t n = ::recvmsg(fd_, &msg, MSG_TRUNC);
  if (n <= 0) return false;
  if (from.sll_pkttype == PACKET_OUTGOING && static_cast<int>(from.sll_ifindex) == loIndex_) return false;  // loopback duplicate
  out.ts = Clock::now();
  for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
    if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_TIMESTAMPNS) {
      timespec ts;
      std::memcpy(&ts, CMSG_DATA(c), sizeof ts);
      out.ts = Clock::time_point{} + std::chrono::duration_cast<Clock::duration>(std::chrono::seconds(ts.tv_sec) + std::chrono::nanoseconds(ts.tv_nsec));
    }
  }
  std::size_t cap = static_cast<std::size_t>(n) < buf_.size() ? static_cast<std::size_t>(n) : buf_.size();
  out.data.assign(buf_.begin(), buf_.begin() + static_cast<std::ptrdiff_t>(cap));
  out.wireLen = static_cast<std::uint32_t>(n);
  out.whole.clear();
  out.unfiltered = !hasEthernet(from.sll_hatype);
  return hasEthernet(from.sll_hatype) || toEthernet(101, out.data, out.wireLen);
}

// AfPacketSource::setKernelFilter attaches a BPF program, or detaches if empty.
bool AfPacketSource::setKernelFilter(const std::vector<BpfInsn>& prog, std::string& err) {
  if (fd_ < 0) { err = "capture is not open"; return false; }
  if (prog.empty()) {
    int dummy = 0;
    ::setsockopt(fd_, SOL_SOCKET, SO_DETACH_FILTER, &dummy, sizeof dummy);
    return true;
  }
  // The program assumes Ethernet offsets. Let packets from other kinds of
  // interface through (jumps are relative, so a prefix does not disturb them).
  const std::uint32_t hatype = static_cast<std::uint32_t>(SKF_AD_OFF + SKF_AD_HATYPE);
  std::vector<BpfInsn> full = {{BPF_LD | BPF_W | BPF_ABS, 0, 0, hatype},
                               {BPF_JMP | BPF_JEQ | BPF_K, 2, 0, ARPHRD_ETHER},
                               {BPF_JMP | BPF_JEQ | BPF_K, 1, 0, ARPHRD_LOOPBACK},
                               {BPF_RET | BPF_K, 0, 0, 262144}};
  full.insert(full.end(), prog.begin(), prog.end());
  sock_fprog fp{};
  fp.len = static_cast<unsigned short>(full.size());
  fp.filter = reinterpret_cast<sock_filter*>(full.data());
  if (::setsockopt(fd_, SOL_SOCKET, SO_ATTACH_FILTER, &fp, sizeof fp) < 0) {
    err = std::string("SO_ATTACH_FILTER: ") + std::strerror(errno);
    return false;
  }
  return true;
}

void AfPacketSource::close() {
  if (ring_) { ::munmap(ring_, ringBytes_); ring_ = nullptr; }
  blk_ = nullptr;
  pkt_ = nullptr;
  if (fd_ >= 0) { ::close(fd_); fd_ = -1; }
}

}  // namespace aperture
