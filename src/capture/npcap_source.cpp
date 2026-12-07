// (C) Float64 2016 MIT license

// Windows backend (Npcap). See npcap_source.hpp.
#ifdef _WIN32
#include "capture/npcap_source.hpp"
#include "parse/linktype.hpp"

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

namespace aperture {
namespace {

// The few libpcap types we need, declared locally so no SDK headers are required.
struct PcapPkthdr { long tv_sec; long tv_usec; unsigned caplen; unsigned len; };
struct PcapStat { unsigned ps_recv, ps_drop, ps_ifdrop; };
struct BpfProgram { unsigned bf_len; BpfInsn* bf_insns; };
struct PcapAddr;
struct PcapIf { PcapIf* next; char* name; char* description; PcapAddr* addresses; unsigned flags; };

// Api holds the functions looked up in wpcap.dll.
struct Api {
  HMODULE dll = nullptr;
  void* (*open_live)(const char*, int, int, int, char*) = nullptr;
  int (*next_ex)(void*, PcapPkthdr**, const unsigned char**) = nullptr;
  void (*close)(void*) = nullptr;
  char* (*geterr)(void*) = nullptr;
  int (*setfilter)(void*, BpfProgram*) = nullptr;
  int (*findalldevs)(PcapIf**, char*) = nullptr;
  void (*freealldevs)(PcapIf*) = nullptr;
  int (*datalink)(void*) = nullptr;
  int (*stats)(void*, PcapStat*) = nullptr;

  bool load(std::string& err) {
    if (dll) return true;
    // Npcap installs into System32\Npcap; add it to the DLL search path first.
    char dir[MAX_PATH];
    if (GetSystemDirectoryA(dir, MAX_PATH)) {
      std::string p = std::string(dir) + "\\Npcap";
      SetDllDirectoryA(p.c_str());
    }
    dll = LoadLibraryA("wpcap.dll");
    if (!dll) { err = "Npcap is not installed (wpcap.dll not found). Install it from https://npcap.com"; return false; }
    auto get = [&](const char* n) { return reinterpret_cast<void*>(GetProcAddress(dll, n)); };
    open_live = reinterpret_cast<decltype(open_live)>(get("pcap_open_live"));
    next_ex = reinterpret_cast<decltype(next_ex)>(get("pcap_next_ex"));
    close = reinterpret_cast<decltype(close)>(get("pcap_close"));
    geterr = reinterpret_cast<decltype(geterr)>(get("pcap_geterr"));
    setfilter = reinterpret_cast<decltype(setfilter)>(get("pcap_setfilter"));
    findalldevs = reinterpret_cast<decltype(findalldevs)>(get("pcap_findalldevs"));
    freealldevs = reinterpret_cast<decltype(freealldevs)>(get("pcap_freealldevs"));
    datalink = reinterpret_cast<decltype(datalink)>(get("pcap_datalink"));
    stats = reinterpret_cast<decltype(stats)>(get("pcap_stats"));
    if (!open_live || !next_ex || !close || !findalldevs || !freealldevs) { err = "wpcap.dll is missing expected functions"; return false; }
    return true;
  }
};

Api& api() { static Api a; return a; }

}  // namespace

// listInterfaces asks Npcap for its devices.
std::vector<InterfaceInfo> listInterfaces() {
  std::vector<InterfaceInfo> out;
  std::string err;
  if (!api().load(err)) return out;
  char eb[256] = {0};
  PcapIf* devs = nullptr;
  if (api().findalldevs(&devs, eb) != 0) return out;
  for (PcapIf* d = devs; d; d = d->next) {
    InterfaceInfo i;
    i.name = d->name ? d->name : "";
    i.description = d->description ? d->description : "";
    i.up = true;
    out.push_back(i);
  }
  api().freealldevs(devs);
  return out;
}

// NpcapSource::open starts a promiscuous capture. Other link types are
// converted to Ethernet, which the decoder assumes.
bool NpcapSource::open(const std::string& iface, std::string& err) {
  if (!api().load(err)) return false;
  std::string dev = iface;
  if (dev.empty()) {
    auto all = listInterfaces();
    if (all.empty()) { err = "no capture devices found (is Npcap installed, and are you an administrator?)"; return false; }
    dev = all[0].name;
  }
  char eb[256] = {0};
  pcap_ = api().open_live(dev.c_str(), 65535, 1, 50, eb);
  if (!pcap_) { err = std::string("pcap_open_live: ") + eb; return false; }
  link_ = api().datalink ? static_cast<unsigned>(api().datalink(pcap_)) : 1;
  if (!linkSupported(link_)) {
    err = "this interface's link type is not supported";
    close();
    return false;
  }
  desc_ = "Npcap " + dev;
  return true;
}

// NpcapSource::next copies out one packet.
bool NpcapSource::next(RawPacket& out, int) {
  if (!pcap_) return false;
  PcapPkthdr* h = nullptr;
  const unsigned char* d = nullptr;
  int r = api().next_ex(pcap_, &h, &d);  // honours the 50 ms read timeout set in open()
  if (r != 1) return false;
  out.ts = std::chrono::system_clock::time_point{} +
           std::chrono::duration_cast<std::chrono::system_clock::duration>(std::chrono::seconds(h->tv_sec) + std::chrono::microseconds(h->tv_usec));
  out.data.assign(d, d + h->caplen);
  out.wireLen = h->len;
  out.whole.clear();
  return toEthernet(link_, out.data, out.wireLen);
}

// NpcapSource::setKernelFilter installs a program. Npcap has no "detach", so an
// empty program becomes one that accepts everything.
bool NpcapSource::setKernelFilter(const std::vector<BpfInsn>& prog, std::string& err) {
  if (!pcap_ || !api().setfilter) { err = "capture is not open"; return false; }
  if (link_ != 1 && !prog.empty()) { err = "kernel filters need an Ethernet interface"; return false; }
  static BpfInsn empty[1] = {{0x06, 0, 0, 262144}};  // ret #262144: accept all
  BpfProgram bp;
  bp.bf_len = prog.empty() ? 1u : static_cast<unsigned>(prog.size());
  bp.bf_insns = prog.empty() ? empty : const_cast<BpfInsn*>(prog.data());
  if (api().setfilter(pcap_, &bp) != 0) { err = std::string("pcap_setfilter: ") + api().geterr(pcap_); return false; }
  return true;
}

std::uint64_t NpcapSource::drops() const {
  PcapStat st{};
  if (pcap_ && api().stats && api().stats(pcap_, &st) == 0) return st.ps_drop + st.ps_ifdrop;
  return 0;
}

void NpcapSource::close() {
  if (pcap_) { api().close(pcap_); pcap_ = nullptr; }
}

}  // namespace aperture
#endif  // _WIN32
