// (C) Float64 2016 MIT license

// The bridge to libpcap's filter compiler and interpreter.
//
// Only three library functions are used to compile and one to match, so on
// Windows they are looked up by hand and Aperture still starts without Npcap.

#include "capture/pcap_filter.hpp"

#include <type_traits>

#if defined(_WIN32)
#include <windows.h>
#elif defined(APERTURE_HAVE_LIBPCAP)
#include <pcap/pcap.h>
#endif

namespace aperture {

#if defined(_WIN32) || defined(APERTURE_HAVE_LIBPCAP)

namespace {

#if defined(_WIN32)

// The parts of pcap.h that are needed, with the library's layouts.
struct pcap_t;
struct bpf_insn { unsigned short code; unsigned char jt, jf; unsigned int k; };
struct bpf_program { unsigned int bf_len; bpf_insn* bf_insns; };
struct pcap_pkthdr { struct { long sec, usec; } ts; unsigned int caplen, len; };

// Api holds the functions found in wpcap.dll.
struct Api {
  pcap_t* (*openDead)(int, int) = nullptr;
  int (*compile)(pcap_t*, bpf_program*, const char*, int, unsigned int) = nullptr;
  char* (*geterr)(pcap_t*) = nullptr;
  void (*freecode)(bpf_program*) = nullptr;
  void (*close)(pcap_t*) = nullptr;
  int (*offline)(const bpf_program*, const pcap_pkthdr*, const unsigned char*) = nullptr;
  bool ok = false;
};

// api loads wpcap.dll once, from Npcap's own directory or the search path.
const Api& api() {
  static const Api a = [] {
    Api r;
    char dir[MAX_PATH] = {0};
    GetSystemDirectoryA(dir, MAX_PATH);
    SetDllDirectoryA((std::string(dir) + "\\Npcap").c_str());
    HMODULE m = LoadLibraryA("wpcap.dll");
    if (!m) return r;
    auto get = [&](auto& fn, const char* name) { fn = reinterpret_cast<std::remove_reference_t<decltype(fn)>>(GetProcAddress(m, name)); return fn != nullptr; };
    r.ok = get(r.openDead, "pcap_open_dead") && get(r.compile, "pcap_compile") && get(r.geterr, "pcap_geterr") &&
           get(r.freecode, "pcap_freecode") && get(r.close, "pcap_close") && get(r.offline, "pcap_offline_filter");
    return r;
  }();
  return a;
}

#else

// Api is the same table filled from the linked library.
struct Api {
  decltype(&pcap_open_dead) openDead = &pcap_open_dead;
  decltype(&pcap_compile) compile = &pcap_compile;
  decltype(&pcap_geterr) geterr = &pcap_geterr;
  decltype(&pcap_freecode) freecode = &pcap_freecode;
  decltype(&pcap_close) close = &pcap_close;
  decltype(&pcap_offline_filter) offline = &pcap_offline_filter;
  bool ok = true;
};
const Api& api() {
  static const Api a;
  return a;
}

#endif

static_assert(sizeof(bpf_insn) == sizeof(BpfInsn), "BpfInsn must match libpcap's bpf_insn");

constexpr int kEthernet = 1;  // DLT_EN10MB
constexpr unsigned kUnknownNetmask = 0xffffffffu;

}  // namespace

bool PcapFilter::compile(const std::string& expr, unsigned snaplen, std::string& err) {
  const Api& a = api();
  if (!a.ok) { err = "tcpdump filters need Npcap (wpcap.dll was not found)"; return false; }
  auto* dead = a.openDead(kEthernet, static_cast<int>(snaplen));
  if (!dead) { err = "libpcap could not be initialised"; return false; }
  bpf_program prog{};
  const bool ok = a.compile(dead, &prog, expr.c_str(), 1, kUnknownNetmask) == 0;
  if (ok) {
    const auto* first = reinterpret_cast<const BpfInsn*>(prog.bf_insns);
    insns_.assign(first, first + prog.bf_len);
    a.freecode(&prog);
  } else {
    err = a.geterr(dead);
  }
  a.close(dead);
  return ok;
}

bool PcapFilter::load(const std::vector<BpfInsn>& prog) {
  if (!api().ok) return false;
  insns_ = prog;
  return true;
}

bool PcapFilter::matches(const std::uint8_t* data, std::size_t len, std::size_t wireLen) const {
  if (insns_.empty()) return true;
  bpf_program prog{};
  prog.bf_len = static_cast<unsigned>(insns_.size());
  prog.bf_insns = reinterpret_cast<bpf_insn*>(const_cast<BpfInsn*>(insns_.data()));
  pcap_pkthdr h{};
  h.caplen = static_cast<unsigned>(len);
  h.len = static_cast<unsigned>(wireLen > len ? wireLen : len);
  return api().offline(&prog, &h, data) != 0;
}

#else  // built without libpcap

bool PcapFilter::compile(const std::string&, unsigned, std::string& err) {
  err = "this build has no libpcap, so tcpdump filter syntax is unavailable (install libpcap-dev and rebuild)";
  return false;
}
bool PcapFilter::load(const std::vector<BpfInsn>&) { return false; }
bool PcapFilter::matches(const std::uint8_t*, std::size_t, std::size_t) const { return true; }

#endif

}  // namespace aperture
