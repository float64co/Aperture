#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>

#include "capture/capture_source.hpp"
#include "filter/filter.hpp"
#include "session/session.hpp"
#include "ui/app.hpp"

namespace {

void usage(const char* argv0) {
  std::fprintf(stderr,
               "Photon: a terminal packet sniffer\n\n"
               "usage: %s [options]\n"
               "  -i, --interface NAME   capture live on this interface (default: pick from a list)\n"
               "  -r, --read FILE        read a pcap/pcapng file instead of capturing\n"
               "  -c, --capture-filter EXPR   keep only matching packets (compiled to a kernel BPF filter where possible)\n"
               "  -f, --filter EXPR      initial display filter\n"
               "      --presets FILE     preset display filters (default: examples/filters.txt)\n"
               "  -n, --max-packets N    packets kept in memory (default 200000)\n"
               "  -b, --ring-mb N        kernel capture buffer in MiB (default 64; raise it if the status bar shows DROPPED)\n"
               "  -t, --text             no UI: print one line per packet (with -n COUNT or -s SECONDS to stop)\n"
               "  -N COUNT               in --text mode, stop after COUNT packets\n"
               "  -s SECONDS             in --text mode, stop after SECONDS\n"
               "      --no-mouse         leave mouse selection to the terminal\n"
               "      --theme N          0 default, 1 colorblind-safe, 2 monochrome\n"
               "  -h, --help\n\n"
               "Live capture needs root or CAP_NET_RAW:  sudo %s   or   cmake --build build --target setcap\n"
               "Filter syntax and examples: examples/README.md   (press ? inside Photon)\n",
               argv0, argv0);
}

int runText(const photon::AppOptions& opt, const std::string& displayFilter, long count, double seconds) {
  photon::SessionOptions so;
  so.iface = opt.iface;
  so.readFile = opt.readFile;
  so.captureFilter = opt.captureFilter;
  so.ringMb = opt.ringMb;
  std::string err;
  photon::Session session;
  if (!session.start(so, err)) { std::fprintf(stderr, "photon: %s\n", err.c_str()); return 1; }
  if (!session.note().empty()) std::fprintf(stderr, "photon: %s\n", session.note().c_str());
  auto filter = photon::Filter::compile(displayFilter, err);
  if (!filter) { std::fprintf(stderr, "photon: filter: %s\n", err.c_str()); return 1; }

  const auto start = std::chrono::steady_clock::now();
  long printed = 0, seen = 0;
  auto summary = [&] {
    std::fprintf(stderr, "photon: %ld packets seen, %ld shown, %llu dropped by the kernel, %llu rejected by the capture filter\n", seen, printed,
                 static_cast<unsigned long long>(session.drops()), static_cast<unsigned long long>(session.rejectedByFilter()));
  };
  std::chrono::system_clock::time_point first{};
  for (;;) {
    std::vector<photon::DecodedPacket> batch;
    session.drain(batch, 1000);
    for (auto& d : batch) {
      ++seen;
      if (seen == 1) first = d.raw.ts;
      photon::FilterTarget t;
      t.info = &d.info;
      t.data = d.raw.data.data();
      t.len = d.raw.data.size();
      t.wireLen = d.raw.wireLen;
      t.no = static_cast<std::uint64_t>(seen);
      if (!filter->matches(t)) continue;
      const photon::PacketInfo& i = d.info;
      std::string src = i.src, dst = i.dst;
      if (i.hasPorts) { src += ":" + std::to_string(i.sport); dst += ":" + std::to_string(i.dport); }
      ++printed;
      std::printf("%6ld %10.6f %-24s %-24s %-7s %5u %s\n", seen, std::chrono::duration<double>(d.raw.ts - first).count(), src.c_str(), dst.c_str(),
                  i.proto.c_str(), d.raw.wireLen, i.summary.c_str());
      if (count > 0 && printed >= count) { summary(); return 0; }
    }
    if (batch.empty()) {
      if (session.eof() && session.buffered() == 0) { summary(); return 0; }
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    if (seconds > 0 && std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count() >= seconds) { summary(); return 0; }
  }
}

}  // namespace

int main(int argc, char** argv) {
  photon::AppOptions opt;
  bool text = false;
  long count = 0;
  double seconds = 0;
  for (int i = 1; i < argc; ++i) {
    auto is = [&](const char* a, const char* b = nullptr) { return !std::strcmp(argv[i], a) || (b && !std::strcmp(argv[i], b)); };
    auto arg = [&]() -> const char* {
      if (i + 1 >= argc) { std::fprintf(stderr, "photon: %s needs a value\n", argv[i]); std::exit(2); }
      return argv[++i];
    };
    if (is("-i", "--interface")) opt.iface = arg();
    else if (is("-r", "--read")) opt.readFile = arg();
    else if (is("-c", "--capture-filter")) opt.captureFilter = arg();
    else if (is("-f", "--filter")) opt.displayFilter = arg();
    else if (is("--presets")) opt.presetsPath = arg();
    else if (is("-n", "--max-packets")) opt.maxPackets = static_cast<std::size_t>(std::strtoull(arg(), nullptr, 10));
    else if (is("-b", "--ring-mb")) opt.ringMb = static_cast<unsigned>(std::strtoul(arg(), nullptr, 10));
    else if (is("-t", "--text")) text = true;
    else if (is("-N")) count = std::strtol(arg(), nullptr, 10);
    else if (is("-s")) seconds = std::strtod(arg(), nullptr);
    else if (is("--no-mouse")) opt.mouse = false;
    else if (is("--theme")) opt.theme = std::atoi(arg());
    else if (is("-h", "--help")) { usage(argv[0]); return 0; }
    else { usage(argv[0]); return 2; }
  }
  if (!opt.readFile.empty() && !opt.iface.empty()) { std::fprintf(stderr, "photon: use either -i or -r, not both\n"); return 2; }
  if (opt.maxPackets < 100) opt.maxPackets = 100;

  // Validate filters up front so typos fail before the screen is taken over.
  for (const std::string* f : {&opt.captureFilter, &opt.displayFilter}) {
    std::string err;
    if (!photon::Filter::compile(*f, err)) { std::fprintf(stderr, "photon: filter '%s': %s\n", f->c_str(), err.c_str()); return 2; }
  }
  if (text) return runText(opt, opt.displayFilter, count, seconds);
  return photon::runApp(opt);
}
