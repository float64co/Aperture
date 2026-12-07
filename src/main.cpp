// (C) Float64 2016 MIT license

// Command-line entry point.
//
// Aperture runs in one of two ways: the interactive UI (the default), or a batch
// mode (-t, --findings, --export, --objects) that prints or writes results and
// exits. Options are parsed here and filters and data files are checked before
// anything takes over the screen.

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>

#include "parse/format.hpp"
#include "capture/capture_source.hpp"
#include "core/export.hpp"
#include "core/flow_analysis.hpp"
#include "core/intel_setup.hpp"
#include "core/store.hpp"
#include "dump/dump.hpp"
#include "filter/filter.hpp"
#include "session/session.hpp"
#include "ui/app.hpp"

namespace {

// Batch is the set of write-results-and-exit options.
struct Batch {
  bool findings = false;
  std::string exportPath, objectsDir;
  bool any() const { return findings || !exportPath.empty() || !objectsDir.empty(); }
};

// usage prints the option summary.
void usage(const char* argv0) {
  std::fprintf(stderr,
               "Aperture: a terminal packet sniffer\n\n"
               "usage: %s [options]\n"
               "       %s dump [tcpdump options] [expression]   (aperture dump -h)\n"
               "  -i, --interface NAME   capture live on this interface (default: pick from a list)\n"
               "  -r, --read FILE        read a pcap/pcapng file instead of capturing\n"
               "  -c, --capture-filter EXPR   keep only matching packets (compiled to a kernel BPF filter where possible)\n"
               "  -f, --filter EXPR      initial display filter\n"
               "      --presets FILE     preset display filters (default: examples/filters.txt)\n"
               "  -n, --max-packets N    packets kept in memory (default 200000)\n"
               "  -b, --ring-mb N        kernel capture buffer in MiB (default 64; raise it if the status bar shows DROPPED)\n"
               "  -w FILE                write the capture to FILE while running (.pcapng keeps packet comments)\n"
               "  -C MB                  with -w: start a new file every MB megabytes\n"
               "  -G SECONDS             with -w: start a new file every SECONDS seconds\n"
               "  -W COUNT               with -w -C/-G: keep only the newest COUNT files (a ring)\n"
               "      --keylog FILE      TLS key log (SSLKEYLOGFILE format) to decrypt HTTPS; default $SSLKEYLOGFILE\n"
               "      --findings         no UI: print security findings (scans, ARP spoofing, bad certificates, ...) when done\n"
               "      --export FILE      no UI: write the (filtered) packets to FILE (.csv, .json or .txt) when done\n"
               "      --objects DIR      no UI: save downloaded HTTP files into DIR (decrypts with --keylog)\n"
               "      --blocklist FILE   addresses, domains and JA3 fingerprints to alert on (repeatable; see examples/blocklist.txt)\n"
               "      --geoip FILE       CSV of cidr,country,asn,org for location lookups and the country: filter\n"
               "      --allow-countries US,GB   with --geoip: flag traffic with public addresses in any other country\n"
               "  -t, --text             no UI: print one line per packet (with -n COUNT or -s SECONDS to stop)\n"
               "  -N COUNT               in --text mode, stop after COUNT packets\n"
               "  -s SECONDS             in --text mode, stop after SECONDS\n"
               "      --no-mouse         leave mouse selection to the terminal\n"
               "      --theme N          0 default, 1 colorblind-safe, 2 monochrome\n"
               "  -h, --help\n\n"
               "Live capture needs root or CAP_NET_RAW:  sudo %s   or   cmake --build build --target setcap\n"
               "Filter syntax and examples: examples/README.md   (press ? inside Aperture)\n",
               argv0, argv0, argv0);
}

// runText captures or replays without the UI. A Store is built only if a batch
// report needs one.
int runText(const aperture::AppOptions& opt, const std::string& displayFilter, long count, double seconds, const Batch& batch, bool quiet) {
  aperture::SessionOptions so;
  so.iface = opt.iface;
  so.readFile = opt.readFile;
  so.captureFilter = opt.captureFilter;
  so.ringMb = opt.ringMb;
  so.record = opt.record;
  std::string err;
  aperture::Session session;
  if (!session.start(so, err)) { std::fprintf(stderr, "aperture: %s\n", err.c_str()); return 1; }
  if (!session.note().empty()) std::fprintf(stderr, "aperture: %s\n", session.note().c_str());
  auto filter = aperture::Filter::compile(displayFilter, err);
  if (!filter) { std::fprintf(stderr, "aperture: filter: %s\n", err.c_str()); return 1; }

  const auto start = std::chrono::steady_clock::now();
  long printed = 0, seen = 0;
  std::unique_ptr<aperture::Store> store;
  if (batch.any()) {
    store = std::make_unique<aperture::Store>(opt.maxPackets);
    std::string ierr;
    if (!aperture::applyIntel(*store, opt.intel, ierr)) { std::fprintf(stderr, "aperture: %s\n", ierr.c_str()); return 2; }
  }
  int rc = 0;
  auto summary = [&] {
    std::fprintf(stderr, "aperture: %ld packets seen, %ld shown, %llu dropped by the kernel, %llu rejected by the capture filter\n", seen, printed,
                 static_cast<unsigned long long>(session.drops()), static_cast<unsigned long long>(session.rejectedByFilter()));
    if (!store) return;
    std::string berr;
    if (!displayFilter.empty() && !store->setFilter(displayFilter, berr)) { std::fprintf(stderr, "aperture: filter: %s\n", berr.c_str()); rc = 1; return; }
    aperture::FlowAnalyzer analyzer;
    (void)0;
    if (!opt.keylogFile.empty() && !analyzer.loadKeyLog(opt.keylogFile, berr)) { std::fprintf(stderr, "aperture: %s\n", berr.c_str()); rc = 1; return; }
    if (batch.findings) {
      analyzer.pump(*store);  // credentials found inside decrypted TLS become findings too
      std::printf("%zu security finding(s)\n", store->findings().size());
      std::vector<const aperture::Finding*> order;
      for (auto& f : store->findings()) order.push_back(&f);
      std::stable_sort(order.begin(), order.end(), [](const aperture::Finding* a, const aperture::Finding* b) { return a->severity > b->severity; });
      for (const aperture::Finding* f : order)
        std::printf("[%s] %s: %s  (packet #%llu%s)\n    %s\n", aperture::severityName(f->severity), f->kind.c_str(), aperture::fmt::printable(f->title).c_str(), static_cast<unsigned long long>(f->packetNo),
                    f->count > 1 ? (", seen " + std::to_string(f->count) + " times").c_str() : "", aperture::fmt::printable(f->detail).c_str());
    }
    if (!batch.exportPath.empty()) {
      long n = aperture::exportPackets(*store, batch.exportPath, false, berr);
      if (n < 0) { std::fprintf(stderr, "aperture: %s\n", berr.c_str()); rc = 1; }
      else std::fprintf(stderr, "aperture: exported %ld packets to %s\n", n, batch.exportPath.c_str());
    }
    if (!batch.objectsDir.empty()) {
      auto objs = analyzer.allObjects(*store);
      std::uint64_t bytes = 0;
      long n = aperture::saveObjects(objs, batch.objectsDir, berr, &bytes);
      if (n < 0) { std::fprintf(stderr, "aperture: %s\n", berr.c_str()); rc = 1; }
      else std::fprintf(stderr, "aperture: saved %ld HTTP object(s), %llu bytes, into %s\n", n, static_cast<unsigned long long>(bytes), batch.objectsDir.c_str());
    }
  };
  std::chrono::system_clock::time_point first{};
  for (;;) {
    std::vector<aperture::DecodedPacket> batch;
    session.drain(batch, 1000);
    for (auto& d : batch) {
      ++seen;
      if (seen == 1) first = d.raw.ts;
      if (store) { aperture::RawPacket rp = d.raw; aperture::PacketInfo pi = d.info; store->add(std::move(rp), std::move(pi)); }
      aperture::FilterTarget t;
      t.info = &d.info;
      t.data = d.raw.bytes().data();
      t.len = d.raw.bytes().size();
      t.wireLen = d.raw.wireLen;
      t.no = static_cast<std::uint64_t>(seen);
      t.comment = &d.raw.comment;
      if (!filter->matches(t)) continue;
      if (quiet) { ++printed; continue; }
      const aperture::PacketInfo& i = d.info;
      std::string src = i.src, dst = i.dst;
      if (i.hasPorts) { src += ":" + std::to_string(i.sport); dst += ":" + std::to_string(i.dport); }
      ++printed;
      std::printf("%6ld %10.6f %-24s %-24s %-7s %5u %s\n", seen, std::chrono::duration<double>(d.raw.ts - first).count(), src.c_str(), dst.c_str(),
                  i.proto.c_str(), d.raw.wireLen, aperture::fmt::printable(i.summary).c_str());
      if (count > 0 && printed >= count) { summary(); return rc; }
    }
    if (batch.empty()) {
      if (session.eof() && session.buffered() == 0) { summary(); return rc; }
      std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    if (seconds > 0 && std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count() >= seconds) { summary(); return rc; }
  }
}

}  // namespace

// main parses the options and dispatches.
int main(int argc, char** argv) {
  // "aperture dump ..." (or a link named tcpdump) takes tcpdump's options instead.
  const std::string self = argc > 0 ? argv[0] : "";
  if (self.substr(self.find_last_of("/\\") + 1).rfind("tcpdump", 0) == 0) return aperture::runDump(argc, argv);
  if (argc > 1 && !std::strcmp(argv[1], "dump")) return aperture::runDump(argc - 1, argv + 1);
  aperture::AppOptions opt;
  bool text = false;
  Batch batch;
  long count = 0;
  double seconds = 0;
  for (int i = 1; i < argc; ++i) {
    auto is = [&](const char* a, const char* b = nullptr) { return !std::strcmp(argv[i], a) || (b && !std::strcmp(argv[i], b)); };
    auto arg = [&]() -> const char* {
      if (i + 1 >= argc) { std::fprintf(stderr, "aperture: %s needs a value\n", argv[i]); std::exit(2); }
      return argv[++i];
    };
    if (is("-i", "--interface")) opt.iface = arg();
    else if (is("-r", "--read")) opt.readFile = arg();
    else if (is("-c", "--capture-filter")) opt.captureFilter = arg();
    else if (is("-f", "--filter")) opt.displayFilter = arg();
    else if (is("--presets")) opt.presetsPath = arg();
    else if (is("-n", "--max-packets")) opt.maxPackets = static_cast<std::size_t>(std::strtoull(arg(), nullptr, 10));
    else if (is("-b", "--ring-mb")) opt.ringMb = static_cast<unsigned>(std::strtoul(arg(), nullptr, 10));
    else if (is("-w")) opt.record.path = arg();
    else if (is("-C")) opt.record.maxBytes = static_cast<std::uint64_t>(std::strtod(arg(), nullptr) * 1024 * 1024);
    else if (is("-G")) opt.record.maxSeconds = std::strtod(arg(), nullptr);
    else if (is("-W")) opt.record.maxFiles = static_cast<unsigned>(std::strtoul(arg(), nullptr, 10));
    else if (is("--keylog")) opt.keylogFile = arg();
    else if (is("--blocklist")) opt.intel.blocklists.push_back(arg());
    else if (is("--geoip")) opt.intel.geoip = arg();
    else if (is("--allow-countries")) opt.intel.allowCountries = arg();
    else if (is("--findings")) batch.findings = true;
    else if (is("--export")) batch.exportPath = arg();
    else if (is("--objects")) batch.objectsDir = arg();
    else if (is("-t", "--text")) text = true;
    else if (is("-N")) count = std::strtol(arg(), nullptr, 10);
    else if (is("-s")) seconds = std::strtod(arg(), nullptr);
    else if (is("--no-mouse")) opt.mouse = false;
    else if (is("--theme")) opt.theme = std::max(0, std::atoi(arg()));
    else if (is("-h", "--help")) { usage(argv[0]); return 0; }
    else { usage(argv[0]); return 2; }
  }
  if (!opt.readFile.empty() && !opt.iface.empty()) { std::fprintf(stderr, "aperture: use either -i or -r, not both\n"); return 2; }
  if (opt.maxPackets < 100) opt.maxPackets = 100;
  if ((opt.record.maxBytes || opt.record.maxSeconds > 0) && opt.record.path.empty()) { std::fprintf(stderr, "aperture: -C/-G need -w FILE\n"); return 2; }
  if (opt.record.maxFiles && !opt.record.maxBytes && opt.record.maxSeconds <= 0) { std::fprintf(stderr, "aperture: -W needs -C or -G\n"); return 2; }
  if (opt.keylogFile.empty()) if (const char* k = std::getenv("SSLKEYLOGFILE")) opt.keylogFile = k;

  // Validate filters up front so typos fail before the screen is taken over.
  for (const std::string* f : {&opt.captureFilter, &opt.displayFilter}) {
    std::string err;
    if (!aperture::Filter::compile(*f, err)) { std::fprintf(stderr, "aperture: filter '%s': %s\n", f->c_str(), err.c_str()); return 2; }
  }
  if (opt.intel.any()) {  // fail on a bad file now, not after the screen is taken over
    aperture::Store probe(100);
    std::string ierr;
    if (!aperture::applyIntel(probe, opt.intel, ierr)) { std::fprintf(stderr, "aperture: %s\n", ierr.c_str()); return 2; }
  }
  if (text || batch.any()) return runText(opt, opt.displayFilter, count, seconds, batch, !text);
  return aperture::runApp(opt);
}
