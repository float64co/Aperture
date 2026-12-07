// (C) Float64 2016 MIT license

// The tcpdump-style mode.
//
// This is deliberately a single loop on one thread: take a frame, filter it,
// then either write it or print it. Writing never decodes, which keeps -w as
// cheap as Aperture can make it. Nothing here keeps per-packet state beyond a
// bounded table of TCP sequence numbers.

#include "dump/dump.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <memory>
#include <string>

#include "capture/capture_source.hpp"
#include "capture/pcap_file_source.hpp"
#include "capture/pcap_filter.hpp"
#include "capture/privileges.hpp"
#include "core/capped.hpp"
#include "dump/headers.hpp"
#include "io/recorder.hpp"
#include "parse/decode.hpp"
#include "parse/format.hpp"

namespace aperture {
namespace {

volatile std::sig_atomic_t stopRequested = 0;
void onSignal(int) { stopRequested = 1; }

constexpr unsigned kMaxSnaplen = 262144;

// Options mirrors the tcpdump flags that are supported.
struct Options {
  std::string iface, readFile, expr;
  RecorderOptions record;
  unsigned long long count = 0;
  unsigned snaplen = kMaxSnaplen;
  unsigned bufferMb = 64;
  int verbose = 0;
  int timeStyle = 0;  // number of -t flags
  bool hex = false, ascii = false;
  bool linkHeader = false, quiet = false, absoluteSeq = false;
  bool promiscuous = true, lineBuffered = false, packetBuffered = false, printToo = false;
  bool list = false, help = false;
};

void usage() {
  std::fprintf(stderr,
               "usage: aperture dump [options] [expression]\n"
               "  -i IFACE   -r FILE   -w FILE   -c COUNT   -s SNAPLEN   -B KIB\n"
               "  -C MB      -G SECONDS   -W FILES      rotate the file written by -w\n"
               "  -A  -x  -X     show payload as text, hex, or both\n"
               "  -e  -q  -v  -S  -t -tt -ttt          line format\n"
               "  -n  -nn        accepted; addresses are never resolved\n"
               "  -l  -U         flush each line / each packet written\n"
               "  --print        with -w, also print\n"
               "  -p             do not put the interface into promiscuous mode\n"
               "  -F FILE        read the expression from FILE\n"
               "  -D             list interfaces\n"
               "The expression uses tcpdump's syntax (see 'man pcap-filter').\n");
}

// parse reads the command line. Flags may be bundled (-nn, -Xv), and a flag's
// value may be attached (-c10) or separate (-c 10).
bool parse(int argc, char** argv, Options& o, std::string& err) {
  std::string filterFile;
  int i = 1;
  auto number = [&](const std::string& s, char flag, unsigned long long& out) {
    char* end = nullptr;
    errno = 0;
    out = s.empty() || s[0] == '-' ? 0 : std::strtoull(s.c_str(), &end, 10);
    if (!end || *end || errno) { err = std::string("-") + flag + " needs a number, not '" + s + "'"; return false; }
    return true;
  };
  for (; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--") { ++i; break; }
    if (a == "--help") { o.help = true; continue; }
    if (a == "--print") { o.printToo = true; continue; }
    if (a.size() < 2 || a[0] != '-') break;  // the expression starts here
    for (std::size_t c = 1; c < a.size(); ++c) {
      const char f = a[c];
      if (std::strchr("irwcsBCGWF", f)) {
        std::string v = a.substr(c + 1);
        if (v.empty()) {
          if (i + 1 >= argc) { err = std::string("-") + f + " needs a value"; return false; }
          v = argv[++i];
        }
        unsigned long long n = 0;
        if (f == 'i') o.iface = v == "any" ? "" : v;
        else if (f == 'r') o.readFile = v;
        else if (f == 'w') o.record.path = v;
        else if (f == 'F') filterFile = v;
        else if (!number(v, f, n)) return false;
        else if (f == 'c') o.count = n;
        else if (f == 's') o.snaplen = n == 0 || n > kMaxSnaplen ? kMaxSnaplen : static_cast<unsigned>(n);
        else if (f == 'B') o.bufferMb = static_cast<unsigned>(std::min<unsigned long long>(std::max<unsigned long long>(n / 1024, 1), 2048));
        else if (f == 'C') o.record.maxBytes = std::min<unsigned long long>(n, 1000000000ull) * 1000000;  // tcpdump's unit
        else if (f == 'G') o.record.maxSeconds = static_cast<double>(n);
        else o.record.maxFiles = static_cast<unsigned>(std::min<unsigned long long>(n, 1000000));
        break;  // the value used up the rest of this argument
      }
      if (f == 'n') continue;
      if (f == 'v') ++o.verbose;
      else if (f == 't') ++o.timeStyle;
      else if (f == 'A') o.ascii = true;
      else if (f == 'x') o.hex = true;
      else if (f == 'X') o.hex = o.ascii = true;
      else if (f == 'e') o.linkHeader = true;
      else if (f == 'q') o.quiet = true;
      else if (f == 'S') o.absoluteSeq = true;
      else if (f == 'p') o.promiscuous = false;
      else if (f == 'l') o.lineBuffered = true;
      else if (f == 'U') o.packetBuffered = true;
      else if (f == 'D') o.list = true;
      else if (f == 'h') o.help = true;
      else { err = std::string("unsupported option -") + f; return false; }
    }
  }
  for (; i < argc; ++i) o.expr += (o.expr.empty() ? "" : " ") + std::string(argv[i]);
  if (!filterFile.empty()) {
    std::ifstream in(filterFile);
    if (!in) { err = "cannot read " + filterFile; return false; }
    std::string line;
    o.expr.clear();
    while (std::getline(in, line)) o.expr += line.substr(0, line.find('#')) + " ";
  }
  return true;
}

// put appends an unsigned number without going through a temporary string.
void put(std::string& out, unsigned long long v) {
  char b[24];
  out.append(b, std::to_chars(b, b + sizeof b, v).ptr);
}

// putPadded appends v with leading zeros to the given width.
void putPadded(std::string& out, unsigned long long v, std::size_t width) {
  char b[24];
  const std::size_t n = static_cast<std::size_t>(std::to_chars(b, b + sizeof b, v).ptr - b);
  if (n < width) out.append(width - n, '0');
  out.append(b, n);
}

void putIp4(std::string& out, const std::uint8_t* a) {
  for (int i = 0; i < 4; ++i) {
    if (i) out += '.';
    put(out, a[i]);
  }
}

// Printer turns packets into lines shaped like tcpdump's. Printing competes with
// capturing for the same thread, so each line is assembled in one reused buffer.
class Printer {
 public:
  explicit Printer(const Options& o) : o_(o) {}

  void print(const RawPacket& raw) {
    const std::uint8_t* d = raw.data.data();
    const std::size_t n = raw.data.size();
    const Headers h = parseHeaders(d, n);
    line_.clear();
    stamp(raw.ts);
    if (o_.linkHeader && n >= 14)
      line_ += fmt::fmtMac(d + 6) + " > " + fmt::fmtMac(d) + ", ethertype 0x" + fmt::hex(fmt::be16(d + 12), 4) + ", length " +
               std::to_string(raw.wireLen) + ": ";
    describe(raw, h);
    line_ += '\n';
    std::fwrite(line_.data(), 1, line_.size(), stdout);
    if (o_.hex || o_.ascii) dumpBytes(d, n);
  }

 private:
  void stamp(std::chrono::system_clock::time_point ts) {
    using namespace std::chrono;
    if (o_.timeStyle == 1) return;
    const long long us = duration_cast<microseconds>(ts.time_since_epoch()).count();
    auto clock = [&](long long h, long long m, long long s, long long fraction) {
      putPadded(line_, static_cast<unsigned long long>(h), 2);
      line_ += ':';
      putPadded(line_, static_cast<unsigned long long>(m), 2);
      line_ += ':';
      putPadded(line_, static_cast<unsigned long long>(s), 2);
      line_ += '.';
      putPadded(line_, static_cast<unsigned long long>(fraction), 6);
      line_ += ' ';
    };
    if (o_.timeStyle == 2) {
      put(line_, static_cast<unsigned long long>(us / 1000000));
      line_ += '.';
      putPadded(line_, static_cast<unsigned long long>(us % 1000000), 6);
      line_ += ' ';
    } else if (o_.timeStyle >= 3) {  // time since the previous line
      const long long delta = previous_ && us > previous_ ? us - previous_ : 0;
      previous_ = us;
      clock(delta / 3600000000LL, delta / 60000000 % 60, delta / 1000000 % 60, delta % 1000000);
    } else {
      const std::time_t secs = static_cast<std::time_t>(us / 1000000);
      if (secs != second_) {  // converting to local time is slow: do it once a second
        second_ = secs;
#ifdef _WIN32
        localtime_s(&local_, &secs);
#else
        localtime_r(&secs, &local_);
#endif
      }
      clock(local_.tm_hour, local_.tm_min, local_.tm_sec, us % 1000000);
    }
  }

  void endpoint(const Headers& h, const std::uint8_t* address, unsigned port) {
    if (h.v6) line_ += fmt::fmtV6(address);
    else putIp4(line_, address);
    if (h.hasPorts) {
      line_ += '.';
      put(line_, port);
    }
  }

  // describeOther covers frames without a readable IP header.
  void describeOther(const RawPacket& raw, const Headers& h) {
    if (h.arp) {
      const unsigned op = fmt::be16(h.arp + 6);
      line_ += "ARP, ";
      if (op == 1) {
        line_ += "Request who-has ";
        putIp4(line_, h.arp + 24);
        line_ += " tell ";
        putIp4(line_, h.arp + 14);
      } else if (op == 2) {
        line_ += "Reply ";
        putIp4(line_, h.arp + 14);
        line_ += " is-at " + fmt::fmtMac(h.arp + 8);
      } else {
        line_ += "op ";
        put(line_, op);
      }
      line_ += ", length ";
      put(line_, raw.wireLen > 14 ? raw.wireLen - 14 : 0);
      return;
    }
    switch (h.problem) {
      case Headers::ShortFrame: line_ += "?, truncated frame"; break;
      case Headers::ShortIp4: line_ += "IPv4, truncated IPv4"; break;
      case Headers::BadIp4Length: line_ += "IPv4, bad IPv4 header length"; break;
      case Headers::ShortIp6: line_ += "IPv6, truncated IPv6"; break;
      case Headers::ShortExtension: line_ += "IPv6, truncated extension header"; break;
      default:
        if (h.etherType == 0x0806) {
          line_ += "ARP, truncated ARP, length ";
          put(line_, raw.wireLen > 14 ? raw.wireLen - 14 : 0);
          return;
        }
        line_ += "ETH, ethertype 0x" + fmt::hex(h.etherType, 4);
    }
    line_ += ", length ";
    put(line_, raw.wireLen);
  }

  void describe(const RawPacket& raw, const Headers& h) {
    if (h.ipProto < 0) {
      describeOther(raw, h);
      return;
    }
    line_ += h.v6 ? "IP6 " : "IP ";
    if (o_.verbose) {
      line_ += "(ttl ";
      put(line_, static_cast<unsigned>(h.ttl));
      line_ += ") ";
    }
    endpoint(h, h.src, h.sport);
    line_ += " > ";
    endpoint(h, h.dst, h.dport);
    line_ += ": ";

    if (h.laterFragment) {
      line_ += "fragment, offset ";
      put(line_, h.fragmentOffset);
      return;
    }
    if (h.ipProto == 6 && h.hasPorts) {
      if (o_.quiet) {
        line_ += "tcp ";
        put(line_, h.length);
        return;
      }
      tcp(h);
    } else if (h.ipProto == 17 && h.hasPorts) {
      line_ += "UDP, length ";
      put(line_, h.length);
    } else {
      other(raw, h);
      return;
    }
    if (o_.verbose && !o_.quiet) application(raw);
  }

  // other covers ICMP, other IP protocols and damaged transport headers.
  void other(const RawPacket& raw, const Headers& h) {
    const bool icmp = h.ipProto == 1 || h.ipProto == 58;
    const char* broken = h.problem == Headers::ShortTcp ? "truncated TCP" : h.problem == Headers::BadTcpLength ? "bad TCP header length"
                         : h.problem == Headers::ShortUdp ? "truncated UDP" : h.problem == Headers::ShortIcmp ? "truncated ICMP" : nullptr;
    const bool v6icmp = h.ipProto == 58;
    const bool request = icmp && h.icmpType == (v6icmp ? 128 : 8), reply = icmp && h.icmpType == (v6icmp ? 129 : 0);
    auto summary = [&] {
      if (broken) {
        line_ += broken;
      } else if (icmp && o_.verbose) {  // the full decoder knows what the type means
        line_ += fmt::printable(decode(raw.data.data(), raw.data.size(), raw.wireLen).summary);
        return;
      } else if (icmp) {
        line_ += "type ";
        put(line_, static_cast<unsigned>(h.icmpType));
        line_ += " code ";
        put(line_, static_cast<unsigned>(h.icmpCode));
      } else {
        line_ += "protocol ";
        put(line_, static_cast<unsigned>(h.ipProto));
      }
      if (h.fragment) line_ += "  (first fragment)";
    };
    if (h.fragment) {
      summary();
      return;
    }
    if (icmp && h.icmpType >= 0) {
      line_ += v6icmp ? "ICMP6, " : "ICMP ";
      if ((request || reply) && h.payloadOff >= 4 && h.payloadOff <= raw.data.size()) {
        line_ += request ? "echo request, id " : "echo reply, id ";
        put(line_, fmt::be16(raw.data.data() + h.payloadOff - 4));
        line_ += ", seq ";
        put(line_, fmt::be16(raw.data.data() + h.payloadOff - 2));
      } else {
        summary();
      }
      line_ += ", length ";
      put(line_, h.length + 8);
      return;
    }
    summary();
    line_ += ", length ";
    put(line_, h.length);
  }

  void tcp(const Headers& h) {
    line_ += "Flags [";
    const struct { unsigned bit; char c; } table[] = {{0x01, 'F'}, {0x02, 'S'}, {0x04, 'R'}, {0x08, 'P'}, {0x10, '.'}, {0x20, 'U'}, {0x40, 'E'}, {0x80, 'W'}};
    for (const auto& f : table) if (h.tcpFlags & f.bit) line_ += f.c;
    if (!(h.tcpFlags & 0xff)) line_ += "none";
    line_ += ']';

    // Like tcpdump, count from each direction's first sequence number once the
    // SYN-bearing start of a connection has been seen.
    const bool syn = h.tcpFlags & 0x02;
    std::uint32_t seqBase = 0, ackBase = 0;
    if (!o_.absoluteSeq) {
      if (syn) base_[direction(h, h.src, h.sport, h.dst, h.dport)] = h.seq;
      else {
        if (const std::uint32_t* v = base_.get(direction(h, h.src, h.sport, h.dst, h.dport))) seqBase = *v;
        if (const std::uint32_t* v = base_.get(direction(h, h.dst, h.dport, h.src, h.sport))) ackBase = *v;
      }
    }
    const std::uint32_t seq = h.seq - seqBase;
    if (h.length || (h.tcpFlags & 0x07)) {
      line_ += ", seq ";
      put(line_, seq);
      if (h.length) {
        line_ += ':';
        put(line_, static_cast<std::uint32_t>(seq + h.length));
      }
    }
    if (h.tcpFlags & 0x10) {
      line_ += ", ack ";
      put(line_, static_cast<std::uint32_t>(h.ack - ackBase));
    }
    line_ += ", win ";
    put(line_, h.window);
    line_ += ", length ";
    put(line_, h.length);
  }

  // application names the protocol inside, if Aperture recognises one.
  void application(const RawPacket& raw) {
    const PacketInfo p = decode(raw.data.data(), raw.data.size(), raw.wireLen);
    if (p.proto != "TCP" && p.proto != "UDP") line_ += ": " + fmt::printable(p.proto + " " + p.summary);
  }

  // Direction identifies one side of a conversation.
  using Direction = std::array<std::uint8_t, 37>;
  static Direction direction(const Headers& h, const std::uint8_t* a, unsigned ap, const std::uint8_t* b, unsigned bp) {
    Direction k{};
    const std::size_t size = h.v6 ? 16 : 4;
    k[0] = h.v6;
    std::memcpy(&k[1], a, size);
    std::memcpy(&k[17], b, size);
    k[33] = static_cast<std::uint8_t>(ap >> 8);
    k[34] = static_cast<std::uint8_t>(ap);
    k[35] = static_cast<std::uint8_t>(bp >> 8);
    k[36] = static_cast<std::uint8_t>(bp);
    return k;
  }

  // dumpBytes prints the frame after the Ethernet header (all of it with -e).
  void dumpBytes(const std::uint8_t* d, std::size_t n) const {
    std::size_t from = o_.linkHeader || n < 14 ? 0 : 14;
    d += from;
    n -= from;
    if (!o_.hex) {  // -A
      std::string text;
      for (std::size_t i = 0; i < n; ++i) text += (d[i] >= 32 && d[i] < 127) || d[i] == '\n' || d[i] == '\t' ? static_cast<char>(d[i]) : '.';
      std::puts(text.c_str());
      return;
    }
    for (std::size_t row = 0; row < n; row += 16) {
      std::printf("\t0x%04zx: ", row);
      for (std::size_t i = 0; i < 16; ++i) {
        if (i % 2 == 0) std::putchar(' ');
        if (row + i < n) std::printf("%02x", d[row + i]);
        else std::fputs("  ", stdout);
      }
      if (o_.ascii) {
        std::fputs("  ", stdout);
        for (std::size_t i = row; i < row + 16 && i < n; ++i) std::putchar(d[i] >= 32 && d[i] < 127 ? d[i] : '.');
      }
      std::putchar('\n');
    }
  }

  const Options& o_;
  long long previous_ = 0;
  std::time_t second_ = -1;
  std::tm local_{};
  Capped<Direction, std::uint32_t, 8192> base_;  // first sequence number per direction
  std::string line_;
};

}  // namespace

int runDump(int argc, char** argv) {
  Options o;
  std::string err;
  auto fail = [&](int code) { std::fprintf(stderr, "aperture: %s\n", err.c_str()); return code; };
  if (!parse(argc, argv, o, err)) { fail(2); usage(); return 2; }
  if (o.help) { usage(); return 0; }
  if (o.list) {
    int number = 0;
    for (const InterfaceInfo& i : listInterfaces())
      std::printf("%d.%s%s%s%s\n", ++number, i.name.c_str(), i.description.empty() ? "" : " (", i.description.c_str(), i.description.empty() ? "" : ")");
    return 0;
  }
  if (!o.readFile.empty() && !o.iface.empty()) { err = "use either -i or -r, not both"; return fail(2); }
  if ((o.record.maxBytes || o.record.maxSeconds > 0) && o.record.path.empty()) { err = "-C/-G need -w FILE"; return fail(2); }

  PcapFilter filter;
  const bool filtering = o.expr.find_first_not_of(" \t\r\n") != std::string::npos;
  if (filtering && !filter.compile(o.expr, o.snaplen, err)) return fail(2);

#ifndef _WIN32
  if (o.readFile == "-") o.readFile = "/dev/stdin";
  if (o.record.path == "-") o.record.path = "/dev/stdout";
#endif

  std::unique_ptr<CaptureSource> src;
  const bool live = o.readFile.empty();
  bool kernelFiltered = false;
  if (live) {
    src = makeCaptureSource();
    if (!src) { err = "no live capture backend for this platform; use -r FILE"; return fail(1); }
    src->setBufferMegabytes(o.bufferMb);
    src->setPromiscuous(o.promiscuous);
    if (!src->open(o.iface, err)) return fail(1);
    // Linux strips VLAN tags before the kernel filter runs, so a filter that
    // looks for them has to run here, after the tag has been put back.
    if (filtering && o.expr.find("vlan") == std::string::npos) {
      std::string e;
      kernelFiltered = src->setKernelFilter(filter.insns(), e);
      if (!kernelFiltered) std::fprintf(stderr, "aperture: filtering after capture (%s)\n", e.c_str());
    }
    if (!dropPrivileges(err)) return fail(1);
  } else {
    auto file = std::make_unique<PcapFileSource>();
    if (!file->open(o.readFile, err)) return fail(1);
    src = std::move(file);
  }

  Recorder recorder;
  const bool writing = !o.record.path.empty();
  if (writing && !recorder.open(o.record, err)) return fail(1);
  const bool printing = !writing || o.printToo;
  if (o.lineBuffered) std::setvbuf(stdout, nullptr, _IOLBF, BUFSIZ);

  std::signal(SIGINT, onSignal);
  std::signal(SIGTERM, onSignal);
  if (live) std::fprintf(stderr, "aperture: listening on %s, snapshot length %u bytes\n", o.iface.empty() ? "any" : o.iface.c_str(), o.snaplen);

  Printer printer(o);
  RawPacket raw;
  unsigned long long captured = 0;
  int rc = 0;
  while (!stopRequested && (!o.count || captured < o.count)) {
    if (!src->next(raw, 100)) {
      if (src->finished()) break;
      if (printing) std::fflush(stdout);  // the link went quiet
      continue;
    }
    if (filtering && (!kernelFiltered || raw.unfiltered) && !filter.matches(raw.data.data(), raw.data.size(), raw.wireLen)) continue;
    if (raw.data.size() > o.snaplen) raw.data.resize(o.snaplen);
    ++captured;
    if (writing) {
      if (!recorder.write(raw)) { err = recorder.error().empty() ? "write failed" : recorder.error(); rc = fail(1); break; }
      if (o.packetBuffered) recorder.flush();
    }
    if (printing) {
      printer.print(raw);
      if (o.packetBuffered) std::fflush(stdout);
    }
  }
  src->updateStats();
  recorder.close();
  std::fflush(stdout);
  std::fprintf(stderr, "%llu packets captured\n", captured);
  if (live) std::fprintf(stderr, "%llu packets dropped by kernel\n", static_cast<unsigned long long>(src->drops()));
  src->close();
  return rc;
}

}  // namespace aperture
