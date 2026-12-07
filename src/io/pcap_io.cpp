// (C) Float64 2016 MIT license

// Reading and writing capture files.
//
// Files may come from anywhere, so record and block lengths are limited before
// any memory is allocated for them.

#include "io/pcap_io.hpp"

#include "parse/linktype.hpp"

#include <cmath>
#include <cstring>

namespace aperture {
namespace {

using Clock = std::chrono::system_clock;

// toTime builds a timestamp from seconds and nanoseconds.
Clock::time_point toTime(std::uint64_t sec, std::uint64_t nsec) {
  return Clock::time_point{} + std::chrono::duration_cast<Clock::duration>(std::chrono::seconds(sec) + std::chrono::nanoseconds(nsec));
}

// kMaxRecord is the largest record accepted (16 MiB).
constexpr std::uint32_t kMaxRecord = 1u << 24;

}  // namespace

// u32 and u16 read integers in the file's byte order.
std::uint32_t PcapReader::u32(const unsigned char* p) const {
  return swap_ ? (std::uint32_t(p[0]) << 24) | (std::uint32_t(p[1]) << 16) | (std::uint32_t(p[2]) << 8) | p[3]
               : (std::uint32_t(p[3]) << 24) | (std::uint32_t(p[2]) << 16) | (std::uint32_t(p[1]) << 8) | p[0];
}
std::uint16_t PcapReader::u16(const unsigned char* p) const {
  return swap_ ? std::uint16_t((p[0] << 8) | p[1]) : std::uint16_t((p[1] << 8) | p[0]);
}

// PcapReader::open identifies the format from the magic number.
bool PcapReader::open(const std::string& path, std::string& err) {
  in_.open(path, std::ios::binary);
  if (!in_) { err = "cannot open " + path; return false; }
  unsigned char h[24];
  in_.read(reinterpret_cast<char*>(h), 4);
  if (in_.gcount() != 4) { err = path + ": file too short"; return false; }
  if (h[0] == 0x0a && h[1] == 0x0d && h[2] == 0x0d && h[3] == 0x0a) {
    ng_ = true;
    in_.seekg(0);
    return true;
  }
  in_.read(reinterpret_cast<char*>(h + 4), 20);
  if (in_.gcount() != 20) { err = path + ": truncated pcap header"; return false; }
  std::uint32_t magic = std::uint32_t(h[0]) | (std::uint32_t(h[1]) << 8) | (std::uint32_t(h[2]) << 16) | (std::uint32_t(h[3]) << 24);
  if (magic == 0xa1b2c3d4) { swap_ = false; nano_ = false; }
  else if (magic == 0xa1b23c4d) { swap_ = false; nano_ = true; }
  else if (magic == 0xd4c3b2a1) { swap_ = true; nano_ = false; }
  else if (magic == 0x4d3cb2a1) { swap_ = true; nano_ = true; }
  else { err = path + ": not a pcap or pcapng file"; return false; }
  unsigned link = u32(h + 20);
  link &= 0xffff;  // the high bits can carry frame check sequence details
  if (!linkSupported(link)) { err = path + ": unsupported link type " + std::to_string(link); return false; }
  link_ = link;
  return true;
}

bool PcapReader::next(RawPacket& out) { return ng_ ? nextNg(out) : nextClassic(out); }

// PcapReader::nextClassic reads a 16-byte record header and its data.
bool PcapReader::nextClassic(RawPacket& out) {
  for (;;) {
    unsigned char h[16];
    in_.read(reinterpret_cast<char*>(h), 16);
    if (in_.gcount() != 16) return false;
    std::uint32_t sec = u32(h), frac = u32(h + 4), incl = u32(h + 8), orig = u32(h + 12);
    if (incl > kMaxRecord) { err_ = "corrupt record length"; return false; }
    out.data.resize(incl);
    in_.read(reinterpret_cast<char*>(out.data.data()), incl);
    if (static_cast<std::uint32_t>(in_.gcount()) != incl) { err_ = "truncated record"; return false; }
    out.ts = toTime(sec, nano_ ? frac : std::uint64_t(frac) * 1000);
    out.wireLen = orig;
    out.comment.clear();
    out.whole.clear();
    if (toEthernet(link_, out.data, out.wireLen)) return true;  // else skip the record
  }
}

// PcapReader::nextNg walks pcapng blocks until it finds one holding a packet,
// remembering each interface's timestamp unit along the way.
bool PcapReader::nextNg(RawPacket& out) {
  for (;;) {
    unsigned char h[8];
    in_.read(reinterpret_cast<char*>(h), 8);
    if (in_.gcount() != 8) return false;
    // The section header decides byte order; its block type reads the same either way.
    bool isShb = h[0] == 0x0a && h[1] == 0x0d && h[2] == 0x0d && h[3] == 0x0a;
    std::uint32_t type, len;
    if (isShb) {
      unsigned char bom[4];
      in_.read(reinterpret_cast<char*>(bom), 4);
      if (in_.gcount() != 4) return false;
      swap_ = !(bom[0] == 0x4d && bom[1] == 0x3c && bom[2] == 0x2b && bom[3] == 0x1a);
      type = 0x0a0d0d0a;
      len = u32(h + 4);
      ifaces_.clear();
      if (len < 12 || len > kMaxRecord) { err_ = "corrupt section header"; return false; }
      in_.seekg(static_cast<std::streamoff>(len) - 12, std::ios::cur);
      continue;
    }
    type = u32(h);
    len = u32(h + 4);
    if (len < 12 || len > kMaxRecord) { err_ = "corrupt block length"; return false; }
    std::vector<unsigned char> body(len - 12);
    in_.read(reinterpret_cast<char*>(body.data()), static_cast<std::streamsize>(body.size()));
    if (static_cast<std::size_t>(in_.gcount()) != body.size()) { err_ = "truncated block"; return false; }
    in_.seekg(4, std::ios::cur);  // trailing length

    if (type == 1 && body.size() >= 8) {  // Interface Description Block
      Iface f;
      f.link = u16(body.data());
      for (std::size_t o = 8; o + 4 <= body.size();) {
        unsigned code = u16(&body[o]), l = u16(&body[o + 2]);
        if (code == 0) break;
        if (code == 9 && l == 1 && o + 5 <= body.size()) {
          unsigned v = body[o + 4];
          f.tick = (v & 0x80) ? std::pow(2.0, -double(v & 0x7f)) : std::pow(10.0, -double(v));
        }
        o += 4 + ((l + 3) & ~3u);
      }
      ifaces_.push_back(f);
    } else if (type == 6 && body.size() >= 20) {  // Enhanced Packet Block
      unsigned id = u32(body.data());
      if (id >= ifaces_.size() || !linkSupported(ifaces_[id].link)) continue;
      std::uint64_t ticks = (std::uint64_t(u32(&body[4])) << 32) | u32(&body[8]);
      std::uint32_t cap = u32(&body[12]), orig = u32(&body[16]);
      if (20 + std::size_t(cap) > body.size()) { err_ = "corrupt packet block"; return false; }
      double secs = double(ticks) * ifaces_[id].tick;
      if (!(secs >= 0 && secs < 9e9)) secs = 0;  // a crafted time would overflow the clock type
      std::uint64_t whole = static_cast<std::uint64_t>(secs);
      out.ts = toTime(whole, static_cast<std::uint64_t>((secs - double(whole)) * 1e9));
      out.data.assign(body.begin() + 20, body.begin() + 20 + cap);
      out.wireLen = orig;
      out.comment.clear();
      for (std::size_t o = 20 + ((std::size_t(cap) + 3) & ~std::size_t(3)); o + 4 <= body.size();) {
        unsigned code = u16(&body[o]), l = u16(&body[o + 2]);
        if (code == 0 || o + 4 + l > body.size()) break;
        if (code == 1) out.comment.assign(reinterpret_cast<const char*>(&body[o + 4]), l);  // opt_comment
        o += 4 + ((std::size_t(l) + 3) & ~std::size_t(3));
      }
      out.whole.clear();
      if (!toEthernet(ifaces_[id].link, out.data, out.wireLen)) continue;
      return true;
    } else if (type == 3 && body.size() >= 4) {  // Simple Packet Block (no timestamp)
      std::uint32_t orig = u32(body.data());
      std::size_t cap = std::min<std::size_t>(orig, body.size() - 4);
      out.data.assign(body.begin() + 4, body.begin() + 4 + static_cast<std::ptrdiff_t>(cap));
      out.wireLen = orig;
      out.ts = Clock::time_point{};
      out.whole.clear();
      if (!ifaces_.empty() && !toEthernet(ifaces_[0].link, out.data, out.wireLen)) continue;
      return true;
    }
  }
}

// PcapWriter::open writes the global header.
bool PcapWriter::open(const std::string& path, std::string& err) {
  out_.open(path, std::ios::binary | std::ios::trunc);
  if (!out_) { err = "cannot write " + path; return false; }
  auto le32 = [&](std::uint32_t v) { for (int i = 0; i < 4; ++i) out_.put(static_cast<char>((v >> (8 * i)) & 0xff)); };
  auto le16 = [&](std::uint16_t v) { out_.put(static_cast<char>(v & 0xff)); out_.put(static_cast<char>(v >> 8)); };
  le32(0xa1b2c3d4); le16(2); le16(4); le32(0); le32(0); le32(262144); le32(1);
  bytes_ = 24;
  return true;
}

void PcapWriter::write(const RawPacket& p) {
  auto le32 = [&](std::uint32_t v) { for (int i = 0; i < 4; ++i) out_.put(static_cast<char>((v >> (8 * i)) & 0xff)); };
  auto us = std::chrono::duration_cast<std::chrono::microseconds>(p.ts.time_since_epoch()).count();
  if (us < 0) us = 0;
  le32(static_cast<std::uint32_t>(us / 1000000));
  le32(static_cast<std::uint32_t>(us % 1000000));
  le32(static_cast<std::uint32_t>(p.data.size()));
  le32(p.wireLen ? p.wireLen : static_cast<std::uint32_t>(p.data.size()));
  out_.write(reinterpret_cast<const char*>(p.data.data()), static_cast<std::streamsize>(p.data.size()));
  bytes_ += 16 + p.data.size();
}

void PcapWriter::close() { if (out_.is_open()) out_.close(); }

// ---- pcapng writer ---------------------------------------------------------------------

namespace {
void le32(std::ostream& o, std::uint32_t v) { for (int i = 0; i < 4; ++i) o.put(static_cast<char>((v >> (8 * i)) & 0xff)); }
void le16(std::ostream& o, unsigned v) { o.put(static_cast<char>(v & 0xff)); o.put(static_cast<char>((v >> 8) & 0xff)); }
std::size_t pad4(std::size_t n) { return (n + 3) & ~std::size_t(3); }
}  // namespace

// PcapngWriter::open writes the section header and one interface description.
bool PcapngWriter::open(const std::string& path, std::string& err) {
  out_.open(path, std::ios::binary | std::ios::trunc);
  if (!out_) { err = "cannot write " + path; return false; }
  // Section header
  le32(out_, 0x0a0d0d0a); le32(out_, 28); le32(out_, 0x1a2b3c4d); le16(out_, 1); le16(out_, 0);
  le32(out_, 0xffffffff); le32(out_, 0xffffffff); le32(out_, 28);
  // Interface description: Ethernet, nanosecond timestamps (if_tsresol = 9)
  le32(out_, 1); le32(out_, 32); le16(out_, 1); le16(out_, 0); le32(out_, 0);
  le16(out_, 9); le16(out_, 1); out_.put(9); out_.put(0); out_.put(0); out_.put(0);
  le16(out_, 0); le16(out_, 0);
  le32(out_, 32);
  bytes_ = 28 + 32;
  return true;
}

// PcapngWriter::write emits an Enhanced Packet Block. Fields are padded to four
// bytes and the block length appears at both ends.
void PcapngWriter::write(const RawPacket& p) {
  const std::size_t cap = p.data.size(), cl = p.comment.size();
  const std::size_t opts = cl ? 4 + pad4(cl) + 4 : 0;
  const std::uint32_t total = static_cast<std::uint32_t>(32 + pad4(cap) + opts);
  auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(p.ts.time_since_epoch()).count();
  std::uint64_t t = ns < 0 ? 0 : static_cast<std::uint64_t>(ns);
  le32(out_, 6); le32(out_, total); le32(out_, 0);
  le32(out_, static_cast<std::uint32_t>(t >> 32)); le32(out_, static_cast<std::uint32_t>(t & 0xffffffff));
  le32(out_, static_cast<std::uint32_t>(cap)); le32(out_, p.wireLen ? p.wireLen : static_cast<std::uint32_t>(cap));
  out_.write(reinterpret_cast<const char*>(p.data.data()), static_cast<std::streamsize>(cap));
  for (std::size_t i = cap; i < pad4(cap); ++i) out_.put(0);
  if (cl) {
    le16(out_, 1); le16(out_, static_cast<unsigned>(cl));
    out_.write(p.comment.data(), static_cast<std::streamsize>(cl));
    for (std::size_t i = cl; i < pad4(cl); ++i) out_.put(0);
    le16(out_, 0); le16(out_, 0);
  }
  le32(out_, total);
  bytes_ += total;
}

void PcapngWriter::close() { if (out_.is_open()) out_.close(); }

// AnyWriter::open picks the writer.
bool AnyWriter::open(const std::string& path, std::string& err) {
  ng_ = wantsPcapng(path);
  return ng_ ? pcapng_.open(path, err) : pcap_.open(path, err);
}

}  // namespace aperture
