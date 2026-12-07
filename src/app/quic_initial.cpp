// (C) Float64 2016 MIT license

// Reading QUIC Initial packets: derive the keys from the connection id, remove
// header protection, decrypt, and reassemble the CRYPTO frames.

#include "app/quic_initial.hpp"

#include <cstring>

#include "crypto/crypto.hpp"
#include "parse/analyze.hpp"
#include "parse/format.hpp"

namespace aperture {
namespace {

using crypto::Bytes;
using u8 = std::uint8_t;

// varint reads QUIC's variable-length integer: the top two bits give the size.
bool varint(const u8* d, std::size_t n, std::size_t& pos, std::uint64_t& v) {
  if (pos >= n) return false;
  unsigned len = 1u << (d[pos] >> 6);
  if (pos + len > n) return false;
  v = d[pos] & 0x3f;
  for (unsigned i = 1; i < len; ++i) v = (v << 8) | d[pos + i];
  pos += len;
  return true;
}

}  // namespace

// QuicInitialTracker::feed processes one datagram from a client.
QuicInitialTracker::Result QuicInitialTracker::feed(const u8* d, std::size_t n, QuicHello& hello) {
  if (n < 7 || !(d[0] & 0x80) || !(d[0] & 0x40)) return Result::NotInitial;
  const std::uint32_t version = fmt::be32(d + 1);
  const bool v2 = version == 0x6b3343cf;
  const bool draft29 = version == 0xff00001d;
  if (version != 1 && !v2 && !draft29) return Result::NotInitial;
  if (((d[0] >> 4) & 3) != (v2 ? 1 : 0)) return Result::NotInitial;  // not an Initial packet

  std::size_t pos = 5;
  const std::size_t dcl = d[pos++];
  if (dcl > 20 || pos + dcl >= n) return Result::NotInitial;
  Bytes dcid(d + pos, d + pos + dcl);
  pos += dcl;
  const std::size_t scl = d[pos++];
  if (scl > 20 || pos + scl >= n) return Result::NotInitial;
  pos += scl;
  std::uint64_t tokenLen, length;
  if (!varint(d, n, pos, tokenLen) || tokenLen > n - pos) return Result::NotInitial;
  pos += static_cast<std::size_t>(tokenLen);
  if (!varint(d, n, pos, length) || length > n - pos || length < 20) return Result::NotInitial;
  const std::size_t pnOff = pos, end = pos + static_cast<std::size_t>(length);
  if (pnOff + 4 + 16 > n) return Result::NotInitial;

  static const Bytes salt1 = crypto::fromHex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a");
  static const Bytes saltV2 = crypto::fromHex("0dede3def700a6db819381be6e269dcbf9bd2ed9");
  static const Bytes salt29 = crypto::fromHex("afbfec289993d24c9e9786f19c6111e04390a899");
  const crypto::Hash h = crypto::Hash::Sha256;
  Bytes initial = crypto::hkdfExtract(h, v2 ? saltV2 : draft29 ? salt29 : salt1, dcid);
  Bytes client = crypto::hkdfExpandLabel(h, initial, "client in", {}, 32);
  const std::string pre = v2 ? "quicv2 " : "quic ";
  Bytes key = crypto::hkdfExpandLabel(h, client, pre + "key", {}, 16);
  Bytes iv = crypto::hkdfExpandLabel(h, client, pre + "iv", {}, 12);
  Bytes hp = crypto::hkdfExpandLabel(h, client, pre + "hp", {}, 16);

  // Remove header protection: the sample starts 4 bytes after the (unknown-length) packet number.
  u8 mask[16];
  crypto::Aes(hp.data(), 16).encryptBlock(d + pnOff + 4, mask);
  const u8 first = static_cast<u8>(d[0] ^ (mask[0] & 0x0f));
  const std::size_t pnLen = (first & 3u) + 1;
  if (pnOff + pnLen > end) return Result::Undecryptable;
  Bytes header(d, d + pnOff + pnLen);
  header[0] = first;
  std::uint64_t pn = 0;
  for (std::size_t i = 0; i < pnLen; ++i) {
    header[pnOff + i] = static_cast<u8>(d[pnOff + i] ^ mask[1 + i]);
    pn = (pn << 8) | header[pnOff + i];
  }
  u8 nonce[12];
  std::memcpy(nonce, iv.data(), 12);
  for (int i = 0; i < 8; ++i) nonce[11 - i] ^= static_cast<u8>(pn >> (8 * i));
  Bytes plain;
  if (!crypto::aesGcmOpen(key, nonce, header, d + pnOff + pnLen, end - pnOff - pnLen, plain)) return Result::Undecryptable;

  // Frames: collect CRYPTO data (the TLS handshake).
  std::string dkey = crypto::toHex(dcid);
  Conn& conn = conns_[dkey];
  std::size_t p = 0;
  while (p < plain.size()) {
    std::uint64_t type;
    if (!varint(plain.data(), plain.size(), p, type)) break;
    if (type == 0x00 || type == 0x01) continue;  // PADDING, PING
    if (type == 0x02 || type == 0x03) {          // ACK
      std::uint64_t largest, delay, ranges, first_;
      if (!varint(plain.data(), plain.size(), p, largest) || !varint(plain.data(), plain.size(), p, delay) ||
          !varint(plain.data(), plain.size(), p, ranges) || !varint(plain.data(), plain.size(), p, first_) || ranges > 64) break;
      bool bad = false;
      for (std::uint64_t i = 0; i < ranges && !bad; ++i) { std::uint64_t g, l; bad = !varint(plain.data(), plain.size(), p, g) || !varint(plain.data(), plain.size(), p, l); }
      if (type == 0x03) for (int i = 0; i < 3 && !bad; ++i) { std::uint64_t e; bad = !varint(plain.data(), plain.size(), p, e); }
      if (bad) break;
      continue;
    }
    if (type == 0x06) {  // CRYPTO
      std::uint64_t off, len;
      if (!varint(plain.data(), plain.size(), p, off) || !varint(plain.data(), plain.size(), p, len) || len > plain.size() - p || off > (1u << 20)) break;
      // A ClientHello is a few kilobytes: stop collecting well past that, and once it has been read.
      if (!conn.done && conn.bytes + len <= (64u << 10) &&
          conn.frags.emplace(static_cast<std::size_t>(off), std::string(reinterpret_cast<const char*>(plain.data()) + p, static_cast<std::size_t>(len))).second)
        conn.bytes += static_cast<std::size_t>(len);
      p += static_cast<std::size_t>(len);
      continue;
    }
    break;  // anything else is not expected in an Initial
  }

  if (conn.done) return Result::AlreadyDone;
  // Contiguous prefix of the CRYPTO stream.
  std::string stream;
  for (auto& kv : conn.frags) {
    if (kv.first > stream.size()) break;
    if (kv.first + kv.second.size() > stream.size()) stream.append(kv.second, stream.size() - kv.first, std::string::npos);
  }
  if (stream.size() < 4 || static_cast<u8>(stream[0]) != 1) return Result::Fragment;
  std::size_t hl = (std::size_t(static_cast<u8>(stream[1])) << 16) | (std::size_t(static_cast<u8>(stream[2])) << 8) | static_cast<u8>(stream[3]);
  if (stream.size() < 4 + hl) return Result::Fragment;

  PacketInfo tmp;
  analyzeTlsHandshake(reinterpret_cast<const u8*>(stream.data()), 4 + hl, tmp);
  hello.sni = tmp.sni;
  hello.notes = tmp.notes;
  conn.done = true;
  conn.frags.clear();
  return Result::HelloComplete;
}

}  // namespace aperture
