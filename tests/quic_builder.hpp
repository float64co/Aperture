// (C) Float64 2016 MIT license
#pragma once
// Builds protected QUIC v1 Initial packets for tests.
#include "crypto/crypto.hpp"

namespace qb {
namespace crypto = ::aperture::crypto;
using crypto::Bytes;

inline void putVarint2(Bytes& v, unsigned x) { v.push_back(static_cast<std::uint8_t>(0x40 | (x >> 8))); v.push_back(static_cast<std::uint8_t>(x)); }

// Builds a protected QUIC v1 Initial the way a client would (RFC 9001 section 5).
inline Bytes quicInitial(const Bytes& dcid, unsigned pn, std::size_t cryptoOffset, const Bytes& cryptoData, std::size_t padTo = 1200) {
  Bytes initial = crypto::hkdfExtract(crypto::Hash::Sha256, crypto::fromHex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"), dcid);
  Bytes client = crypto::hkdfExpandLabel(crypto::Hash::Sha256, initial, "client in", {}, 32);
  Bytes key = crypto::hkdfExpandLabel(crypto::Hash::Sha256, client, "quic key", {}, 16);
  Bytes iv = crypto::hkdfExpandLabel(crypto::Hash::Sha256, client, "quic iv", {}, 12);
  Bytes hp = crypto::hkdfExpandLabel(crypto::Hash::Sha256, client, "quic hp", {}, 16);

  Bytes frames = {0x06};                       // CRYPTO
  frames.push_back(static_cast<std::uint8_t>(0x40 | (cryptoOffset >> 8))); frames.push_back(static_cast<std::uint8_t>(cryptoOffset));
  putVarint2(frames, static_cast<unsigned>(cryptoData.size()));
  frames.insert(frames.end(), cryptoData.begin(), cryptoData.end());
  while (frames.size() + 20 < padTo) frames.push_back(0);  // PADDING

  const std::size_t pnLen = 2;
  Bytes header = {static_cast<std::uint8_t>(0xc0 | (pnLen - 1)), 0, 0, 0, 1, static_cast<std::uint8_t>(dcid.size())};
  header.insert(header.end(), dcid.begin(), dcid.end());
  header.push_back(4); header.insert(header.end(), {0xaa, 0xbb, 0xcc, 0xdd});  // SCID
  header.push_back(0);                                                          // token length
  putVarint2(header, static_cast<unsigned>(pnLen + frames.size() + 16));
  const std::size_t pnOff = header.size();
  header.push_back(static_cast<std::uint8_t>(pn >> 8)); header.push_back(static_cast<std::uint8_t>(pn));

  std::uint8_t nonce[12];
  std::copy(iv.begin(), iv.end(), nonce);
  nonce[11] ^= static_cast<std::uint8_t>(pn); nonce[10] ^= static_cast<std::uint8_t>(pn >> 8);
  Bytes ct = crypto::aesGcmSeal(key, nonce, header, frames);
  Bytes pkt = header;
  pkt.insert(pkt.end(), ct.begin(), ct.end());

  std::uint8_t mask[16];
  crypto::Aes(hp.data(), 16).encryptBlock(&pkt[pnOff + 4], mask);
  pkt[0] ^= mask[0] & 0x0f;
  for (std::size_t i = 0; i < pnLen; ++i) pkt[pnOff + i] ^= mask[1 + i];
  return pkt;
}

}  // namespace qb
