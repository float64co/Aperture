// (C) Float64 2016 MIT license

// Hashes, key derivation and the two AEAD ciphers, written to the published
// standards: FIPS 180-4 (SHA-2), FIPS 197 (AES), SP 800-38D (GCM), RFC 5869
// (HKDF) and RFC 8439 (ChaCha20-Poly1305).
//
// See crypto.hpp: this is for reading captured traffic only. Table lookups and
// branches depend on secret data.

#include "crypto/crypto.hpp"

#include <algorithm>
#include <cstring>

#include "crypto/sha_constants.hpp"

namespace aperture {
namespace crypto {
namespace {

using u8 = std::uint8_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;

// Bit rotations.
inline u32 ror32(u32 x, int n) { return (x >> n) | (x << (32 - n)); }
inline u64 ror64(u64 x, int n) { return (x >> n) | (x << (64 - n)); }
inline u32 rol32(u32 x, int n) { return (x << n) | (x >> (32 - n)); }

// ---- SHA-256 -----------------------------------------------------------------

// Sha256 is an incremental hash: update() any number of times, finish() once.
struct Sha256 {
  u32 h[8];
  u8 buf[64];
  std::size_t len = 0, fill = 0;
  Sha256() { std::memcpy(h, consts::H256, sizeof h); }
  void block(const u8* p) {
    u32 w[64];
    for (int i = 0; i < 16; ++i) w[i] = (u32(p[4 * i]) << 24) | (u32(p[4 * i + 1]) << 16) | (u32(p[4 * i + 2]) << 8) | p[4 * i + 3];
    for (int i = 16; i < 64; ++i) {
      u32 s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
      u32 s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    u32 a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; ++i) {
      u32 S1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
      u32 ch = (e & f) ^ (~e & g);
      u32 t1 = hh + S1 + ch + consts::K256[i] + w[i];
      u32 S0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
      u32 maj = (a & b) ^ (a & c) ^ (b & c);
      u32 t2 = S0 + maj;
      hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  }
  void update(const u8* d, std::size_t n) {
    len += n;
    while (n) {
      std::size_t k = std::min<std::size_t>(n, 64 - fill);
      std::memcpy(buf + fill, d, k);
      fill += k; d += k; n -= k;
      if (fill == 64) { block(buf); fill = 0; }
    }
  }
  Bytes finish() {
    u64 bits = static_cast<u64>(len) * 8;
    u8 pad = 0x80;
    update(&pad, 1);
    u8 z = 0;
    while (fill != 56) update(&z, 1);
    u8 lb[8];
    for (int i = 0; i < 8; ++i) lb[i] = static_cast<u8>(bits >> (56 - 8 * i));
    update(lb, 8);
    Bytes out(32);
    for (int i = 0; i < 8; ++i) for (int j = 0; j < 4; ++j) out[4 * i + j] = static_cast<u8>(h[i] >> (24 - 8 * j));
    return out;
  }
};

// ---- SHA-384 / SHA-512 --------------------------------------------------------------

// Sha512 also produces SHA-384, which differs in initial state and length.
struct Sha512 {
  u64 h[8];
  u8 buf[128];
  std::size_t len = 0, fill = 0;
  explicit Sha512(bool is384) { std::memcpy(h, is384 ? consts::H384 : consts::H512, sizeof h); }
  void block(const u8* p) {
    u64 w[80];
    for (int i = 0; i < 16; ++i) {
      w[i] = 0;
      for (int j = 0; j < 8; ++j) w[i] = (w[i] << 8) | p[8 * i + j];
    }
    for (int i = 16; i < 80; ++i) {
      u64 s0 = ror64(w[i - 15], 1) ^ ror64(w[i - 15], 8) ^ (w[i - 15] >> 7);
      u64 s1 = ror64(w[i - 2], 19) ^ ror64(w[i - 2], 61) ^ (w[i - 2] >> 6);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    u64 a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 80; ++i) {
      u64 S1 = ror64(e, 14) ^ ror64(e, 18) ^ ror64(e, 41);
      u64 ch = (e & f) ^ (~e & g);
      u64 t1 = hh + S1 + ch + consts::K512[i] + w[i];
      u64 S0 = ror64(a, 28) ^ ror64(a, 34) ^ ror64(a, 39);
      u64 maj = (a & b) ^ (a & c) ^ (b & c);
      u64 t2 = S0 + maj;
      hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  }
  void update(const u8* d, std::size_t n) {
    len += n;
    while (n) {
      std::size_t k = std::min<std::size_t>(n, 128 - fill);
      std::memcpy(buf + fill, d, k);
      fill += k; d += k; n -= k;
      if (fill == 128) { block(buf); fill = 0; }
    }
  }
  Bytes finish(std::size_t outLen) {
    u64 bits = static_cast<u64>(len) * 8;
    u8 pad = 0x80;
    update(&pad, 1);
    u8 z = 0;
    while (fill != 112) update(&z, 1);
    u8 lb[16] = {0};
    for (int i = 0; i < 8; ++i) lb[8 + i] = static_cast<u8>(bits >> (56 - 8 * i));
    update(lb, 16);
    Bytes out(64);
    for (int i = 0; i < 8; ++i) for (int j = 0; j < 8; ++j) out[8 * i + j] = static_cast<u8>(h[i] >> (56 - 8 * j));
    out.resize(outLen);
    return out;
  }
};

// digest hashes a whole buffer with the chosen function.
Bytes digest(Hash h, const u8* d, std::size_t n) {
  if (h == Hash::Sha256) { Sha256 s; s.update(d, n); return s.finish(); }
  Sha512 s(true);
  s.update(d, n);
  return s.finish(48);
}

// blockSize is needed by HMAC.
std::size_t blockSize(Hash h) { return h == Hash::Sha256 ? 64 : 128; }

}  // namespace

Bytes sha256(const u8* d, std::size_t n) { return digest(Hash::Sha256, d, n); }
Bytes sha384(const u8* d, std::size_t n) { return digest(Hash::Sha384, d, n); }

// hmac is RFC 2104.
Bytes hmac(Hash h, const Bytes& key, const u8* d, std::size_t n) {
  const std::size_t bs = blockSize(h);
  Bytes k = key;
  if (k.size() > bs) k = digest(h, k.data(), k.size());
  k.resize(bs, 0);
  Bytes ipad(bs), opad(bs);
  for (std::size_t i = 0; i < bs; ++i) { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }
  Bytes inner = ipad;
  inner.insert(inner.end(), d, d + n);
  Bytes ih = digest(h, inner.data(), inner.size());
  Bytes outer = opad;
  outer.insert(outer.end(), ih.begin(), ih.end());
  return digest(h, outer.data(), outer.size());
}

// HKDF turns shared secrets into keys; the TLS variants follow.
Bytes hkdfExtract(Hash h, const Bytes& salt, const Bytes& ikm) {
  Bytes s = salt.empty() ? Bytes(hashLen(h), 0) : salt;
  return hmac(h, s, ikm.data(), ikm.size());
}

Bytes hkdfExpand(Hash h, const Bytes& prk, const Bytes& info, std::size_t len) {
  Bytes out, t;
  for (u8 i = 1; out.size() < len; ++i) {
    Bytes in = t;
    in.insert(in.end(), info.begin(), info.end());
    in.push_back(i);
    t = hmac(h, prk, in.data(), in.size());
    out.insert(out.end(), t.begin(), t.end());
  }
  out.resize(len);
  return out;
}

Bytes hkdfExpandLabel(Hash h, const Bytes& secret, const std::string& label, const Bytes& context, std::size_t len) {
  const std::string full = "tls13 " + label;
  Bytes info = {static_cast<u8>(len >> 8), static_cast<u8>(len), static_cast<u8>(full.size())};
  info.insert(info.end(), full.begin(), full.end());
  info.push_back(static_cast<u8>(context.size()));
  info.insert(info.end(), context.begin(), context.end());
  return hkdfExpand(h, secret, info, len);
}

Bytes tls12Prf(Hash h, const Bytes& secret, const std::string& label, const Bytes& seed, std::size_t len) {
  Bytes ls(label.begin(), label.end());
  ls.insert(ls.end(), seed.begin(), seed.end());
  Bytes out, a = ls;
  while (out.size() < len) {
    a = hmac(h, secret, a.data(), a.size());
    Bytes in = a;
    in.insert(in.end(), ls.begin(), ls.end());
    Bytes p = hmac(h, secret, in.data(), in.size());
    out.insert(out.end(), p.begin(), p.end());
  }
  out.resize(len);
  return out;
}

// ---- AES ---------------------------------------------------------------------------

namespace {

// AesTables holds the S-box, computed at first use.
struct AesTables {
  u8 sbox[256];
  AesTables() {
    // S-box from the multiplicative inverse in GF(2^8) plus the affine transform: no constants to mistype.
    u8 p = 1, q = 1;
    do {
      p = static_cast<u8>(p ^ (p << 1) ^ ((p & 0x80) ? 0x1b : 0));  // p *= 3
      q ^= static_cast<u8>(q << 1); q ^= static_cast<u8>(q << 2); q ^= static_cast<u8>(q << 4);  // q /= 3
      if (q & 0x80) q ^= 0x09;
      u8 x = static_cast<u8>(q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4)));
      sbox[p] = static_cast<u8>(x ^ 0x63);
    } while (p != 1);
    sbox[0] = 0x63;
  }
};
const AesTables& tables() { static AesTables t; return t; }

// xtime multiplies by two in AES's finite field.
inline u8 xtime(u8 x) { return static_cast<u8>((x << 1) ^ ((x & 0x80) ? 0x1b : 0)); }

}  // namespace

// Aes::Aes expands the key into round keys.
Aes::Aes(const u8* key, std::size_t keyLen) {
  const auto& S = tables().sbox;
  const int nk = static_cast<int>(keyLen / 4);
  rounds_ = nk + 6;
  const int words = 4 * (rounds_ + 1);
  std::vector<u8> w(static_cast<std::size_t>(words) * 4);
  std::memcpy(w.data(), key, keyLen);
  u8 rcon = 1;
  for (int i = nk; i < words; ++i) {
    u8 t[4];
    std::memcpy(t, &w[static_cast<std::size_t>(i - 1) * 4], 4);
    if (i % nk == 0) {
      u8 tmp = t[0];
      t[0] = static_cast<u8>(S[t[1]] ^ rcon); t[1] = S[t[2]]; t[2] = S[t[3]]; t[3] = S[tmp];
      rcon = xtime(rcon);
    } else if (nk > 6 && i % nk == 4) {
      for (auto& b : t) b = S[b];
    }
    for (int j = 0; j < 4; ++j) w[static_cast<std::size_t>(i) * 4 + j] = static_cast<u8>(w[static_cast<std::size_t>(i - nk) * 4 + j] ^ t[j]);
  }
  for (int r = 0; r <= rounds_; ++r) std::memcpy(rk_[r], &w[static_cast<std::size_t>(r) * 16], 16);
}

// Aes::encryptBlock is the only direction needed: GCM decrypts by encrypting
// counter blocks.
void Aes::encryptBlock(const u8 in[16], u8 out[16]) const {
  const auto& S = tables().sbox;
  u8 s[16];
  for (int i = 0; i < 16; ++i) s[i] = static_cast<u8>(in[i] ^ rk_[0][i]);
  for (int r = 1; r <= rounds_; ++r) {
    u8 t[16];
    for (int i = 0; i < 16; ++i) t[i] = S[s[i]];
    // ShiftRows (column-major state)
    u8 u[16] = {t[0], t[5], t[10], t[15], t[4], t[9], t[14], t[3], t[8], t[13], t[2], t[7], t[12], t[1], t[6], t[11]};
    if (r != rounds_) {
      for (int c = 0; c < 4; ++c) {
        u8 a0 = u[4 * c], a1 = u[4 * c + 1], a2 = u[4 * c + 2], a3 = u[4 * c + 3];
        u8 all = static_cast<u8>(a0 ^ a1 ^ a2 ^ a3);
        t[4 * c] = static_cast<u8>(a0 ^ all ^ xtime(static_cast<u8>(a0 ^ a1)));
        t[4 * c + 1] = static_cast<u8>(a1 ^ all ^ xtime(static_cast<u8>(a1 ^ a2)));
        t[4 * c + 2] = static_cast<u8>(a2 ^ all ^ xtime(static_cast<u8>(a2 ^ a3)));
        t[4 * c + 3] = static_cast<u8>(a3 ^ all ^ xtime(static_cast<u8>(a3 ^ a0)));
      }
      std::memcpy(u, t, 16);
    }
    for (int i = 0; i < 16; ++i) s[i] = static_cast<u8>(u[i] ^ rk_[r][i]);
  }
  std::memcpy(out, s, 16);
}

// ---- AES-GCM -------------------------------------------------------------------------

namespace {

// Block is a 128-bit element of GCM's field.
struct Block { u64 hi = 0, lo = 0; };

Block load(const u8* p) {
  Block b;
  for (int i = 0; i < 8; ++i) { b.hi = (b.hi << 8) | p[i]; b.lo = (b.lo << 8) | p[8 + i]; }
  return b;
}

// gmul multiplies two elements bit by bit.
// Multiplication in GF(2^128) with the GCM bit ordering (NIST SP 800-38D, algorithm 1).
Block gmul(Block x, Block y) {
  Block z, v = y;
  for (int i = 0; i < 128; ++i) {
    bool bit = i < 64 ? ((x.hi >> (63 - i)) & 1) : ((x.lo >> (127 - i)) & 1);
    if (bit) { z.hi ^= v.hi; z.lo ^= v.lo; }
    bool lsb = v.lo & 1;
    v.lo = (v.lo >> 1) | (v.hi << 63);
    v.hi >>= 1;
    if (lsb) v.hi ^= 0xe100000000000000ull;
  }
  return z;
}

// Ghash accumulates GCM's authentication hash.
struct Ghash {
  Block h, y;
  void absorb(const u8* d, std::size_t n) {
    for (std::size_t i = 0; i < n; i += 16) {
      u8 blk[16] = {0};
      std::memcpy(blk, d + i, std::min<std::size_t>(16, n - i));
      Block b = load(blk);
      y.hi ^= b.hi; y.lo ^= b.lo;
      y = gmul(y, h);
    }
  }
};

// ctr applies the counter-mode keystream.
void ctr(const Aes& aes, const u8 j0[16], const u8* in, std::size_t n, u8* out) {
  u8 cb[16];
  std::memcpy(cb, j0, 16);
  for (std::size_t i = 0; i < n; i += 16) {
    for (int k = 15; k >= 12; --k) if (++cb[k]) break;  // inc32
    u8 ks[16];
    aes.encryptBlock(cb, ks);
    std::size_t m = std::min<std::size_t>(16, n - i);
    for (std::size_t k = 0; k < m; ++k) out[i + k] = static_cast<u8>(in[i + k] ^ ks[k]);
  }
}

// gcmTag computes the authentication tag.
void gcmTag(const Aes& aes, const u8 j0[16], const Bytes& aad, const u8* ct, std::size_t n, u8 tag[16]) {
  u8 zero[16] = {0}, hk[16];
  aes.encryptBlock(zero, hk);
  Ghash g;
  g.h = load(hk);
  g.absorb(aad.data(), aad.size());
  g.absorb(ct, n);
  u8 lens[16];
  u64 a = static_cast<u64>(aad.size()) * 8, c = static_cast<u64>(n) * 8;
  for (int i = 0; i < 8; ++i) { lens[i] = static_cast<u8>(a >> (56 - 8 * i)); lens[8 + i] = static_cast<u8>(c >> (56 - 8 * i)); }
  g.absorb(lens, 16);
  u8 s[16];
  aes.encryptBlock(j0, s);
  for (int i = 0; i < 8; ++i) {
    tag[i] = static_cast<u8>(((g.y.hi >> (56 - 8 * i)) & 0xff) ^ s[i]);
    tag[8 + i] = static_cast<u8>(((g.y.lo >> (56 - 8 * i)) & 0xff) ^ s[8 + i]);
  }
}

}  // namespace

// aesGcmOpen verifies the tag before releasing any plaintext.
bool aesGcmOpen(const Bytes& key, const u8 nonce[12], const Bytes& aad, const u8* ct, std::size_t ctLen, Bytes& plain) {
  if (ctLen < 16 || (key.size() != 16 && key.size() != 32)) return false;
  const std::size_t n = ctLen - 16;
  Aes aes(key.data(), key.size());
  u8 j0[16];
  std::memcpy(j0, nonce, 12);
  j0[12] = j0[13] = j0[14] = 0; j0[15] = 1;
  u8 tag[16];
  gcmTag(aes, j0, aad, ct, n, tag);
  u8 diff = 0;
  for (int i = 0; i < 16; ++i) diff |= static_cast<u8>(tag[i] ^ ct[n + i]);
  if (diff) return false;
  plain.resize(n);
  ctr(aes, j0, ct, n, plain.data());
  return true;
}

Bytes aesGcmSeal(const Bytes& key, const u8 nonce[12], const Bytes& aad, const Bytes& plain) {
  Aes aes(key.data(), key.size());
  u8 j0[16];
  std::memcpy(j0, nonce, 12);
  j0[12] = j0[13] = j0[14] = 0; j0[15] = 1;
  Bytes out(plain.size() + 16);
  ctr(aes, j0, plain.data(), plain.size(), out.data());
  gcmTag(aes, j0, aad, out.data(), plain.size(), out.data() + plain.size());
  return out;
}

// ---- ChaCha20-Poly1305 (RFC 8439) --------------------------------------------------------

namespace {

// chachaBlock produces 64 bytes of keystream.
void chachaBlock(const u8 key[32], u32 counter, const u8 nonce[12], u8 out[64]) {
  static const u8 sigma[16] = {'e', 'x', 'p', 'a', 'n', 'd', ' ', '3', '2', '-', 'b', 'y', 't', 'e', ' ', 'k'};
  u32 st[16];
  auto le = [](const u8* p) { return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24); };
  for (int i = 0; i < 4; ++i) st[i] = le(sigma + 4 * i);
  for (int i = 0; i < 8; ++i) st[4 + i] = le(key + 4 * i);
  st[12] = counter;
  for (int i = 0; i < 3; ++i) st[13 + i] = le(nonce + 4 * i);
  u32 x[16];
  std::memcpy(x, st, sizeof x);
  auto qr = [&](int a, int b, int c, int d) {
    x[a] += x[b]; x[d] ^= x[a]; x[d] = rol32(x[d], 16);
    x[c] += x[d]; x[b] ^= x[c]; x[b] = rol32(x[b], 12);
    x[a] += x[b]; x[d] ^= x[a]; x[d] = rol32(x[d], 8);
    x[c] += x[d]; x[b] ^= x[c]; x[b] = rol32(x[b], 7);
  };
  for (int i = 0; i < 10; ++i) {
    qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
    qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
  }
  for (int i = 0; i < 16; ++i) {
    u32 v = x[i] + st[i];
    out[4 * i] = static_cast<u8>(v); out[4 * i + 1] = static_cast<u8>(v >> 8);
    out[4 * i + 2] = static_cast<u8>(v >> 16); out[4 * i + 3] = static_cast<u8>(v >> 24);
  }
}

// chachaXor encrypts or decrypts, which are the same operation.
void chachaXor(const u8 key[32], u32 counter, const u8 nonce[12], const u8* in, std::size_t n, u8* out) {
  for (std::size_t i = 0; i < n; i += 64, ++counter) {
    u8 ks[64];
    chachaBlock(key, counter, nonce, ks);
    std::size_t m = std::min<std::size_t>(64, n - i);
    for (std::size_t k = 0; k < m; ++k) out[i + k] = static_cast<u8>(in[i + k] ^ ks[k]);
  }
}

// Poly1305 is the one-time authenticator, using 26-bit limbs so products fit in
// 64 bits.
// Poly1305 with 26-bit limbs (after poly1305-donna-32).
struct Poly1305 {
  u32 r[5], h[5] = {0, 0, 0, 0, 0}, pad[4];
  u8 buf[16];
  std::size_t fill = 0;
  explicit Poly1305(const u8 key[32]) {
    auto le = [](const u8* p) { return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24); };
    r[0] = le(key + 0) & 0x3ffffff;
    r[1] = (le(key + 3) >> 2) & 0x3ffff03;
    r[2] = (le(key + 6) >> 4) & 0x3ffc0ff;
    r[3] = (le(key + 9) >> 6) & 0x3f03fff;
    r[4] = (le(key + 12) >> 8) & 0x00fffff;
    for (int i = 0; i < 4; ++i) pad[i] = le(key + 16 + 4 * i);
  }
  void block(const u8* m, u32 hibit) {
    auto le = [](const u8* p) { return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24); };
    const u32 r0 = r[0], r1 = r[1], r2 = r[2], r3 = r[3], r4 = r[4];
    const u32 s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    h[0] += le(m) & 0x3ffffff;
    h[1] += (le(m + 3) >> 2) & 0x3ffffff;
    h[2] += (le(m + 6) >> 4) & 0x3ffffff;
    h[3] += (le(m + 9) >> 6) & 0x3ffffff;
    h[4] += (le(m + 12) >> 8) | hibit;
    u64 d0 = u64(h[0]) * r0 + u64(h[1]) * s4 + u64(h[2]) * s3 + u64(h[3]) * s2 + u64(h[4]) * s1;
    u64 d1 = u64(h[0]) * r1 + u64(h[1]) * r0 + u64(h[2]) * s4 + u64(h[3]) * s3 + u64(h[4]) * s2;
    u64 d2 = u64(h[0]) * r2 + u64(h[1]) * r1 + u64(h[2]) * r0 + u64(h[3]) * s4 + u64(h[4]) * s3;
    u64 d3 = u64(h[0]) * r3 + u64(h[1]) * r2 + u64(h[2]) * r1 + u64(h[3]) * r0 + u64(h[4]) * s4;
    u64 d4 = u64(h[0]) * r4 + u64(h[1]) * r3 + u64(h[2]) * r2 + u64(h[3]) * r1 + u64(h[4]) * r0;
    u32 c = static_cast<u32>(d0 >> 26); h[0] = static_cast<u32>(d0) & 0x3ffffff;
    d1 += c; c = static_cast<u32>(d1 >> 26); h[1] = static_cast<u32>(d1) & 0x3ffffff;
    d2 += c; c = static_cast<u32>(d2 >> 26); h[2] = static_cast<u32>(d2) & 0x3ffffff;
    d3 += c; c = static_cast<u32>(d3 >> 26); h[3] = static_cast<u32>(d3) & 0x3ffffff;
    d4 += c; c = static_cast<u32>(d4 >> 26); h[4] = static_cast<u32>(d4) & 0x3ffffff;
    h[0] += c * 5; c = h[0] >> 26; h[0] &= 0x3ffffff;
    h[1] += c;
  }
  void update(const u8* d, std::size_t n) {
    while (n) {
      std::size_t k = std::min<std::size_t>(n, 16 - fill);
      std::memcpy(buf + fill, d, k);
      fill += k; d += k; n -= k;
      if (fill == 16) { block(buf, 1u << 24); fill = 0; }
    }
  }
  void finish(u8 tag[16]) {
    if (fill) {
      buf[fill] = 1;
      for (std::size_t i = fill + 1; i < 16; ++i) buf[i] = 0;
      block(buf, 0);
    }
    u32 c = h[1] >> 26; h[1] &= 0x3ffffff;
    h[2] += c; c = h[2] >> 26; h[2] &= 0x3ffffff;
    h[3] += c; c = h[3] >> 26; h[3] &= 0x3ffffff;
    h[4] += c; c = h[4] >> 26; h[4] &= 0x3ffffff;
    h[0] += c * 5; c = h[0] >> 26; h[0] &= 0x3ffffff;
    h[1] += c;
    u32 g0 = h[0] + 5; c = g0 >> 26; g0 &= 0x3ffffff;
    u32 g1 = h[1] + c; c = g1 >> 26; g1 &= 0x3ffffff;
    u32 g2 = h[2] + c; c = g2 >> 26; g2 &= 0x3ffffff;
    u32 g3 = h[3] + c; c = g3 >> 26; g3 &= 0x3ffffff;
    u32 g4 = h[4] + c - (1u << 26);
    u32 mask = (g4 >> 31) - 1;  // all ones if h >= p
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h[0] = (h[0] & mask) | g0; h[1] = (h[1] & mask) | g1; h[2] = (h[2] & mask) | g2;
    h[3] = (h[3] & mask) | g3; h[4] = (h[4] & mask) | g4;
    u32 t0 = (h[0] | (h[1] << 26));
    u32 t1 = ((h[1] >> 6) | (h[2] << 20));
    u32 t2 = ((h[2] >> 12) | (h[3] << 14));
    u32 t3 = ((h[3] >> 18) | (h[4] << 8));
    u64 f = u64(t0) + pad[0]; t0 = static_cast<u32>(f);
    f = u64(t1) + pad[1] + (f >> 32); t1 = static_cast<u32>(f);
    f = u64(t2) + pad[2] + (f >> 32); t2 = static_cast<u32>(f);
    f = u64(t3) + pad[3] + (f >> 32); t3 = static_cast<u32>(f);
    const u32 t[4] = {t0, t1, t2, t3};
    for (int i = 0; i < 4; ++i) for (int j = 0; j < 4; ++j) tag[4 * i + j] = static_cast<u8>(t[i] >> (8 * j));
  }
};

// chachaTag lays out the AEAD's authenticated data as RFC 8439 requires.
void chachaTag(const u8 key[32], const u8 nonce[12], const Bytes& aad, const u8* ct, std::size_t n, u8 tag[16]) {
  u8 block0[64];
  chachaBlock(key, 0, nonce, block0);
  Poly1305 p(block0);
  const u8 zeros[16] = {0};
  p.update(aad.data(), aad.size());
  p.update(zeros, (16 - aad.size() % 16) % 16);
  p.update(ct, n);
  p.update(zeros, (16 - n % 16) % 16);
  u8 lens[16];
  u64 a = aad.size(), c = n;
  for (int i = 0; i < 8; ++i) { lens[i] = static_cast<u8>(a >> (8 * i)); lens[8 + i] = static_cast<u8>(c >> (8 * i)); }
  p.update(lens, 16);
  p.finish(tag);
}

}  // namespace

bool chachaPolyOpen(const Bytes& key, const u8 nonce[12], const Bytes& aad, const u8* ct, std::size_t ctLen, Bytes& plain) {
  if (ctLen < 16 || key.size() != 32) return false;
  const std::size_t n = ctLen - 16;
  u8 tag[16];
  chachaTag(key.data(), nonce, aad, ct, n, tag);
  u8 diff = 0;
  for (int i = 0; i < 16; ++i) diff |= static_cast<u8>(tag[i] ^ ct[n + i]);
  if (diff) return false;
  plain.resize(n);
  chachaXor(key.data(), 1, nonce, ct, n, plain.data());
  return true;
}

Bytes chachaPolySeal(const Bytes& key, const u8 nonce[12], const Bytes& aad, const Bytes& plain) {
  Bytes out(plain.size() + 16);
  chachaXor(key.data(), 1, nonce, plain.data(), plain.size(), out.data());
  chachaTag(key.data(), nonce, aad, out.data(), plain.size(), out.data() + plain.size());
  return out;
}

// fromHex returns an empty result for anything that is not valid hex.
Bytes fromHex(const std::string& hex) {
  Bytes out;
  auto val = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; };
  int hi = -1;
  for (char c : hex) {
    int v = val(c);
    if (v < 0) continue;
    if (hi < 0) hi = v;
    else { out.push_back(static_cast<u8>(hi * 16 + v)); hi = -1; }
  }
  return out;
}

std::string toHex(const u8* d, std::size_t n) {
  static const char* x = "0123456789abcdef";
  std::string s;
  for (std::size_t i = 0; i < n; ++i) { s += x[d[i] >> 4]; s += x[d[i] & 15]; }
  return s;
}

}  // namespace crypto
}  // namespace aperture
