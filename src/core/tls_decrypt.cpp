// (C) Float64 2016 MIT license

// Passive TLS decryption.
//
// Nothing here breaks TLS: without the secrets from the key log, a connection
// stays unreadable. With them the steps are:
//
//  1. find the ClientHello and ServerHello (client random, version, suite);
//  2. look up the secrets for that client random;
//  3. derive keys, by HKDF for TLS 1.3 or the PRF key block for TLS 1.2;
//  4. open each record with the AEAD, tracking the record sequence number.

#include "core/tls_decrypt.hpp"

#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>

#include "core/stream.hpp"
#include "parse/analyze.hpp"
#include "parse/format.hpp"

namespace aperture {
namespace {

using crypto::Bytes;
using u8 = std::uint8_t;
using fmt::be16;

// ---- key log -----------------------------------------------------------------------------

// lowerHex normalises hex text used as a map key.
std::string lowerHex(std::string s) {
  for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

// ---- suites ------------------------------------------------------------------------------

enum class Aead { Gcm128, Gcm256, Chacha };

// Suite describes one supported cipher suite.
struct Suite {
  unsigned id;
  const char* name;
  Aead aead;
  crypto::Hash hash;
  bool tls13;
};

const Suite kSuites[] = {
    {0x1301, "TLS_AES_128_GCM_SHA256", Aead::Gcm128, crypto::Hash::Sha256, true},
    {0x1302, "TLS_AES_256_GCM_SHA384", Aead::Gcm256, crypto::Hash::Sha384, true},
    {0x1303, "TLS_CHACHA20_POLY1305_SHA256", Aead::Chacha, crypto::Hash::Sha256, true},
    {0xc02b, "ECDHE-ECDSA-AES128-GCM-SHA256", Aead::Gcm128, crypto::Hash::Sha256, false},
    {0xc02c, "ECDHE-ECDSA-AES256-GCM-SHA384", Aead::Gcm256, crypto::Hash::Sha384, false},
    {0xc02f, "ECDHE-RSA-AES128-GCM-SHA256", Aead::Gcm128, crypto::Hash::Sha256, false},
    {0xc030, "ECDHE-RSA-AES256-GCM-SHA384", Aead::Gcm256, crypto::Hash::Sha384, false},
    {0x009c, "RSA-AES128-GCM-SHA256", Aead::Gcm128, crypto::Hash::Sha256, false},
    {0x009d, "RSA-AES256-GCM-SHA384", Aead::Gcm256, crypto::Hash::Sha384, false},
    {0x009e, "DHE-RSA-AES128-GCM-SHA256", Aead::Gcm128, crypto::Hash::Sha256, false},
    {0x009f, "DHE-RSA-AES256-GCM-SHA384", Aead::Gcm256, crypto::Hash::Sha384, false},
    {0xcca8, "ECDHE-RSA-CHACHA20-POLY1305", Aead::Chacha, crypto::Hash::Sha256, false},
    {0xcca9, "ECDHE-ECDSA-CHACHA20-POLY1305", Aead::Chacha, crypto::Hash::Sha256, false},
    {0xccaa, "DHE-RSA-CHACHA20-POLY1305", Aead::Chacha, crypto::Hash::Sha256, false},
};

// findSuite looks up a suite id for the protocol version in use.
const Suite* findSuite(unsigned id, bool tls13) {
  for (auto& s : kSuites) if (s.id == id && s.tls13 == tls13) return &s;
  return nullptr;
}

// keyLen is the AEAD key size in bytes.
std::size_t keyLen(Aead a) { return a == Aead::Gcm128 ? 16 : 32; }

// open authenticates and decrypts with whichever AEAD the suite uses.
bool open(Aead a, const Bytes& key, const u8 nonce[12], const Bytes& aad, const u8* ct, std::size_t n, Bytes& plain) {
  return a == Aead::Chacha ? crypto::chachaPolyOpen(key, nonce, aad, ct, n, plain) : crypto::aesGcmOpen(key, nonce, aad, ct, n, plain);
}

// ---- records ------------------------------------------------------------------------------

// Rec locates one TLS record inside a reassembled stream.
struct Rec {
  unsigned type, version;
  std::size_t off, bodyOff, len;
};

// Next complete record at/after pos; false at end, garbage, or an incomplete tail.
bool nextRecord(const DirData& d, std::size_t& pos, Rec& r) {
  const std::size_t limit = d.usable();
  if (pos + 5 > limit) return false;
  const u8* p = reinterpret_cast<const u8*>(d.data.data()) + pos;
  if (p[0] < 20 || p[0] > 23 || p[1] != 3) return false;
  std::size_t len = be16(p + 3);
  if (len > 16384 + 2048 || pos + 5 + len > limit) return false;
  r.type = p[0];
  r.version = be16(p + 1);
  r.off = pos;
  r.bodyOff = pos + 5;
  r.len = len;
  pos += 5 + len;
  return true;
}

// Hello is what is needed from a ClientHello or ServerHello.
struct Hello {
  bool ok = false;
  std::string random;  // 32 bytes
  unsigned cipher = 0, version = 0;
  bool hrr = false;
};

// Parses the first ClientHello / ServerHello found in the direction's handshake records.
Hello findHello(const DirData& d, unsigned wantType) {
  Hello h;
  std::size_t pos = 0;
  Rec r;
  while (nextRecord(d, pos, r)) {
    if (r.type != 22 || r.len < 4) continue;
    const u8* b = reinterpret_cast<const u8*>(d.data.data()) + r.bodyOff;
    if (b[0] != wantType) continue;
    std::size_t hl = (std::size_t(b[1]) << 16) | (std::size_t(b[2]) << 8) | b[3];
    if (4 + hl > r.len || hl < 2 + 32 + 1) continue;
    h.random.assign(reinterpret_cast<const char*>(b + 6), 32);
    h.version = be16(b + 4);
    if (wantType == 2) {
      static const u8 hrrRandom[32] = {0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
                                       0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};
      h.hrr = std::memcmp(b + 6, hrrRandom, 32) == 0;
      std::size_t o = 4 + 2 + 32;
      if (o >= 4 + hl) continue;
      std::size_t sid = b[o];
      o += 1 + sid;
      if (o + 3 > 4 + hl) continue;
      h.cipher = be16(b + o);
      o += 3;
      if (o + 2 <= 4 + hl) {
        std::size_t el = be16(b + o), end = std::min(4 + hl, o + 2 + el);
        o += 2;
        while (o + 4 <= end) {
          unsigned t = be16(b + o), l = be16(b + o + 2);
          if (o + 4 + l > end) break;
          if (t == 43 && l == 2) h.version = be16(b + o + 4);
          o += 4 + l;
        }
      }
      if (h.hrr) continue;  // HelloRetryRequest: the real ServerHello follows
    }
    h.ok = true;
    return h;
  }
  return h;
}

// xorSeq mixes the record number into the nonce (RFC 8446, section 5.3).
void xorSeq(u8 nonce[12], std::uint64_t seq) {
  for (int i = 0; i < 8; ++i) nonce[11 - i] ^= static_cast<u8>(seq >> (8 * i));
}

struct Dec13 { Bytes key, iv; };

// derive13 expands a TLS 1.3 traffic secret into a key and IV.
Dec13 derive13(const Suite& s, const Bytes& secret) {
  Dec13 d;
  d.key = crypto::hkdfExpandLabel(s.hash, secret, "key", {}, keyLen(s.aead));
  d.iv = crypto::hkdfExpandLabel(s.hash, secret, "iv", {}, 12);
  return d;
}

// noteHandshake describes a decrypted handshake message for its packet.
void noteHandshake(TlsDecrypted& out, std::uint64_t no, const std::string& plain, int role) {
  PacketInfo tmp;
  analyzeTlsHandshake(reinterpret_cast<const u8*>(plain.data()), plain.size(), tmp);
  auto& n = out.notes[no];
  n.push_back(std::string("Decrypted TLS handshake (") + (role == 0 ? "client" : "server") + " -> " + (role == 0 ? "server" : "client") + "):");
  for (auto& l : tmp.notes) n.push_back(l);
}

// addRecord files a plaintext record according to its type.
void addRecord(TlsDecrypted& out, int role, std::uint64_t no, unsigned type, std::string plain) {
  DecRecord r;
  r.role = role;
  r.packetNo = no;
  r.type = type;
  r.plain = std::move(plain);
  if (type == 23) {
    DirData& a = out.app[role];
    a.marks.emplace_back(a.data.size(), no);
    a.data += r.plain;
  } else if (type == 22) {
    noteHandshake(out, no, r.plain, role);
  } else if (type == 21 && r.plain.size() >= 2) {
    out.notes[no].push_back("Decrypted TLS alert: level " + std::to_string(static_cast<u8>(r.plain[0])) + ", description " + std::to_string(static_cast<u8>(r.plain[1])) +
                            (static_cast<u8>(r.plain[1]) == 0 ? " (close_notify)" : ""));
  }
  out.decrypted = true;
  out.records.push_back(std::move(r));
}

// decrypt13 decrypts one direction of TLS 1.3.
//
// The handshake and application phases use different keys, and the switch is not
// visible on the wire. So when the current key fails, the next one is tried with
// its sequence number reset.
void decrypt13(const DirData& d, int role, const Suite& s, const KeyLog::Secrets& k, TlsDecrypted& out) {
  std::vector<Dec13> phases;
  const Bytes& hs = role == 0 ? k.cHs : k.sHs;
  const Bytes& ap = role == 0 ? k.cAp : k.sAp;
  if (!hs.empty()) phases.push_back(derive13(s, hs));
  if (!ap.empty()) phases.push_back(derive13(s, ap));
  if (phases.empty()) return;
  std::size_t phase = 0;
  std::uint64_t seq = 0;
  std::size_t pos = 0;
  Rec r;
  while (nextRecord(d, pos, r)) {
    if (r.type != 23) continue;  // ClientHello/ServerHello, middlebox-compat ChangeCipherSpec, plain alerts
    const u8* base = reinterpret_cast<const u8*>(d.data.data());
    Bytes aad(base + r.off, base + r.off + 5), plain;
    bool ok = false;
    for (std::size_t tryPhase = phase; tryPhase < phases.size() && !ok; ++tryPhase) {
      u8 nonce[12];
      std::memcpy(nonce, phases[tryPhase].iv.data(), 12);
      std::uint64_t useSeq = tryPhase == phase ? seq : 0;
      xorSeq(nonce, useSeq);
      if (open(s.aead, phases[tryPhase].key, nonce, aad, base + r.bodyOff, r.len, plain)) {
        ok = true;
        phase = tryPhase;
        seq = useSeq + 1;
      }
    }
    std::uint64_t no = d.packetAt(r.off);
    if (!ok) { ++out.undecryptable; out.notes[no].push_back("TLS record could not be decrypted (key log entry missing or does not match)"); continue; }
    std::size_t end = plain.size();
    while (end > 0 && plain[end - 1] == 0) --end;  // strip padding, then the inner content type
    if (end == 0) continue;
    unsigned type = plain[end - 1];
    plain.resize(end - 1);
    addRecord(out, role, no, type, std::string(plain.begin(), plain.end()));
  }
}

// decrypt12 decrypts one direction of TLS 1.2, where encryption starts after
// ChangeCipherSpec. GCM sends part of the nonce in each record.
void decrypt12(const DirData& d, int role, const Suite& s, const Bytes& keyBlock, TlsDecrypted& out) {
  const std::size_t kl = keyLen(s.aead), il = s.aead == Aead::Chacha ? 12 : 4;
  // key_block = client_write_key | server_write_key | client_write_IV | server_write_IV
  Bytes key(keyBlock.begin() + static_cast<std::ptrdiff_t>(role * kl), keyBlock.begin() + static_cast<std::ptrdiff_t>((role + 1) * kl));
  Bytes iv(keyBlock.begin() + static_cast<std::ptrdiff_t>(2 * kl + role * il), keyBlock.begin() + static_cast<std::ptrdiff_t>(2 * kl + (role + 1) * il));
  bool encrypted = false;
  std::uint64_t seq = 0;
  std::size_t pos = 0;
  Rec r;
  while (nextRecord(d, pos, r)) {
    if (r.type == 20) { encrypted = true; seq = 0; continue; }
    if (!encrypted) continue;
    const u8* base = reinterpret_cast<const u8*>(d.data.data());
    const u8* body = base + r.bodyOff;
    std::size_t explicitLen = s.aead == Aead::Chacha ? 0 : 8;
    std::uint64_t no = d.packetAt(r.off);
    if (r.len < explicitLen + 16) continue;
    u8 nonce[12];
    if (s.aead == Aead::Chacha) { std::memcpy(nonce, iv.data(), 12); xorSeq(nonce, seq); }
    else { std::memcpy(nonce, iv.data(), 4); std::memcpy(nonce + 4, body, 8); }
    std::size_t plainLen = r.len - explicitLen - 16;
    Bytes aad(13);
    for (int i = 0; i < 8; ++i) aad[static_cast<std::size_t>(i)] = static_cast<u8>(seq >> (56 - 8 * i));
    aad[8] = static_cast<u8>(r.type);
    aad[9] = static_cast<u8>(r.version >> 8); aad[10] = static_cast<u8>(r.version);
    aad[11] = static_cast<u8>(plainLen >> 8); aad[12] = static_cast<u8>(plainLen);
    Bytes plain;
    if (!open(s.aead, key, nonce, aad, body + explicitLen, r.len - explicitLen, plain)) {
      ++out.undecryptable;
      out.notes[no].push_back("TLS record could not be decrypted (key log entry missing or does not match)");
      continue;
    }
    ++seq;
    addRecord(out, role, no, r.type, std::string(plain.begin(), plain.end()));
  }
}

}  // namespace

// ---- KeyLog ------------------------------------------------------------------------------------

// KeyLog::parse reads "LABEL client_random secret" lines.
bool KeyLog::parse(const std::string& text) {
  bool added = false;
  std::istringstream in(text);
  std::string line;
  while (std::getline(in, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line.empty() || line[0] == '#') continue;
    std::istringstream ls(line);
    std::string label, rnd, secret;
    if (!(ls >> label >> rnd >> secret) || rnd.size() != 64) continue;
    Secrets& s = map_[lowerHex(rnd)];
    Bytes v = crypto::fromHex(secret);
    if (v.empty()) continue;
    Bytes* dst = label == "CLIENT_RANDOM" ? &s.master : label == "CLIENT_HANDSHAKE_TRAFFIC_SECRET" ? &s.cHs : label == "SERVER_HANDSHAKE_TRAFFIC_SECRET" ? &s.sHs
               : label == "CLIENT_TRAFFIC_SECRET_0" ? &s.cAp : label == "SERVER_TRAFFIC_SECRET_0" ? &s.sAp : nullptr;
    if (dst && *dst != v) { *dst = v; added = true; }
  }
  return added;
}

bool KeyLog::load(const std::string& path, std::string& err) {
  std::ifstream f(path, std::ios::binary);
  if (!f) { err = "cannot open " + path; return false; }
  std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
  path_ = path;
  map_.clear();
  parse(text);
  seenSize_ = text.size();
  return true;
}

// KeyLog::refresh picks up secrets appended since the last read.
bool KeyLog::refresh() {
  if (path_.empty()) return false;
  std::error_code ec;
  std::uintmax_t sz = std::filesystem::file_size(path_, ec);
  if (ec || sz == seenSize_) return false;
  std::ifstream f(path_, std::ios::binary);
  if (!f) return false;
  std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
  seenSize_ = text.size();
  return parse(text);
}

const KeyLog::Secrets* KeyLog::find(const std::string& hex) const {
  auto it = map_.find(lowerHex(hex));
  return it == map_.end() ? nullptr : &it->second;
}

// ---- decryption ----------------------------------------------------------------------------------

// decryptStreams works out which direction is the client, then runs the steps
// described at the top of this file.
TlsDecrypted decryptStreams(const DirData dir[2], const KeyLog& keys) {
  TlsDecrypted out;
  int cd = -1;
  for (int d = 0; d < 2; ++d) {
    const std::string& s = dir[d].data;
    if (s.size() >= 11 && static_cast<u8>(s[0]) == 22 && static_cast<u8>(s[1]) == 3 && static_cast<u8>(s[5]) == 1) cd = d;
  }
  if (cd < 0) return out;
  out.tls = true;
  const DirData* role[2] = {&dir[cd], &dir[1 - cd]};  // role 0 = client, 1 = server

  Hello ch = findHello(*role[0], 1), sh = findHello(*role[1], 2);
  if (!ch.ok) { out.status = "no complete ClientHello in the capture"; return out; }
  if (!sh.ok) { out.status = "no ServerHello in the capture (it may have started midstream)"; return out; }
  const bool tls13 = sh.version == 0x0304;
  out.version = tls13 ? "TLS 1.3" : sh.version == 0x0303 ? "TLS 1.2" : "version 0x" + fmt::hex(sh.version, 4);
  const Suite* suite = findSuite(sh.cipher, tls13);
  out.cipher = suite ? suite->name : "0x" + fmt::hex(sh.cipher, 4);
  if (!tls13 && sh.version != 0x0303) { out.status = out.version + " is not supported for decryption"; return out; }
  if (!suite) { out.status = "cipher suite " + out.cipher + " is not supported (only AES-GCM and ChaCha20-Poly1305)"; return out; }

  const KeyLog::Secrets* k = keys.find(crypto::toHex(reinterpret_cast<const u8*>(ch.random.data()), 32));
  if (!k) {
    out.status = keys.sessions() ? "the key log has no entry for this connection" : "no key log loaded";
    return out;
  }
  if (tls13) {
    if (k->cHs.empty() && k->cAp.empty()) { out.status = "the key log entry has no TLS 1.3 traffic secrets"; return out; }
    for (int r = 0; r < 2; ++r) decrypt13(*role[r], r, *suite, *k, out);
  } else {
    if (k->master.size() != 48) { out.status = "the key log entry has no CLIENT_RANDOM master secret"; return out; }
    Bytes seed(sh.random.begin(), sh.random.end());
    seed.insert(seed.end(), ch.random.begin(), ch.random.end());
    const std::size_t il = suite->aead == Aead::Chacha ? 12 : 4;
    Bytes kb = crypto::tls12Prf(suite->hash, k->master, "key expansion", seed, 2 * keyLen(suite->aead) + 2 * il);
    for (int r = 0; r < 2; ++r) decrypt12(*role[r], r, *suite, kb, out);
  }
  std::size_t app = out.app[0].data.size() + out.app[1].data.size();
  if (out.decrypted)
    out.status = out.version + " " + out.cipher + ": decrypted " + std::to_string(out.records.size()) + " records, " + std::to_string(app) + " bytes of application data" +
                 (out.undecryptable ? ", " + std::to_string(out.undecryptable) + " records could not be decrypted" : "");
  else
    out.status = out.version + " " + out.cipher + ": keys found but no record could be decrypted";
  return out;
}

TlsDecrypted decryptFlow(const Store& store, const KeyLog& keys, std::uint32_t flowId) {
  Reassembled ra = reassemble(store, flowId);
  return decryptStreams(ra.dir, keys);
}

}  // namespace aperture
