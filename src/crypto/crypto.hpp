// (C) Float64 2016 MIT license
#pragma once
// Small, dependency-free crypto for decrypting captured traffic (TLS records, QUIC Initial packets).
// Decrypt-only use: these are NOT constant-time and must not be used to protect secrets.
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace aperture {
namespace crypto {

using Bytes = std::vector<std::uint8_t>;

enum class Hash { Sha256, Sha384 };
inline std::size_t hashLen(Hash h) { return h == Hash::Sha256 ? 32 : 48; }

Bytes sha256(const std::uint8_t* d, std::size_t n);
Bytes sha384(const std::uint8_t* d, std::size_t n);
Bytes hmac(Hash h, const Bytes& key, const std::uint8_t* d, std::size_t n);

Bytes hkdfExtract(Hash h, const Bytes& salt, const Bytes& ikm);
Bytes hkdfExpand(Hash h, const Bytes& prk, const Bytes& info, std::size_t len);
// TLS 1.3 / QUIC: HKDF-Expand-Label(secret, label, context, len) with the "tls13 " prefix added here.
Bytes hkdfExpandLabel(Hash h, const Bytes& secret, const std::string& label, const Bytes& context, std::size_t len);
// TLS 1.2 PRF: P_hash(secret, label + seed).
Bytes tls12Prf(Hash h, const Bytes& secret, const std::string& label, const Bytes& seed, std::size_t len);

// AES block encryption (keys of 16 or 32 bytes; 24 also works).
class Aes {
 public:
  Aes(const std::uint8_t* key, std::size_t keyLen);
  void encryptBlock(const std::uint8_t in[16], std::uint8_t out[16]) const;

 private:
  std::uint8_t rk_[15][16];
  int rounds_;
};

// AEAD "open": `ct` is ciphertext followed by the 16-byte tag. Returns false if authentication fails.
bool aesGcmOpen(const Bytes& key, const std::uint8_t nonce[12], const Bytes& aad, const std::uint8_t* ct, std::size_t ctLen, Bytes& plain);
bool chachaPolyOpen(const Bytes& key, const std::uint8_t nonce[12], const Bytes& aad, const std::uint8_t* ct, std::size_t ctLen, Bytes& plain);

// Seal variants exist for building test traffic and round-trip tests.
Bytes aesGcmSeal(const Bytes& key, const std::uint8_t nonce[12], const Bytes& aad, const Bytes& plain);
Bytes chachaPolySeal(const Bytes& key, const std::uint8_t nonce[12], const Bytes& aad, const Bytes& plain);

Bytes fromHex(const std::string& hex);
std::string toHex(const std::uint8_t* d, std::size_t n);
inline std::string toHex(const Bytes& b) { return toHex(b.data(), b.size()); }

}  // namespace crypto
}  // namespace aperture
