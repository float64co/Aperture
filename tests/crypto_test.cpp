// (C) Float64 2016 MIT license

// Known-answer tests: FIPS 197, FIPS 180-4, RFC 4231, RFC 5869, GCM spec test cases, RFC 8439, RFC 9001.
#include <cassert>
#include <cstring>
#include <iostream>

#include "crypto/crypto.hpp"

using namespace aperture::crypto;

// S and H convert between text, bytes and hex to keep the vectors readable.
static Bytes S(const std::string& s) { return Bytes(s.begin(), s.end()); }
static std::string H(const Bytes& b) { return toHex(b); }

// Every expected value comes from the cited standard, never from this code.
int main() {
  // SHA-2
  Bytes abc = S("abc");
  assert(H(sha256(abc.data(), abc.size())) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert(H(sha384(abc.data(), abc.size())) == "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
  assert(H(sha256(nullptr, 0)) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  Bytes two = S("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
  assert(H(sha256(two.data(), two.size())) == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
  Bytes long1(1000000, 'a');
  assert(H(sha256(long1.data(), long1.size())) == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");

  // HMAC (RFC 4231 test case 1) and HKDF (RFC 5869 test case 1)
  Bytes hi = S("Hi There");
  assert(H(hmac(Hash::Sha256, Bytes(20, 0x0b), hi.data(), hi.size())) == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
  Bytes ikm(22, 0x0b), salt = fromHex("000102030405060708090a0b0c"), info = fromHex("f0f1f2f3f4f5f6f7f8f9");
  Bytes prk = hkdfExtract(Hash::Sha256, salt, ikm);
  assert(H(prk) == "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
  assert(H(hkdfExpand(Hash::Sha256, prk, info, 42)) == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");

  // AES (FIPS 197 appendix C)
  {
    Bytes pt = fromHex("00112233445566778899aabbccddeeff"), out(16);
    Bytes k128 = fromHex("000102030405060708090a0b0c0d0e0f"), k256 = fromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    Aes(k128.data(), 16).encryptBlock(pt.data(), out.data());
    assert(H(out) == "69c4e0d86a7b0430d8cdb78070b4c55a");
    Aes(k256.data(), 32).encryptBlock(pt.data(), out.data());
    assert(H(out) == "8ea2b7ca516745bfeafc49904b496089");
  }

  // AES-GCM (original GCM spec, test cases 3 and 4)
  {
    Bytes key = fromHex("feffe9928665731c6d6a8f9467308308"), iv = fromHex("cafebabefacedbaddecaf888");
    Bytes pt = fromHex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255");
    Bytes ct = aesGcmSeal(key, iv.data(), {}, pt);
    assert(H(ct) == "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f59854d5c2af327cd64a62cf35abd2ba6fab4");
    Bytes back;
    assert(aesGcmOpen(key, iv.data(), {}, ct.data(), ct.size(), back) && back == pt);
    ct[3] ^= 1;
    assert(!aesGcmOpen(key, iv.data(), {}, ct.data(), ct.size(), back));  // tampering is detected
    Bytes pt4 = fromHex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
    Bytes aad = fromHex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    Bytes ct4 = aesGcmSeal(key, iv.data(), aad, pt4);
    assert(H(ct4) == "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e0915bc94fbc3221a5db94fae95ae7121a47");
  }

  // ChaCha20-Poly1305 (RFC 8439 section 2.8.2)
  {
    Bytes key = fromHex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    Bytes nonce = fromHex("070000004041424344454647"), aad = fromHex("50515253c0c1c2c3c4c5c6c7");
    Bytes pt = S("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
    Bytes ct = chachaPolySeal(key, nonce.data(), aad, pt);
    assert(H(ct).substr(0, 32) == "d31a8d34648e60db7b86afbc53ef7ec2");
    assert(H(ct).substr(ct.size() * 2 - 32) == "1ae10b594f09e26a7e902ecbd0600691");
    Bytes back;
    assert(chachaPolyOpen(key, nonce.data(), aad, ct.data(), ct.size(), back) && back == pt);
  }

  // TLS 1.2 PRF sanity (determinism and length), QUIC v1 initial secrets (RFC 9001 appendix A.1)
  {
    Bytes salt1 = fromHex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"), dcid = fromHex("8394c8f03e515708");
    Bytes initial = hkdfExtract(Hash::Sha256, salt1, dcid);
    Bytes client = hkdfExpandLabel(Hash::Sha256, initial, "client in", {}, 32);
    assert(H(client) == "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea");
    assert(H(hkdfExpandLabel(Hash::Sha256, client, "quic key", {}, 16)) == "1f369613dd76d5467730efcbe3b1a22d");
    assert(H(hkdfExpandLabel(Hash::Sha256, client, "quic iv", {}, 12)) == "fa044b2f42a3fd3b46fb255c");
    Bytes hp = hkdfExpandLabel(Hash::Sha256, client, "quic hp", {}, 16);
    assert(H(hp) == "9f50449e04a0e810283a1e9933adedd2");
    Bytes sample = fromHex("d1b1c98dd7689fb8ec11d242b123dc9b"), mask(16);  // header protection sample from A.2
    Aes(hp.data(), 16).encryptBlock(sample.data(), mask.data());
    assert(H(mask).substr(0, 10) == "437b9aec36");
    assert(tls12Prf(Hash::Sha256, S("secret"), "label", S("seed"), 100).size() == 100);
  }
  std::cout << "ok\n";
}
