// (C) Float64 2016 MIT license

// Tests for DEFLATE/gzip/zlib decompression and HPACK decoding.

#include <cassert>
#include <iostream>

#include "app/hpack.hpp"
#include "app/inflate.hpp"
#include "crypto/crypto.hpp"
#include "inflate_vectors.hpp"

using namespace aperture;

// fromHex decodes the test vectors.
static std::string fromHex(const std::string& h) {
  crypto::Bytes b = crypto::fromHex(h);
  return std::string(b.begin(), b.end());
}

int main() {
  for (const auto& c : kInflateCases) {
    std::string out;
    auto check = [&](bool ok) {
      assert(ok);
      assert(out.size() == c.size);
      assert(crypto::toHex(crypto::sha256(reinterpret_cast<const std::uint8_t*>(out.data()), out.size())) == c.sha256);
    };
    check(gunzip(fromHex(c.gzipHex), out));
    check(zlibDecompress(fromHex(c.zlibHex), out));
    check(inflateRaw(fromHex(c.rawDeflateHex), out));
  }
  // corrupt / truncated input must fail cleanly, and a size cap must hold
  std::string gz = fromHex(kInflateCases[2].gzipHex), out;
  assert(!gunzip(gz.substr(0, gz.size() / 2 - 1), out) || out.size() < 3000);
  assert(!gunzip("not gzip at all, just text", out));
  assert(!inflateRaw(std::string("\xff\xff\xff\xff", 4), out));
  assert(!inflateRaw(fromHex(kInflateCases[1].rawDeflateHex), out, 10));  // bigger than the cap

  // HPACK: RFC 7541 appendix C.4 (requests with Huffman coding), one decoder across the three requests
  {
    HpackDecoder d;
    std::vector<Header> h;
    std::string b1 = fromHex("828684418cf1e3c2e5f23a6ba0ab90f4ff");
    assert(d.decode(reinterpret_cast<const std::uint8_t*>(b1.data()), b1.size(), h));
    assert(h.size() == 4 && h[0] == Header(":method", "GET") && h[1] == Header(":scheme", "http") && h[2] == Header(":path", "/") &&
           h[3] == Header(":authority", "www.example.com"));
    h.clear();
    std::string b2 = fromHex("828684be5886a8eb10649cbf");  // :authority comes from the dynamic table now
    assert(d.decode(reinterpret_cast<const std::uint8_t*>(b2.data()), b2.size(), h));
    assert(h.size() == 5 && h[3] == Header(":authority", "www.example.com") && h[4] == Header("cache-control", "no-cache"));
    h.clear();
    std::string b3 = fromHex("828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf");
    assert(d.decode(reinterpret_cast<const std::uint8_t*>(b3.data()), b3.size(), h));
    assert(h.size() == 5 && h[1] == Header(":scheme", "https") && h[2] == Header(":path", "/index.html") && h[4] == Header("custom-key", "custom-value"));
  }
  {  // C.2.1: literal with incremental indexing, no Huffman
    HpackDecoder d;
    std::vector<Header> h;
    std::string b = fromHex("400a637573746f6d2d6b65790d637573746f6d2d686561646572");
    assert(d.decode(reinterpret_cast<const std::uint8_t*>(b.data()), b.size(), h) && h.size() == 1 && h[0] == Header("custom-key", "custom-header"));
    std::string bad = fromHex("ff");  // integer that never ends
    assert(!d.decode(reinterpret_cast<const std::uint8_t*>(bad.data()), bad.size(), h));
    std::string badIdx = fromHex("ff80");  // index far past the table
    assert(!d.decode(reinterpret_cast<const std::uint8_t*>(badIdx.data()), badIdx.size(), h));
  }
  std::cout << "ok\n";
}
