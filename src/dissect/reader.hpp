// (C) Float64 2016 MIT license
#pragma once
// A bounds-checked cursor for dissectors.
//
// Reading past the end is not an error to handle at each step: the read returns
// zero or nothing, and ok() turns false and stays false. A dissector reads what
// it wants and checks once.

#include <cstddef>
#include <cstdint>
#include <string>

namespace aperture {
namespace dissect {

class Reader {
 public:
  Reader(const std::uint8_t* d, std::size_t n) : d_(d), n_(n) {}

  bool ok() const { return ok_; }
  std::size_t pos() const { return pos_; }
  std::size_t left() const { return n_ - pos_; }

  std::uint8_t u8() { return static_cast<std::uint8_t>(be(1)); }
  std::uint16_t u16() { return static_cast<std::uint16_t>(be(2)); }
  std::uint32_t u24() { return static_cast<std::uint32_t>(be(3)); }
  std::uint32_t u32() { return static_cast<std::uint32_t>(be(4)); }
  std::uint16_t u16le() { return static_cast<std::uint16_t>(le(2)); }
  std::uint32_t u24le() { return static_cast<std::uint32_t>(le(3)); }
  std::uint32_t u32le() { return static_cast<std::uint32_t>(le(4)); }
  int peek() const { return pos_ < n_ ? d_[pos_] : -1; }

  void skip(std::size_t k) { take(k); }

  // take returns a pointer to the next k bytes, or null if there are not k.
  const std::uint8_t* take(std::size_t k) {
    if (!ok_ || k > n_ - pos_) { ok_ = false; return nullptr; }
    const std::uint8_t* p = d_ + pos_;
    pos_ += k;
    return p;
  }

  // str reads k bytes as text.
  std::string str(std::size_t k) {
    const std::uint8_t* p = take(k);
    return p ? std::string(reinterpret_cast<const char*>(p), k) : std::string();
  }

  // cstr reads up to a NUL, which must be there.
  std::string cstr() {
    for (std::size_t i = pos_; ok_ && i < n_; ++i)
      if (!d_[i]) {
        std::string s = str(i - pos_);
        skip(1);
        return s;
      }
    ok_ = false;
    return {};
  }

  // sub hands the next k bytes (or what there is of them) to a nested structure.
  Reader sub(std::size_t k) {
    if (k > left()) k = left();
    const std::uint8_t* p = take(k);
    return p ? Reader(p, k) : Reader(d_, 0);
  }

 private:
  std::uint64_t be(std::size_t k) {
    const std::uint8_t* p = take(k);
    std::uint64_t v = 0;
    for (std::size_t i = 0; p && i < k; ++i) v = (v << 8) | p[i];
    return v;
  }
  std::uint64_t le(std::size_t k) {
    const std::uint8_t* p = take(k);
    std::uint64_t v = 0;
    for (std::size_t i = k; p && i > 0; --i) v = (v << 8) | p[i - 1];
    return v;
  }

  const std::uint8_t* d_;
  std::size_t n_, pos_ = 0;
  bool ok_ = true;
};

}  // namespace dissect
}  // namespace aperture
