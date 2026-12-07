// (C) Float64 2016 MIT license
#pragma once
// DEFLATE (RFC 1951) with gzip (RFC 1952) and zlib (RFC 1950) wrappers, for HTTP bodies.
#include <string>

namespace aperture {

// Each returns false on corrupt input; `out` then holds whatever was decoded before the error.
bool inflateRaw(const std::string& in, std::string& out, std::size_t maxOut = 64u << 20);
bool gunzip(const std::string& in, std::string& out, std::size_t maxOut = 64u << 20);
bool zlibDecompress(const std::string& in, std::string& out, std::size_t maxOut = 64u << 20);

}  // namespace aperture
