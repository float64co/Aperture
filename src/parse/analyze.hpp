#pragma once
#include "parse/decode.hpp"

namespace photon {

// Fills p.notes / p.strings and refines p.proto / p.summary (HTTP, TLS, DNS, ...).
void analyze(const std::uint8_t* frame, std::size_t len, std::size_t wireLen, PacketInfo& p);

}  // namespace photon
