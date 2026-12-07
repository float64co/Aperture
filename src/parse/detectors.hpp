// (C) Float64 2016 MIT license
#pragma once
// Recognisers for the smaller protocols.
//
// Each one first checks that the port and the leading bytes look right, so that
// unrelated traffic is left for the next recogniser to try.

#include "parse/decode.hpp"

namespace aperture {

// Each returns true when it recognised the payload (and set proto/summary/notes).
bool analyzeQuic(const std::uint8_t* d, std::size_t n, PacketInfo& p);
bool analyzeNtp(const std::uint8_t* d, std::size_t n, PacketInfo& p);
bool analyzeHttp2(const std::uint8_t* d, std::size_t n, PacketInfo& p);
bool analyzeSmb(const std::uint8_t* d, std::size_t n, PacketInfo& p);
bool analyzeMqtt(const std::uint8_t* d, std::size_t n, PacketInfo& p);
// FTP / POP3 / SMTP / IMAP / Telnet, chosen by well-known port.
bool analyzeLineProto(const std::uint8_t* d, std::size_t n, PacketInfo& p);

}  // namespace aperture
