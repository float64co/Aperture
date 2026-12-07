// (C) Float64 2016 MIT license
#pragma once
// Every protocol dissector.
//
// A dissector first checks that the port and the leading bytes look right, and
// returns false without touching p if the payload is not its own. Otherwise it
// sets proto, summary, notes and fields. All input is hostile.
//
// To add a protocol: write it in its own file (read through Reader), declare it
// here, and add it to the table in registry.cpp, together with its field names.

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "parse/decode.hpp"

namespace aperture {
namespace dissect {

using Fn = bool (*)(const std::uint8_t* d, std::size_t n, PacketInfo& p);

bool analyzeDns(const std::uint8_t* d, std::size_t n, PacketInfo& p);
bool analyzeDhcp(const std::uint8_t* d, std::size_t n, PacketInfo& p);
bool analyzeNtp(const std::uint8_t* d, std::size_t n, PacketInfo& p);
bool analyzeQuic(const std::uint8_t* d, std::size_t n, PacketInfo& p);
bool analyzeHttp2(const std::uint8_t* d, std::size_t n, PacketInfo& p);
bool analyzeSmb(const std::uint8_t* d, std::size_t n, PacketInfo& p);
bool analyzeMqtt(const std::uint8_t* d, std::size_t n, PacketInfo& p);
bool analyzeLineProto(const std::uint8_t* d, std::size_t n, PacketInfo& p);
bool analyzeIrc(const std::uint8_t* d, std::size_t n, PacketInfo& p);

bool analyzeSnmp(const std::uint8_t* d, std::size_t n, PacketInfo& p);
bool analyzeLdap(const std::uint8_t* d, std::size_t n, PacketInfo& p);
bool analyzeKerberos(const std::uint8_t* d, std::size_t n, PacketInfo& p);
bool analyzeStun(const std::uint8_t* d, std::size_t n, PacketInfo& p);
bool analyzeSip(const std::uint8_t* d, std::size_t n, PacketInfo& p);
bool analyzeRdp(const std::uint8_t* d, std::size_t n, PacketInfo& p);
bool analyzePgsql(const std::uint8_t* d, std::size_t n, PacketInfo& p);
bool analyzeMysql(const std::uint8_t* d, std::size_t n, PacketInfo& p);
bool analyzeRedis(const std::uint8_t* d, std::size_t n, PacketInfo& p);

// Link-layer announcements, called by decode() rather than from the table.
bool analyzeLldp(const std::uint8_t* d, std::size_t n, PacketInfo& p);
bool analyzeCdp(const std::uint8_t* d, std::size_t n, PacketInfo& p);

// knownField reports whether any dissector produces a field of this name, so
// that a misspelt filter is an error rather than matching nothing.
bool knownField(const std::string& name);
std::vector<std::string> fieldNames();

// HTTP returns where the body starts rather than whether it matched.
bool looksHttp(const std::uint8_t* d, std::size_t n);
std::size_t analyzeHttp(const std::uint8_t* d, std::size_t n, PacketInfo& p, const char* name);
void scanFormCreds(const std::string& body, PacketInfo& p);

bool looksTls(const std::uint8_t* d, std::size_t n);
void analyzeTls(const std::uint8_t* d, std::size_t n, PacketInfo& p);
void tlsHandshakeMessages(const std::uint8_t* body, std::size_t n, PacketInfo& p, bool first);

}  // namespace dissect
}  // namespace aperture
