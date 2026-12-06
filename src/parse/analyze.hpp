#pragma once
#include "parse/decode.hpp"

namespace aperture {

// Fills p.notes / p.strings and refines p.proto / p.summary (HTTP, TLS, DNS, ...).
void analyze(const std::uint8_t* frame, std::size_t len, std::size_t wireLen, PacketInfo& p);

// Protocol analysis of one L4 payload. p.ipProto (and ports, for port-based protocols) must be set.
// Used for packets as captured and for payloads that were decrypted afterwards.
void analyzePayload(const std::uint8_t* payload, std::size_t len, PacketInfo& p);
// Handshake messages (ServerHello, Certificate, ...) as they appear inside one TLS handshake record body.
void analyzeTlsHandshake(const std::uint8_t* body, std::size_t len, PacketInfo& p);
// "private (RFC1918)", "public", "loopback", "multicast", ... for an IPv4/IPv6 address text; empty if unparseable.
std::string classifyAddress(const std::string& ip);
// Password-like fields in a url-encoded form body or query string.
void scanFormCredentials(const std::string& body, PacketInfo& p);

}  // namespace aperture
