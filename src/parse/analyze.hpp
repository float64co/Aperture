// (C) Float64 2016 MIT license
#pragma once
// Application-layer analysis: names the protocol, writes the one-line summary,
// explains the packet in plain language, and collects the facts that filters and
// security findings rely on.

#include "parse/decode.hpp"

namespace aperture {

// analyze fills p.notes and p.strings, and refines p.proto and p.summary, for a
// frame that decode() has already split into layers.
// Fills p.notes / p.strings and refines p.proto / p.summary (HTTP, TLS, DNS, ...).
// A message reassembled from several segments can be given in place of the
// frame's own payload.
void analyze(const std::uint8_t* frame, std::size_t len, std::size_t wireLen, PacketInfo& p, const std::uint8_t* message = nullptr,
             std::size_t messageLen = 0);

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
