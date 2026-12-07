// (C) Float64 2016 MIT license
#pragma once
// Decodes application protocols from reassembled byte streams: HTTP/1.x and HTTP/2 (HPACK).
// Works on plain TCP streams and on TLS plaintext alike. Produces per-packet notes,
// cleartext credentials, and downloadable objects.
#include <cstdint>
#include <map>
#include <string>
#include <vector>

#include "app/dirdata.hpp"

namespace aperture {

// HttpObject is one downloaded response body and where it came from.
struct HttpObject {
  std::uint32_t flowId = 0;
  std::uint64_t packetNo = 0;  // packet carrying the start of the response
  bool http2 = false;
  std::string method, host, url, status, contentType, contentEncoding, filename;
  std::string body;            // de-chunked and (when possible) decompressed
  std::size_t wireBytes = 0;   // body size as it travelled
  std::string note;            // "gzip decoded", "truncated: capture ended mid-body", ...
};

// FoundCredential is a secret found in a request.
struct FoundCredential {
  std::uint64_t no = 0;
  std::string kind, detail;
  bool inUrl = false;  // found in the URL's query string (ends up in logs, history and Referer headers)
};

// FoundCookie is a cookie a server set, with its protective attributes.
struct FoundCookie {
  std::uint64_t no = 0;
  std::string host, name;
  bool secure = false, httpOnly = false;
};

// AppDecoded is everything learned from one conversation.
struct AppDecoded {
  std::string protocol;  // "HTTP/1.x", "HTTP/2", or empty when nothing was recognised
  std::map<std::uint64_t, std::vector<std::string>> notes;  // packet number -> analysis lines
  std::vector<FoundCredential> creds;
  std::vector<FoundCookie> cookies;  // Set-Cookie headers seen in responses
  std::vector<HttpObject> objects;
};

// `client` is the flow initiator's direction. Safe on arbitrary bytes.
AppDecoded decodeApplication(const DirData& client, const DirData& server);

std::string objectFileName(const HttpObject& o);  // sanitized, with an extension guessed from the content type

}  // namespace aperture
