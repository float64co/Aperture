// (C) Float64 2016 MIT license

// Decoding HTTP/1.x and HTTP/2 from reassembled streams.
//
// Only the trustworthy prefix of a stream is parsed: once bytes are missing,
// message boundaries can no longer be found.

#include "app/appdecode.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>

#include "app/hpack.hpp"
#include "app/inflate.hpp"
#include "parse/analyze.hpp"
#include "parse/format.hpp"

namespace aperture {
namespace {

using u8 = std::uint8_t;

// Small string and header helpers.
std::string lower(std::string s) {
  for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

const std::string* find(const std::vector<Header>& h, const char* name) {
  for (auto& x : h) if (x.first == name) return &x.second;
  return nullptr;
}

std::string trim(const std::string& s) {
  std::size_t a = s.find_first_not_of(" \t"), b = s.find_last_not_of(" \t\r");
  return a == std::string::npos ? "" : s.substr(a, b - a + 1);
}

// printableHead is a safe one-line preview of a body.
std::string printableHead(const std::string& s, std::size_t max) {
  std::string out;
  for (unsigned char c : s) {
    if (out.size() >= max) { out += "..."; break; }
    out += (c >= 32 && c < 127) ? static_cast<char>(c) : (c == '\n' || c == '\r' || c == '\t') ? ' ' : '.';
  }
  return out;
}

// ---- objects ---------------------------------------------------------------------------------

// decodeBody undoes Content-Encoding. If that fails, whatever can be salvaged is
// kept and the note says what happened.
void decodeBody(HttpObject& o, const std::string& raw) {
  o.wireBytes = raw.size();
  std::string enc = lower(o.contentEncoding);
  if (enc.empty() || enc == "identity") { o.body = raw; return; }
  std::string out;
  if (enc == "gzip" || enc == "x-gzip") {
    if (gunzip(raw, out)) { o.body = out; o.note = "gzip decoded"; return; }
    if (!out.empty()) { o.body = out; o.note = "gzip: stream damaged or cut short, partial data"; return; }
    o.body = raw; o.note = "gzip: could not decode, raw bytes saved"; return;
  }
  if (enc == "deflate") {
    if (zlibDecompress(raw, out) || inflateRaw(raw, out)) { o.body = out; o.note = "deflate decoded"; return; }
    o.body = raw; o.note = "deflate: could not decode, raw bytes saved"; return;
  }
  o.body = raw;
  o.note = enc + " compression is not supported: raw bytes saved";
}

// extFor guesses a file extension from a content type.
const char* extFor(const std::string& type) {
  static const struct { const char* t; const char* e; } m[] = {
      {"text/html", ".html"}, {"text/plain", ".txt"}, {"text/css", ".css"}, {"text/javascript", ".js"},
      {"application/javascript", ".js"}, {"application/json", ".json"}, {"application/xml", ".xml"}, {"text/xml", ".xml"},
      {"image/png", ".png"}, {"image/jpeg", ".jpg"}, {"image/gif", ".gif"}, {"image/svg+xml", ".svg"}, {"image/webp", ".webp"},
      {"application/pdf", ".pdf"}, {"application/zip", ".zip"}, {"application/gzip", ".gz"}, {"application/octet-stream", ".bin"}};
  std::string t = lower(type.substr(0, type.find(';')));
  for (auto& e : m) if (t == e.t) return e.e;
  return "";
}

// finishObject derives a safe file name from the request path.
void finishObject(HttpObject& o, const std::string& path) {
  std::string name = path.substr(0, path.find_first_of("?#"));
  name = name.substr(name.rfind('/') == std::string::npos ? 0 : name.rfind('/') + 1);
  for (auto& c : name) if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '-' || c == '_')) c = '_';
  if (name.size() > 80) name.resize(80);
  if (name.empty() || name == ".") name = "index";
  if (name.find('.') == std::string::npos) name += extFor(o.contentType);
  o.filename = name;
}

// credNote formats the line shown against a packet.
std::string credNote(const std::string& kind, const std::string& detail) { return "!! CREDENTIAL (" + kind + "): " + detail; }

// requestCreds records secrets, and whether each was in the URL.
// Credentials in a decoded request: auth headers, query string, form body.
void requestCreds(const std::vector<Header>& hdr, const std::string& path, const std::string& body, std::uint64_t no, AppDecoded& out) {
  PacketInfo tmp;
  if (const std::string* a = find(hdr, "authorization")) {
    std::string l = lower(*a), dec;
    if (l.rfind("basic ", 0) == 0 && fmt::base64Decode(a->substr(6), dec)) tmp.credentials.push_back({"HTTP Basic auth", dec});
    else if (l.rfind("bearer ", 0) == 0) tmp.credentials.push_back({"HTTP bearer token", a->substr(7, 60)});
  }
  std::size_t q = path.find('?');
  std::size_t fromUrl = 0;
  if (q != std::string::npos) { scanFormCredentials(path.substr(q + 1), tmp); fromUrl = tmp.credentials.size(); }
  const std::string* ct = find(hdr, "content-type");
  if (!body.empty() && (!ct || lower(*ct).find("urlencoded") != std::string::npos)) scanFormCredentials(body.substr(0, 4096), tmp);
  // The Authorization header (if any) was added first, then the query-string secrets, then form-body secrets.
  const bool hasAuth = find(hdr, "authorization") && !tmp.credentials.empty() && (tmp.credentials[0].kind == "HTTP Basic auth" || tmp.credentials[0].kind == "HTTP bearer token");
  for (std::size_t idx = 0; idx < tmp.credentials.size(); ++idx) {
    const auto& c = tmp.credentials[idx];
    bool inUrl = fromUrl != 0 && idx < fromUrl && !(hasAuth && idx == 0);
    out.creds.push_back({no, c.kind, c.detail, inUrl});
    out.notes[no].push_back(credNote(c.kind, c.detail));
  }
}

// noteCookie parses a Set-Cookie header.
// Set-Cookie: name=value; Path=/; Secure; HttpOnly
void noteCookie(const std::string& header, const std::string& host, std::uint64_t no, AppDecoded& out) {
  FoundCookie c;
  c.no = no;
  c.host = host;
  std::size_t semi = header.find(';');
  std::string first = header.substr(0, semi);
  c.name = trim(first.substr(0, first.find('=')));
  while (semi != std::string::npos) {
    std::size_t next = header.find(';', semi + 1);
    std::string attr = lower(trim(header.substr(semi + 1, next == std::string::npos ? std::string::npos : next - semi - 1)));
    if (attr == "secure") c.secure = true;
    if (attr == "httponly") c.httpOnly = true;
    semi = next;
  }
  if (!c.name.empty()) out.cookies.push_back(c);
}

// ---- HTTP/1.x -----------------------------------------------------------------------------------

// H1Msg is one HTTP/1.x request or response.
struct H1Msg {
  std::string method, target, status, reason;  // request: method/target; response: status/reason
  std::vector<Header> headers;
  std::string body;
  std::size_t start = 0;
  bool request = false, complete = true;
};

// parseChunked reassembles a chunked body, returning false if it is cut short.
bool parseChunked(const std::string& d, std::size_t& pos, std::size_t limit, std::string& body) {
  for (;;) {
    std::size_t eol = d.find("\r\n", pos);
    if (eol == std::string::npos || eol >= limit) return false;
    std::string line = d.substr(pos, eol - pos);
    std::size_t semi = line.find(';');
    if (semi != std::string::npos) line.resize(semi);
    if (line.empty() || line.size() > 8 || !std::all_of(line.begin(), line.end(), [](char c) { return std::isxdigit(static_cast<unsigned char>(c)); })) return false;
    std::size_t sz = std::stoul(line, nullptr, 16);
    pos = eol + 2;
    if (sz == 0) {  // trailers end with an empty line
      for (;;) {
        std::size_t e2 = d.find("\r\n", pos);
        if (e2 == std::string::npos || e2 >= limit) return false;
        bool empty = e2 == pos;
        pos = e2 + 2;
        if (empty) return true;
      }
    }
    if (pos + sz + 2 > limit) { body.append(d, pos, limit - pos); pos = limit; return false; }
    body.append(d, pos, sz);
    pos += sz + 2;
  }
}

// parseH1 splits a stream into messages, using the HTTP framing rules. Responses
// need the request methods, since a reply to HEAD has no body.
std::vector<H1Msg> parseH1(const DirData& dd, bool request, const std::vector<std::string>& reqMethods) {
  std::vector<H1Msg> out;
  const std::string& d = dd.data;
  const std::size_t limit = dd.usable();
  std::size_t pos = 0, nth = 0;
  while (pos < limit) {
    std::size_t he = d.find("\r\n\r\n", pos);
    if (he == std::string::npos || he >= limit) break;
    std::size_t le = d.find("\r\n", pos);
    std::string first = d.substr(pos, le - pos);
    H1Msg m;
    m.start = pos;
    m.request = request;
    if (request) {
      std::size_t a = first.find(' '), b = first.rfind(' ');
      if (a == std::string::npos || b <= a || first.compare(b + 1, 5, "HTTP/") != 0) break;
      m.method = first.substr(0, a);
      m.target = first.substr(a + 1, b - a - 1);
      if (!std::all_of(m.method.begin(), m.method.end(), [](char c) { return std::isupper(static_cast<unsigned char>(c)); })) break;
    } else {
      if (first.compare(0, 5, "HTTP/") != 0) break;
      std::size_t a = first.find(' ');
      if (a == std::string::npos) break;
      std::size_t b = first.find(' ', a + 1);
      m.status = first.substr(a + 1, b == std::string::npos ? std::string::npos : b - a - 1);
      m.reason = b == std::string::npos ? "" : first.substr(b + 1);
    }
    for (std::size_t p = le + 2; p < he + 2;) {
      std::size_t e = d.find("\r\n", p);
      std::string line = d.substr(p, e - p);
      p = e + 2;
      std::size_t colon = line.find(':');
      if (colon != std::string::npos) m.headers.emplace_back(lower(line.substr(0, colon)), trim(line.substr(colon + 1)));
    }
    std::size_t bodyStart = he + 4;
    pos = bodyStart;
    const std::string* te = find(m.headers, "transfer-encoding");
    const std::string* cl = find(m.headers, "content-length");
    bool noBody = false;
    if (!request) {
      int code = std::atoi(m.status.c_str());
      std::string method = nth < reqMethods.size() ? reqMethods[nth] : "";
      noBody = (code >= 100 && code < 200) || code == 204 || code == 304 || method == "HEAD";
      if (code >= 100 && code < 200) --nth;  // interim responses don't consume a request
    }
    if (noBody) {
      // no body
    } else if (te && lower(*te).find("chunked") != std::string::npos) {
      m.complete = parseChunked(d, pos, limit, m.body);
    } else if (cl) {
      std::size_t want = static_cast<std::size_t>(std::strtoull(cl->c_str(), nullptr, 10));
      std::size_t have = std::min(want, limit - bodyStart);
      m.body.assign(d, bodyStart, have);
      pos = bodyStart + have;
      m.complete = have == want;
    } else if (!request) {  // response without framing: runs until the connection closes
      m.body.assign(d, bodyStart, limit - bodyStart);
      pos = limit;
      m.complete = false;
    }
    out.push_back(std::move(m));
    ++nth;
    if (!out.back().complete) break;
  }
  return out;
}

// decodeHttp1 pairs responses with requests in order, as HTTP/1.1 requires.
void decodeHttp1(const DirData& client, const DirData& server, std::uint32_t, AppDecoded& out) {
  std::vector<H1Msg> reqs = parseH1(client, true, {});
  std::vector<std::string> methods;
  for (auto& r : reqs) methods.push_back(r.method);
  std::vector<H1Msg> resps = parseH1(server, false, methods);
  out.protocol = "HTTP/1.x";
  for (auto& r : reqs) {
    std::uint64_t no = client.packetAt(r.start);
    const std::string* host = find(r.headers, "host");
    out.notes[no].push_back("HTTP request: " + r.method + " " + r.target + (host ? "   Host: " + *host : ""));
    for (auto& h : r.headers)
      if (h.first == "user-agent" || h.first == "content-type" || h.first == "content-length" || h.first == "referer" || h.first == "accept")
        out.notes[no].push_back("  " + h.first + ": " + h.second);
    requestCreds(r.headers, r.target, r.body, no, out);
    if (!r.body.empty()) out.notes[no].push_back("  body " + std::to_string(r.body.size()) + " bytes: " + printableHead(r.body, 120));
  }
  std::size_t ri = 0;
  for (auto& s : resps) {
    std::uint64_t no = server.packetAt(s.start);
    if (s.status.size() && s.status[0] == '1') { out.notes[no].push_back("HTTP response: " + s.status + " " + s.reason); continue; }
    const std::string* ct = find(s.headers, "content-type");
    const std::string* ce = find(s.headers, "content-encoding");
    for (auto& h : s.headers) if (h.first == "set-cookie") noteCookie(h.second, ri < reqs.size() ? (find(reqs[ri].headers, "host") ? *find(reqs[ri].headers, "host") : "") : "", no, out);
    out.notes[no].push_back("HTTP response: " + s.status + " " + s.reason + (ct ? "   " + *ct : "") + "   " + std::to_string(s.body.size()) + " body bytes" +
                            (s.complete ? "" : " (incomplete)"));
    HttpObject o;
    o.packetNo = no;
    o.status = s.status;
    o.contentType = ct ? *ct : "";
    o.contentEncoding = ce ? *ce : "";
    if (ri < reqs.size()) {
      o.method = reqs[ri].method;
      o.url = reqs[ri].target;
      if (const std::string* h = find(reqs[ri].headers, "host")) o.host = *h;
      o.packetNo = no;
    }
    decodeBody(o, s.body);
    if (!s.complete) o.note += (o.note.empty() ? "" : "; ") + std::string("incomplete: capture ended mid-body or a packet is missing");
    finishObject(o, o.url);
    if (o.method != "HEAD" && !s.body.empty()) out.objects.push_back(std::move(o));
    ++ri;
  }
}

// ---- HTTP/2 --------------------------------------------------------------------------------------------

// Frame is one HTTP/2 frame.
struct Frame {
  int dir;
  std::size_t off;
  std::uint64_t no;
  unsigned type, flags;
  std::uint32_t sid;
  std::string payload;
};

// H2Stream collects the headers and data of one request/response exchange.
struct H2Stream {
  std::vector<Header> req, resp;
  std::string data[2];
  std::uint64_t reqNo = 0, respNo = 0;
  bool respEnded = false, sawReq = false, sawResp = false;
};

// parseFrames splits one direction into frames.
void parseFrames(const DirData& dd, int dir, std::size_t start, std::vector<Frame>& out) {
  const std::string& d = dd.data;
  const std::size_t limit = dd.usable();
  std::size_t pos = start;
  while (pos + 9 <= limit) {
    std::size_t len = (std::size_t(static_cast<u8>(d[pos])) << 16) | (std::size_t(static_cast<u8>(d[pos + 1])) << 8) | static_cast<u8>(d[pos + 2]);
    if (len > (1u << 24) || pos + 9 + len > limit) break;
    Frame f;
    f.dir = dir;
    f.off = pos;
    f.no = dd.packetAt(pos);
    f.type = static_cast<u8>(d[pos + 3]);
    f.flags = static_cast<u8>(d[pos + 4]);
    f.sid = fmt::be32(reinterpret_cast<const u8*>(d.data()) + pos + 5) & 0x7fffffff;
    f.payload.assign(d, pos + 9, len);
    out.push_back(std::move(f));
    pos += 9 + len;
  }
}

// decodeHttp2 handles both directions together, in capture order, because HPACK
// and SETTINGS carry state from one frame to the next.
void decodeHttp2(const DirData& client, const DirData& server, AppDecoded& out) {
  static const char kPreface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
  out.protocol = "HTTP/2";
  std::vector<Frame> frames;
  parseFrames(client, 0, sizeof kPreface - 1, frames);
  parseFrames(server, 1, 0, frames);
  // Process in capture order so that SETTINGS from one side take effect before the other side's headers.
  std::stable_sort(frames.begin(), frames.end(), [](const Frame& a, const Frame& b) { return a.no != b.no ? a.no < b.no : a.off < b.off; });

  HpackDecoder dec[2];
  std::map<std::uint32_t, H2Stream> streams;
  struct Pending { std::uint32_t sid = 0; std::string block; std::uint64_t no = 0; int dir = 0; bool endStream = false; bool push = false; };
  Pending pend[2];
  out.notes[client.packetAt(0)].push_back("HTTP/2 client connection preface");

  auto finishBlock = [&](Pending& p) {
    std::vector<Header> hdrs;
    bool ok = dec[p.dir].decode(reinterpret_cast<const u8*>(p.block.data()), p.block.size(), hdrs);
    H2Stream& s = streams[p.sid];
    auto& notes = out.notes[p.no];
    const bool isReq = p.dir == 0;
    std::string line = "HTTP/2 stream " + std::to_string(p.sid) + (isReq ? " request:" : " response:");
    for (auto& h : hdrs) if (!h.first.empty() && h.first[0] == ':') line += " " + h.first + "=" + h.second;
    notes.push_back(line + (ok ? "" : "   (header block could not be decoded)"));
    for (auto& h : hdrs) {
      if (!h.first.empty() && h.first[0] == ':') continue;
      bool secret = h.first == "authorization" || h.first == "cookie" || h.first == "set-cookie" || h.first == "proxy-authorization";
      notes.push_back("  " + h.first + ": " + (h.second.size() > 100 ? h.second.substr(0, 100) + "..." : h.second) + (secret ? "" : ""));
    }
    if (isReq) {
      if (!s.sawReq) { s.req = hdrs; s.reqNo = p.no; s.sawReq = true; }
      else s.req.insert(s.req.end(), hdrs.begin(), hdrs.end());  // trailers
    } else {
      if (!s.sawResp) { s.resp = hdrs; s.respNo = p.no; s.sawResp = true; }
      else s.resp.insert(s.resp.end(), hdrs.begin(), hdrs.end());
      if (p.endStream) s.respEnded = true;
    }
    p = Pending();
  };

  for (const Frame& f : frames) {
    auto& notes = out.notes[f.no];
    const std::string& pl = f.payload;
    const u8* b = reinterpret_cast<const u8*>(pl.data());
    switch (f.type) {
      case 4: {  // SETTINGS
        if (f.flags & 1) { notes.push_back("HTTP/2 SETTINGS ack"); break; }
        std::string s = "HTTP/2 SETTINGS:";
        for (std::size_t i = 0; i + 6 <= pl.size(); i += 6) {
          unsigned id = fmt::be16(b + i);
          std::uint32_t v = fmt::be32(b + i + 2);
          static const char* names[] = {"?", "header_table_size", "enable_push", "max_concurrent_streams", "initial_window_size", "max_frame_size", "max_header_list_size"};
          s += " " + std::string(id < 7 ? names[id] : "id" + std::to_string(id)) + "=" + std::to_string(v);
          if (id == 1) dec[1 - f.dir].setMaxTableSize(v);  // bounds what the peer's encoder may use
        }
        notes.push_back(s);
        break;
      }
      case 1:    // HEADERS
      case 5: {  // PUSH_PROMISE
        std::size_t o = 0, padLen = 0, end = pl.size();
        if (f.flags & 8) { if (pl.empty()) break; padLen = b[0]; o = 1; }
        if (f.type == 1 && (f.flags & 0x20)) o += 5;
        if (f.type == 5) o += 4;
        if (o + padLen > end) break;
        Pending& p = pend[f.dir];
        p.sid = f.sid; p.no = f.no; p.dir = f.dir; p.endStream = f.flags & 1;
        p.block.assign(pl, o, end - o - padLen);
        if (f.flags & 4) finishBlock(p);
        break;
      }
      case 9: {  // CONTINUATION
        Pending& p = pend[f.dir];
        if (p.sid != f.sid) break;
        p.block += pl;
        if (f.flags & 4) finishBlock(p);
        break;
      }
      case 0: {  // DATA
        std::size_t o = 0, padLen = 0;
        if (f.flags & 8) { if (pl.empty()) break; padLen = b[0]; o = 1; }
        if (o + padLen > pl.size()) break;
        std::string body = pl.substr(o, pl.size() - o - padLen);
        streams[f.sid].data[f.dir] += body;
        if (f.dir == 1 && (f.flags & 1)) streams[f.sid].respEnded = true;
        notes.push_back("HTTP/2 stream " + std::to_string(f.sid) + " DATA " + std::to_string(body.size()) + " bytes" + ((f.flags & 1) ? " (end of stream)" : "") +
                        (body.empty() ? "" : ": " + printableHead(body, 100)));
        break;
      }
      case 7:
        notes.push_back("HTTP/2 GOAWAY" + (pl.size() >= 8 ? " last stream " + std::to_string(fmt::be32(b) & 0x7fffffff) + ", error " + std::to_string(fmt::be32(b + 4)) : std::string()));
        break;
      case 3: notes.push_back("HTTP/2 stream " + std::to_string(f.sid) + " RST_STREAM" + (pl.size() >= 4 ? " error " + std::to_string(fmt::be32(b)) : std::string())); break;
      case 6: notes.push_back(std::string("HTTP/2 PING") + ((f.flags & 1) ? " ack" : "")); break;
      default: break;
    }
  }

  for (auto& kv : streams) {
    H2Stream& s = kv.second;
    if (!s.sawReq && !s.sawResp) continue;
    const std::string* method = find(s.req, ":method");
    const std::string* path = find(s.req, ":path");
    const std::string* auth = find(s.req, ":authority");
    if (s.sawReq) requestCreds(s.req, path ? *path : "", s.data[0], s.reqNo, out);
    if (!s.sawResp) continue;
    HttpObject o;
    o.http2 = true;
    o.packetNo = s.respNo;
    o.method = method ? *method : "";
    o.url = path ? *path : "";
    o.host = auth ? *auth : "";
    for (auto& h : s.resp) if (h.first == "set-cookie") noteCookie(h.second, o.host, s.respNo, out);
    if (const std::string* st = find(s.resp, ":status")) o.status = *st;
    if (const std::string* ct = find(s.resp, "content-type")) o.contentType = *ct;
    if (const std::string* ce = find(s.resp, "content-encoding")) o.contentEncoding = *ce;
    decodeBody(o, s.data[1]);
    if (!s.respEnded) o.note += (o.note.empty() ? "" : "; ") + std::string("incomplete: stream did not end in the capture");
    finishObject(o, o.url);
    if (o.method != "HEAD" && !s.data[1].empty()) out.objects.push_back(std::move(o));
  }
}

// looksHttp1Request checks for a request method.
bool looksHttp1Request(const std::string& d) {
  static const char* pre[] = {"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "};
  for (auto p : pre) if (d.compare(0, std::strlen(p), p) == 0) return true;
  return false;
}

}  // namespace

// decodeApplication picks the decoder from the first bytes.
AppDecoded decodeApplication(const DirData& client, const DirData& server) {
  AppDecoded out;
  static const char kPreface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
  if (client.data.compare(0, sizeof kPreface - 1, kPreface) == 0) decodeHttp2(client, server, out);
  else if (looksHttp1Request(client.data) || server.data.compare(0, 7, "HTTP/1.") == 0) decodeHttp1(client, server, 0, out);
  return out;
}

std::string objectFileName(const HttpObject& o) { return o.filename.empty() ? "object" : o.filename; }

}  // namespace aperture
