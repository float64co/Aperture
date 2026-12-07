// (C) Float64 2016 MIT license

// Writing packet lists and HTTP objects to disk. Everything written here came
// from the network, so each format neutralises what could be dangerous in it.

#include "core/export.hpp"

#include <cctype>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>

#include "parse/format.hpp"

namespace aperture {
namespace {

// csvField quotes a value and defuses spreadsheet formulas and control codes.
std::string csvField(const std::string& raw) {
  const std::string s = fmt::printable(raw);
  bool quote = s.find_first_of(",\"\r\n") != std::string::npos;
  // Spreadsheets run text starting with = + - @ as formulas; neutralise that for untrusted packet text.
  bool formula = !s.empty() && (s[0] == '=' || s[0] == '+' || s[0] == '-' || s[0] == '@');
  std::string out = formula ? "'" + s : s;
  if (!quote && !formula) return out;
  std::string q = "\"";
  for (char c : out) { if (c == '"') q += '"'; q += c; }
  return q + "\"";
}

// jsonStr escapes arbitrary bytes into a JSON string. Bytes above ASCII are
// written as \u00XX, so the output is valid whatever the input was.
std::string jsonStr(const std::string& s) {
  std::string o = "\"";
  for (unsigned char c : s) {
    switch (c) {
      case '"': o += "\\\""; break;
      case '\\': o += "\\\\"; break;
      case '\n': o += "\\n"; break;
      case '\r': o += "\\r"; break;
      case '\t': o += "\\t"; break;
      default:
        if (c < 0x20 || c >= 0x7f) { char b[8]; std::snprintf(b, sizeof b, c < 0x20 ? "\\u%04x" : "\\u00%02x", c); o += b; }
        else o += static_cast<char>(c);
    }
  }
  return o + "\"";
}

// jsonArr renders a list of strings.
std::string jsonArr(const std::vector<std::string>& v) {
  std::string o = "[";
  for (std::size_t i = 0; i < v.size(); ++i) o += (i ? "," : "") + jsonStr(v[i]);
  return o + "]";
}

// safeName reduces a server-chosen file name to harmless characters, so it
// cannot contain a path or create a hidden file.
std::string safeName(const std::string& s) {
  std::string o;
  for (char c : s) o += (std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '-' || c == '_') ? c : '_';
  if (o.empty() || o[0] == '.') o = "_" + o;
  return o.size() > 100 ? o.substr(0, 100) : o;
}

}  // namespace

// exportFormatFor picks a format from the file extension.
ExportFormat exportFormatFor(const std::string& path) {
  auto dot = path.rfind('.');
  std::string ext = dot == std::string::npos ? "" : path.substr(dot);
  for (auto& c : ext) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return ext == ".csv" ? ExportFormat::Csv : ext == ".json" ? ExportFormat::Json : ExportFormat::Text;
}

// isoTime formats a time in UTC with microseconds.
std::string isoTime(TimePoint tp) {
  auto us = std::chrono::duration_cast<std::chrono::microseconds>(tp.time_since_epoch()).count();
  std::time_t t = static_cast<std::time_t>(us / 1000000);
  long frac = static_cast<long>(us % 1000000);
  if (frac < 0) { frac += 1000000; --t; }
  std::tm* g = std::gmtime(&t);
  char b[64];
  std::snprintf(b, sizeof b, "%04d-%02d-%02dT%02d:%02d:%02d.%06ldZ", g->tm_year + 1900, g->tm_mon + 1, g->tm_mday, g->tm_hour, g->tm_min, g->tm_sec, frac);
  return b;
}

// exportPackets writes the visible packets.
long exportPackets(const Store& store, const std::string& path, bool markedOnly, std::string& err) {
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  if (!out) { err = "cannot write " + path; return -1; }
  const ExportFormat format = exportFormatFor(path);
  long n = 0;
  if (format == ExportFormat::Csv) out << "no,time,src,dst,sport,dport,proto,length,summary,flow,expert,comment,sni\n";
  if (format == ExportFormat::Json) out << "[\n";
  for (std::uint64_t no : store.visible()) {
    const Captured* c = store.find(no);
    if (!c || (markedOnly && !c->marked)) continue;
    const PacketInfo& i = c->info;
    std::string expert;
    for (auto& e : c->expert) expert += (expert.empty() ? "" : "; ") + e;
    switch (format) {
      case ExportFormat::Csv:
        out << c->no << ',' << isoTime(c->raw.ts) << ',' << csvField(i.src) << ',' << csvField(i.dst) << ',' << (i.hasPorts ? std::to_string(i.sport) : "") << ','
            << (i.hasPorts ? std::to_string(i.dport) : "") << ',' << csvField(i.proto) << ',' << c->raw.wireLen << ',' << csvField(i.summary) << ',' << c->flowId << ','
            << csvField(expert) << ',' << csvField(c->raw.comment) << ',' << csvField(i.sni) << '\n';
        break;
      case ExportFormat::Json:
        out << (n ? ",\n" : "") << "  {\"no\":" << c->no << ",\"time\":" << jsonStr(isoTime(c->raw.ts)) << ",\"src\":" << jsonStr(i.src) << ",\"dst\":" << jsonStr(i.dst)
            << ",\"sport\":" << (i.hasPorts ? std::to_string(i.sport) : "null") << ",\"dport\":" << (i.hasPorts ? std::to_string(i.dport) : "null")
            << ",\"proto\":" << jsonStr(i.proto) << ",\"length\":" << c->raw.wireLen << ",\"summary\":" << jsonStr(i.summary) << ",\"flow\":" << c->flowId
            << ",\"expert\":" << jsonArr(c->expert) << ",\"comment\":" << jsonStr(c->raw.comment) << ",\"sni\":" << jsonStr(i.sni)
            << ",\"analysis\":" << jsonArr(i.notes) << ",\"text\":" << jsonArr(i.strings) << "}";
        break;
      case ExportFormat::Text: {
        std::string a = i.src, b = i.dst;
        if (i.hasPorts) { a += ":" + std::to_string(i.sport); b += ":" + std::to_string(i.dport); }
        char head[160];
        std::snprintf(head, sizeof head, "%6llu %s %-24s %-24s %-7s %5u ", static_cast<unsigned long long>(c->no), isoTime(c->raw.ts).c_str(), a.c_str(), b.c_str(), i.proto.c_str(), c->raw.wireLen);
        out << fmt::printable(head + i.summary + (c->raw.comment.empty() ? "" : "   // " + c->raw.comment)) << '\n';
        break;
      }
    }
    ++n;
  }
  if (format == ExportFormat::Json) out << "\n]\n";
  if (!out) { err = "write failed: " + path; return -1; }
  return n;
}

// saveObjects writes each object under a numbered, sanitised name.
long saveObjects(const std::vector<HttpObject>& objects, const std::string& dir, std::string& err, std::uint64_t* bytes) {
  namespace fs = std::filesystem;
  std::error_code ec;
  fs::create_directories(dir, ec);
  if (ec) { err = "cannot create " + dir + ": " + ec.message(); return -1; }
  long n = 0;
  std::uint64_t total = 0;
  for (std::size_t k = 0; k < objects.size(); ++k) {
    char prefix[32];
    std::snprintf(prefix, sizeof prefix, "%03zu_", k + 1);
    fs::path p = fs::path(dir) / (std::string(prefix) + safeName(objectFileName(objects[k])));
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    if (!f) { err = "cannot write " + p.string(); return -1; }
    f.write(objects[k].body.data(), static_cast<std::streamsize>(objects[k].body.size()));
    total += objects[k].body.size();
    ++n;
  }
  if (bytes) *bytes = total;
  return n;
}

}  // namespace aperture
