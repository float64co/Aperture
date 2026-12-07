// (C) Float64 2016 MIT license
#pragma once
// Getting data out of Aperture: packet lists as CSV / JSON / text, and downloaded HTTP objects as files.
#include <string>
#include <vector>

#include "app/appdecode.hpp"
#include "core/store.hpp"

namespace aperture {

// ExportFormat is the layout of an exported packet list.
enum class ExportFormat { Csv, Json, Text };
// Chooses by file extension: .csv, .json, anything else is plain text.
ExportFormat exportFormatFor(const std::string& path);

// Writes the packets currently visible in `store` (optionally only the marked ones). Returns the count, or -1 on error.
long exportPackets(const Store& store, const std::string& path, bool markedOnly, std::string& err);

// Saves each object as <dir>/<NNN>_<filename>. Creates dir if needed. Returns files written, or -1 on error.
long saveObjects(const std::vector<HttpObject>& objects, const std::string& dir, std::string& err, std::uint64_t* bytes = nullptr);

std::string isoTime(TimePoint tp);  // 2026-01-01T12:00:00.123456Z

}  // namespace aperture
