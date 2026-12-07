// (C) Float64 2016 MIT license
#pragma once
// The public face of the interactive UI: the options it accepts and the one
// function that runs it.

#include <string>

#include "core/intel.hpp"
#include "io/recorder.hpp"

namespace aperture {

struct AppOptions {
  std::string iface;          // -i
  std::string readFile;       // -r
  std::string captureFilter;  // -c
  std::string displayFilter;  // -f
  std::string presetsPath;    // --presets
  std::size_t maxPackets = 200000;
  unsigned ringMb = 64;
  RecorderOptions record;     // -w/-C/-G/-W: write the capture to disk while running
  IntelOptions intel;         // --blocklist / --geoip / --allow-countries
  std::string keylogFile;     // --keylog (default: $SSLKEYLOGFILE)
  bool mouse = true;
  int theme = 0;
};

// Runs the interactive terminal UI.
int runApp(const AppOptions& opt);

}  // namespace aperture
