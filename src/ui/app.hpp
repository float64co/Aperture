#pragma once
#include <string>

namespace photon {

struct AppOptions {
  std::string iface;          // -i
  std::string readFile;       // -r
  std::string captureFilter;  // -c
  std::string displayFilter;  // -f
  std::string presetsPath;    // --presets
  std::size_t maxPackets = 200000;
  unsigned ringMb = 64;
  bool mouse = true;
  int theme = 0;
};

// Runs the interactive terminal UI.
int runApp(const AppOptions& opt);

}  // namespace photon
