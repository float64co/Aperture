// (C) Float64 2016 MIT license

// Listing network interfaces on Linux, with details read from sysfs.

#include <net/if.h>

#include <fstream>
#include <string>

#include "capture/capture_source.hpp"

namespace aperture {
namespace {

// readLine returns the first line of a file, or "".
std::string readLine(const std::string& path) {
  std::ifstream f(path);
  std::string s;
  std::getline(f, s);
  return s;
}

}  // namespace

// listInterfaces reports state, packet count and MAC address for each one.
std::vector<InterfaceInfo> listInterfaces() {
  std::vector<InterfaceInfo> out;
  struct if_nameindex* list = ::if_nameindex();
  if (!list) return out;
  for (struct if_nameindex* i = list; i->if_index != 0 && i->if_name; ++i) {
    InterfaceInfo info;
    info.name = i->if_name;
    const std::string base = "/sys/class/net/" + info.name + "/";
    std::string state = readLine(base + "operstate");
    info.up = state != "down";
    std::string rx = readLine(base + "statistics/rx_packets");
    if (!rx.empty()) info.rxPackets = std::stoull(rx);
    std::string mac = readLine(base + "address");
    info.description = info.name == "lo" ? "loopback" : mac.empty() ? "" : mac;
    out.push_back(info);
  }
  if_freenameindex(list);
  return out;
}

}  // namespace aperture
