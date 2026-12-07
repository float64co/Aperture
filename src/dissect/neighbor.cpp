// (C) Float64 2016 MIT license

// Switch and router announcements, which are not IP: LLDP and CDP.

#include <string>

#include "dissect/ber.hpp"
#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"

namespace aperture {
namespace dissect {

namespace {

// text reads the rest of a value as a printable string.
std::string text(Reader v) { return v.str(v.left() < 200 ? v.left() : 200); }

void note(PacketInfo& p, const char* name, const char* label, const std::string& value) {
  field(p, name, value);
  p.notes.push_back(std::string("  ") + label + ": " + value);
}

}  // namespace

bool analyzeLldp(const u8* d, std::size_t n, PacketInfo& p) {
  Reader r(d, n);
  p.proto = "LLDP";
  p.notes.push_back("LLDP: a neighbouring device describing itself");
  std::string system, port;
  for (int i = 0; i < 64 && r.left() >= 2; ++i) {
    const unsigned head = r.u16(), type = head >> 9;
    Reader v = r.sub(head & 0x1ff);
    if (type == 0) break;
    if (type == 1 || type == 2) {
      const unsigned subtype = v.u8();
      std::string id;
      const bool mac = (type == 1 && subtype == 4) || (type == 2 && subtype == 3);
      if (mac && v.left() >= 6) id = fmtMac(v.take(6));
      else id = text(v);
      if (type == 2) port = id;
      note(p, type == 1 ? "lldp.chassis" : "lldp.port", type == 1 ? "chassis" : "port", id);
    } else if (type == 4) note(p, "lldp.portdesc", "port description", text(v));
    else if (type == 5) { system = text(v); note(p, "lldp.system", "system name", system); }
    else if (type == 6) note(p, "lldp.description", "system description", text(v));
  }
  p.summary = (system.empty() ? "announcement" : system) + (port.empty() ? "" : "  port " + port);
  return true;
}

bool analyzeCdp(const u8* d, std::size_t n, PacketInfo& p) {
  Reader r(d, n);
  const unsigned version = r.u8();
  r.skip(3);  // hold time, checksum
  if (!r.ok() || version < 1 || version > 2) return false;
  p.proto = "CDP";
  p.notes.push_back("CDP: a Cisco neighbour describing itself");
  std::string device, port;
  for (int i = 0; i < 64 && r.left() >= 4; ++i) {
    const unsigned type = r.u16(), len = r.u16();
    if (len < 4) break;
    Reader v = r.sub(len - 4);
    if (type == 1) { device = text(v); note(p, "cdp.device", "device", device); }
    else if (type == 3) { port = text(v); note(p, "cdp.port", "port", port); }
    else if (type == 5) note(p, "cdp.software", "software", text(v));
    else if (type == 6) note(p, "cdp.platform", "platform", text(v));
  }
  p.summary = (device.empty() ? "announcement" : device) + (port.empty() ? "" : "  port " + port);
  return true;
}

}  // namespace dissect
}  // namespace aperture
