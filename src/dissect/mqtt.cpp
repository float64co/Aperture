// (C) Float64 2016 MIT license

// MQTT.

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string>
#include <vector>

#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"

namespace aperture {
namespace dissect {
// analyzeMqtt decodes the MQTT control packet type and, for CONNECT, PUBLISH and
// (UN)SUBSCRIBE, the interesting strings. A CONNECT with a username is recorded
// as a cleartext credential.
bool analyzeMqtt(const u8* d, std::size_t n, PacketInfo& p) {
  if (p.ipProto != 6 || (p.sport != 1883 && p.dport != 1883) || n < 2) return false;
  unsigned type = d[0] >> 4;
  if (type < 1 || type > 14) return false;
  static const char* names[] = {"?", "CONNECT", "CONNACK", "PUBLISH", "PUBACK", "PUBREC", "PUBREL", "PUBCOMP",
                                "SUBSCRIBE", "SUBACK", "UNSUBSCRIBE", "UNSUBACK", "PINGREQ", "PINGRESP", "DISCONNECT"};
  std::size_t pos = 1, rem = 0;
  int shift = 0;
  for (;;) {
    if (pos >= n || shift > 21) return false;
    u8 b = d[pos++];
    rem |= std::size_t(b & 0x7f) << shift;
    shift += 7;
    if (!(b & 0x80)) break;
  }
  p.proto = "MQTT";
  p.summary = names[type];
  field(p, "mqtt.type", std::string(names[type]));
  p.notes.push_back(std::string("MQTT ") + names[type] + "  remaining length " + num(rem));
  auto str = [&](std::size_t& o, std::string& out) {
    if (o + 2 > n) return false;
    std::size_t l = be16(d + o);
    if (o + 2 + l > n) return false;
    out.assign(reinterpret_cast<const char*>(d + o + 2), l);
    o += 2 + l;
    return true;
  };
  std::size_t o = pos;
  if (type == 1) {
    std::string proto, cid;
    if (!str(o, proto) || o + 4 > n) return true;
    unsigned level = d[o], flags = d[o + 1];
    o += 4;
    p.notes.push_back("  protocol " + proto + " level " + num(level));
    if (!str(o, cid)) return true;
    p.notes.push_back("  client id: " + cid);
    std::string tmp, user, pass;
    if ((flags & 0x04) && (!str(o, tmp) || !str(o, tmp))) return true;  // will topic + message
    if (flags & 0x80) { if (!str(o, user)) return true; p.notes.push_back("  username: " + user); }
    if (flags & 0x40) { if (!str(o, pass)) return true; p.notes.push_back("  password sent in cleartext"); }
    if (flags & 0x80) p.credentials.push_back({"MQTT login", user + (flags & 0x40 ? ":" + pass : "")});
  } else if (type == 3) {
    std::string topic;
    if (str(o, topic)) {
      field(p, "mqtt.topic", topic);
      p.notes.push_back("  topic: " + topic);
      p.summary = "PUBLISH " + topic;
      unsigned qos = (d[0] >> 1) & 3;
      if (qos) o += 2;
      if (o < n) {
        std::string payload(reinterpret_cast<const char*>(d + o), std::min<std::size_t>(n - o, 200));
        bool text = std::all_of(payload.begin(), payload.end(), [](char c) { return c >= 0x20 && c < 0x7f; });
        if (text) p.notes.push_back("  payload: " + payload);
        else p.notes.push_back("  payload: " + num(n - o) + " binary bytes");
      }
    }
  } else if (type == 8 || type == 10) {
    o += 2;
    std::string topic;
    if (str(o, topic)) { p.notes.push_back("  topic filter: " + topic); p.summary += " " + topic; }
  }
  return true;
}

}  // namespace dissect
}  // namespace aperture
