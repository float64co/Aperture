// (C) Float64 2016 MIT license

// IRC, including IRCv3 message tags.

#include <cctype>
#include <string>
#include <vector>

#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"

namespace aperture {
namespace dissect {
namespace {

// IrcLine is one IRC message split into its optional ":prefix", the command and
// the rest.
struct IrcLine {
  std::string prefix, cmd, params;
};

// parseIrcLine splits a line and accepts it only if the command is a numeric
// reply or a known verb. Being strict avoids calling every text protocol IRC.
bool parseIrcLine(const std::string& line0, IrcLine& out) {
  std::string line = line0;
  if (!line.empty() && line[0] == '@') {  // IRCv3 message tags
    std::size_t sp = line.find(' ');
    if (sp == std::string::npos) return false;
    line = line.substr(sp + 1);
  }
  static const char* known[] = {
      "NICK", "USER", "PASS", "JOIN", "PART", "PRIVMSG", "NOTICE", "PING", "PONG", "QUIT", "MODE", "TOPIC",
      "KICK", "INVITE", "WHO", "WHOIS", "WHOWAS", "LIST", "NAMES", "CAP", "AUTHENTICATE", "ERROR", "AWAY",
      "OPER", "KILL", "USERHOST", "ISON", "MOTD", "LUSERS", "VERSION", "STATS", "TIME", "NICKSERV", "CHANSERV"};
  std::size_t pos = 0;
  out = {};
  if (!line.empty() && line[0] == ':') {
    std::size_t sp = line.find(' ');
    if (sp == std::string::npos || sp < 2) return false;
    out.prefix = line.substr(1, sp - 1);
    pos = sp + 1;
  }
  std::size_t sp = line.find(' ', pos);
  out.cmd = line.substr(pos, sp == std::string::npos ? std::string::npos : sp - pos);
  if (sp != std::string::npos) out.params = line.substr(sp + 1);
  if (out.cmd.size() == 3 && std::isdigit(static_cast<unsigned char>(out.cmd[0])) &&
      std::isdigit(static_cast<unsigned char>(out.cmd[1])) && std::isdigit(static_cast<unsigned char>(out.cmd[2])))
    return true;
  for (auto k : known) if (out.cmd == k) return true;
  return false;
}

// ircNumeric explains the common three-digit server replies.
std::string ircNumeric(const std::string& c) {
  static const struct { const char* n; const char* d; } t[] = {
      {"001", "welcome: registration complete"}, {"002", "server host/version info"}, {"003", "server creation date"},
      {"004", "server capabilities"}, {"005", "server feature list"}, {"251", "user statistics"},
      {"315", "end of WHO list"}, {"322", "channel list entry"}, {"323", "end of channel list"},
      {"332", "channel topic"}, {"353", "channel member list (NAMES)"}, {"366", "end of NAMES list"},
      {"372", "message of the day"}, {"375", "start of MOTD"}, {"376", "end of MOTD"},
      {"401", "no such nick/channel"}, {"403", "no such channel"}, {"421", "unknown command"},
      {"433", "nickname already in use"}, {"451", "not registered yet"}, {"464", "password incorrect"},
      {"473", "cannot join (invite only)"}, {"474", "cannot join (banned)"}, {"475", "cannot join (bad key)"}};
  for (auto& e : t) if (c == e.n) return e.d;
  return "numeric reply";
}

// nickOf extracts the nickname from a "nick!user@host" prefix.
std::string nickOf(const std::string& prefix) { return prefix.substr(0, prefix.find('!')); }

}  // namespace

// Every non-empty line must parse as IRC, otherwise this is not IRC.
bool analyzeIrc(const u8* d, std::size_t n, PacketInfo& p) {
  if (n < 5) return false;
  std::string s(reinterpret_cast<const char*>(d), std::min<std::size_t>(n, 4096));
  std::vector<IrcLine> lines;
  std::size_t pos = 0;
  while (pos < s.size()) {
    std::size_t e = s.find('\n', pos);
    std::string line = s.substr(pos, e == std::string::npos ? std::string::npos : e - pos);
    pos = e == std::string::npos ? s.size() : e + 1;
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line.empty()) continue;
    IrcLine l;
    if (!parseIrcLine(line, l)) return false;
    lines.push_back(l);
  }
  if (lines.empty()) return false;

  p.proto = "IRC";
  p.notes.push_back("IRC " + std::to_string(lines.size()) + " message(s) (cleartext!)");
  bool server = !lines[0].prefix.empty();
  p.notes.push_back(server ? "  looks like server -> client" : "  looks like client -> server");
  int shown = 0;
  for (auto& l : lines) {
    if (shown++ >= 15) { p.notes.push_back("  ... " + std::to_string(lines.size() - 15) + " more"); break; }
    std::string who = l.prefix.empty() ? "" : nickOf(l.prefix);
    std::size_t colon = l.params.find(" :");
    std::string target = l.params.substr(0, colon);
    std::string text = colon == std::string::npos ? (l.params.rfind(':', 0) == 0 ? l.params.substr(1) : "") : l.params.substr(colon + 2);
    std::string d;
    if (l.cmd == "PRIVMSG" || l.cmd == "NOTICE") {
      bool chan = !target.empty() && (target[0] == '#' || target[0] == '&');
      if (!chan && upper(text).rfind("IDENTIFY ", 0) == 0) p.credentials.push_back({"IRC NickServ IDENTIFY", text.substr(9)});
      d = (who.empty() ? "" : who + " ") + (l.cmd == "NOTICE" ? "notice" : chan ? "says" : "private message") + " -> " + target + ": " + text;
    } else if (l.cmd == "JOIN") d = (who.empty() ? "" : who + " ") + "joins " + (text.empty() ? l.params : text);
    else if (l.cmd == "PART") d = (who.empty() ? "" : who + " ") + "leaves " + target;
    else if (l.cmd == "QUIT") d = (who.empty() ? "" : who + " ") + "quits: " + text;
    else if (l.cmd == "NICK") d = (who.empty() ? "" : who + " ") + "nickname -> " + (text.empty() ? l.params : text);
    else if (l.cmd == "USER") d = "registers username: " + l.params;
    else if (l.cmd == "PASS") { d = "PASSWORD SENT IN CLEARTEXT: " + l.params; p.credentials.push_back({"IRC server password", l.params}); }
    else if (l.cmd == "PING" || l.cmd == "PONG") d = "keepalive token " + (text.empty() ? l.params : text);
    else if (l.cmd == "TOPIC") d = "topic of " + target + ": " + text;
    else if (l.cmd == "MODE") d = "mode change: " + l.params;
    else if (l.cmd == "KICK") d = "kick: " + l.params;
    else if (l.cmd.size() == 3 && std::isdigit(static_cast<unsigned char>(l.cmd[0]))) d = l.cmd + " " + ircNumeric(l.cmd) + ": " + (text.empty() ? l.params : text);
    else d = l.params;
    field(p, "irc.command", l.cmd);
    p.notes.push_back("  " + l.cmd + "  " + d);
  }
  p.summary = lines[0].cmd + " " + lines[0].params;
  if (lines.size() > 1) p.summary += "  (+" + std::to_string(lines.size() - 1) + " more)";
  return true;
}

}  // namespace dissect
}  // namespace aperture
