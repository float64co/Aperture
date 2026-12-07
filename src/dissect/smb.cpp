// (C) Float64 2016 MIT license

// SMB1 and SMB2.

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string>
#include <vector>

#include "dissect/common.hpp"
#include "dissect/dissectors.hpp"

namespace aperture {
namespace dissect {
// analyzeSmb names the SMB command. SMB2 and later start with 0xFE "SMB"; the
// obsolete SMB1 starts with 0xFF "SMB".
bool analyzeSmb(const u8* d, std::size_t n, PacketInfo& p) {
  if (p.ipProto != 6 || (p.sport != 445 && p.dport != 445 && p.sport != 139 && p.dport != 139) || n < 8) return false;
  if (d[0] != 0 || !(d[5] == 'S' && d[6] == 'M' && d[7] == 'B') || !(d[4] == 0xff || d[4] == 0xfe)) return false;
  p.proto = "SMB";
  if (d[4] == 0xfe) {
    static const char* cmds[] = {"NEGOTIATE", "SESSION_SETUP", "LOGOFF", "TREE_CONNECT", "TREE_DISCONNECT", "CREATE",
                                 "CLOSE", "FLUSH", "READ", "WRITE", "LOCK", "IOCTL", "CANCEL", "ECHO",
                                 "QUERY_DIRECTORY", "CHANGE_NOTIFY", "QUERY_INFO", "SET_INFO", "OPLOCK_BREAK"};
    if (n < 4 + 24) { p.summary = "SMB2 (truncated)"; return true; }
    unsigned cmd = d[4 + 12] | (unsigned(d[4 + 13]) << 8);
    bool resp = d[4 + 16] & 1;
    std::string name = cmd < 19 ? cmds[cmd] : "cmd " + num(cmd);
    field(p, "smb.command", name);
    p.summary = "SMB2 " + name + (resp ? " response" : " request");
    p.notes.push_back("SMB2 " + name + (resp ? " response" : " request"));
    if (cmd == 1 && !resp) p.notes.push_back("  authentication exchange (NTLM/Kerberos tokens inside)");
  } else {
    p.summary = "SMB1 command 0x" + hex(d[8], 2);
    p.notes.push_back("SMB1 command 0x" + hex(d[8], 2) + "  (legacy, insecure dialect)");
  }
  return true;
}

}  // namespace dissect
}  // namespace aperture
