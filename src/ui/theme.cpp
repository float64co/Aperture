// (C) Float64 2016 MIT license

// Colour themes. A theme assigns a colour and weight to each protocol category.

#include "ui/theme.hpp"

#include "ui/curses_compat.hpp"

namespace aperture {
namespace {

// Style and Theme are the table's row types.
struct Style { short fg; int attr; };
struct Theme { const char* name; Style cat[static_cast<int>(Cat::Count)]; };

// Order follows enum Cat: Tcp Http Tls Udp Dns Icmp Arp Rst Irc Other.
const Theme kThemes[] = {
    {"default",
     {{COLOR_GREEN, 0}, {COLOR_GREEN, A_BOLD}, {COLOR_MAGENTA, A_BOLD}, {COLOR_CYAN, 0}, {COLOR_CYAN, A_BOLD},
      {COLOR_YELLOW, 0}, {COLOR_MAGENTA, 0}, {COLOR_RED, A_BOLD}, {COLOR_BLUE, A_BOLD}, {-1, 0}}},
    // No red/green pairs; categories also differ in weight/underline so hue is never the only cue.
    {"colorblind-safe",
     {{COLOR_CYAN, 0}, {COLOR_CYAN, A_BOLD}, {COLOR_YELLOW, A_BOLD}, {-1, 0}, {-1, A_BOLD},
      {COLOR_MAGENTA, 0}, {COLOR_YELLOW, 0}, {COLOR_MAGENTA, A_BOLD | A_UNDERLINE}, {COLOR_BLUE, A_BOLD}, {-1, A_DIM}}},
    {"monochrome",
     {{-1, 0}, {-1, A_BOLD}, {-1, A_BOLD | A_UNDERLINE}, {-1, A_DIM}, {-1, A_DIM | A_UNDERLINE},
      {-1, A_UNDERLINE}, {-1, A_DIM | A_BOLD}, {-1, A_BOLD | A_UNDERLINE}, {-1, A_BOLD | A_DIM}, {-1, 0}}},
};

int gActive = 0;

}  // namespace

// categorize picks a packet's category. A TCP reset stands out on its own.
Cat categorize(const PacketInfo& i) {
  const std::string& p = i.proto;
  if (p == "TCP") return (i.tcpFlags & 0x04) ? Cat::Rst : Cat::Tcp;
  if (p == "HTTP" || p == "SSH" || p == "HTTP2" || p == "FTP" || p == "SMTP" || p == "POP3" || p == "IMAP" || p == "Telnet" || p == "SMB" || p == "MQTT") return Cat::Http;
  if (p == "TLS" || p == "QUIC") return Cat::Tls;
  if (p == "UDP" || p == "NTP" || p == "SSDP") return Cat::Udp;
  if (p == "DNS" || p == "mDNS" || p == "DHCP") return Cat::Dns;
  if (p == "ICMP" || p == "ICMPv6") return Cat::Icmp;
  if (p == "ARP") return Cat::Arp;
  if (p == "IRC") return Cat::Irc;
  return Cat::Other;
}

// catLabel names a category in the legend.
const char* catLabel(Cat c) {
  static const char* n[] = {"TCP", "HTTP/apps", "TLS/QUIC", "UDP", "DNS/DHCP", "ICMP", "ARP", "RST", "IRC", "other"};
  return n[static_cast<int>(c)];
}

// themeCount and themeName describe the table below.
int themeCount() { return static_cast<int>(sizeof kThemes / sizeof *kThemes); }
const char* themeName(int i) { return kThemes[i % themeCount()].name; }

// applyTheme (re)defines the colour pairs.
void applyTheme(int index) {
  gActive = index % themeCount();
  init_pair(kBrand, COLOR_WHITE, COLOR_BLACK);
  init_pair(kTitle, COLOR_BLUE, COLOR_WHITE);
  init_pair(kGood, COLOR_GREEN, -1);
  init_pair(kBad, COLOR_RED, -1);
  init_pair(kWarn, COLOR_YELLOW, -1);
  init_pair(kInfo, COLOR_CYAN, -1);
  init_pair(kMenu, COLOR_WHITE, COLOR_BLACK);
  init_pair(kMarked, COLOR_BLACK, COLOR_YELLOW);
  init_pair(kMarkedSel, COLOR_WHITE, COLOR_MAGENTA);
  for (int c = 0; c < static_cast<int>(Cat::Count); ++c)
    init_pair(static_cast<short>(kCatBase + c), kThemes[gActive].cat[c].fg, -1);
}

// markedAttr keeps to weight and underline in the monochrome theme.
int markedAttr(bool selected) {
  if (gActive == 2) return A_REVERSE | A_UNDERLINE | (selected ? A_BOLD : 0);
  return COLOR_PAIR(selected ? kMarkedSel : kMarked) | (selected ? A_BOLD : 0);
}

// catAttr is the attribute for a category in the active theme.
int catAttr(Cat c) {
  const Style& s = kThemes[gActive].cat[static_cast<int>(c)];
  return COLOR_PAIR(kCatBase + static_cast<int>(c)) | s.attr;
}

}  // namespace aperture
