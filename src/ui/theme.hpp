// (C) Float64 2016 MIT license
#pragma once
// Colour pairs, protocol categories and the selectable themes.

#include <string>

#include "parse/decode.hpp"

namespace aperture {

// Pair numbers the curses colour pairs.
enum Pair {
  kBrand = 1,  // white on black: the "Float64" tag
  kTitle,      // blue on white: title bar
  kGood, kBad, kWarn, kInfo,  // accents: green / red / yellow / cyan
  kMenu,       // white on black: menu bar and drop-downs
  kMarked,     // black on yellow: a marked packet's row
  kMarkedSel,  // white on magenta: a marked row under the cursor
  kCatBase     // per-category pairs follow
};

// Cat groups protocols for row colouring.
enum class Cat { Tcp, Http, Tls, Udp, Dns, Icmp, Arp, Rst, Irc, Other, Count };

Cat categorize(const PacketInfo& i);
const char* catLabel(Cat c);

int themeCount();
const char* themeName(int index);
void applyTheme(int index);  // (re)initialises colour pairs; call after start_color()
int catAttr(Cat c);          // curses attribute for a category in the active theme
inline int rowAttr(const PacketInfo& i) { return catAttr(categorize(i)); }
// markedAttr is the whole-row style of a marked packet, replacing the protocol colour.
int markedAttr(bool selected);

}  // namespace aperture
