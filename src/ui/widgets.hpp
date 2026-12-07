// (C) Float64 2016 MIT license
#pragma once
// Small ncurses building blocks shared by the views.
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace aperture {

struct StyledLine {
  std::string text;
  int attr = 0;
  std::uint64_t tag = 0;  // returned by Pager when Enter is pressed on this line (0 = not selectable)
};

std::vector<std::string> wrapText(std::string s, int width);  // continuation lines are indented 2 spaces
std::string fmtCount(std::uint64_t v);                        // 1,234,567
std::string fmtBytes(std::uint64_t v);                        // 1.2 MB
std::string fmtDuration(double seconds);                      // 1m 05s

// getch() for every view: returns KEY_RESIZE once LINES/COLS match a resized terminal.
// Resizes are only noticed while this is being called, so don't block in it (use a timeout).
int readKey();

// setBackground names the function that repaints the screen underneath readLine
// and pickList, so they can restore it after a resize. It must not refresh.
void setBackground(std::function<void()> paint);

// Row 0: " Float64 " (white on black) + " Aperture" (+ optional breadcrumb), blue on white to the right edge.
void drawTitleBar(const std::string& crumb = "");

// Scrollable full-screen text view. Rebuilt on resize. Returns the `tag` of the line Enter was pressed on, else 0.
// closeKey, if given, also closes the view (the key that opened it).
// With `selectable`, a cursor moves over lines that have a non-zero tag, starting at startTag if given.
std::uint64_t runPager(const std::string& crumb, const std::function<std::vector<StyledLine>(int width)>& build,
                       bool selectable, const std::string& hint, std::uint64_t startTag = 0, int closeKey = 0);

// One-line editor on the bottom row with history and live validation.
// `validate` returns "" if the text is acceptable, else an error message shown in red (Enter is refused).
// With `words`, Tab completes the word before the cursor from that list.
bool readLine(const std::string& label, std::string& text, std::vector<std::string>& history,
              const std::function<std::string(const std::string&)>& validate = nullptr,
              const std::vector<std::string>* words = nullptr);

// Centered list picker. `refresh` (optional) is called twice a second and may replace the items.
// Returns the chosen index or -1 if cancelled. Drawn white on black, like the menus.
int pickList(const std::string& title, std::vector<std::string> items, int initial,
             const std::function<bool(std::vector<std::string>&)>& refresh = nullptr);

}  // namespace aperture
