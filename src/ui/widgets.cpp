// (C) Float64 2016 MIT license

// The reusable pieces of the interface: title bar, pager, line editor and list
// picker, plus number formatting.
//
// Each interactive widget runs its own loop until dismissed, redrawing from
// scratch so that resizes need no special handling beyond readKey().

#include "ui/widgets.hpp"

#include "ui/curses_compat.hpp"

#include <algorithm>
#include <cstring>
#include <cstdio>
#include <cstring>

#include "ui/theme.hpp"

namespace aperture {

// wrapText breaks at spaces where it can.
std::vector<std::string> wrapText(std::string s, int width) {
  std::vector<std::string> out;
  if (width < 8) { out.push_back(s); return out; }
  const std::size_t W = static_cast<std::size_t>(width);
  while (s.size() > W) {
    std::size_t cut = s.rfind(' ', W);
    if (cut == std::string::npos || cut < W / 3) cut = W;
    out.push_back(s.substr(0, cut));
    std::size_t skip = cut;
    while (skip < s.size() && s[skip] == ' ') ++skip;
    s = "  " + s.substr(skip);
  }
  out.push_back(s);
  return out;
}

// Human-readable counts, sizes and durations.
std::string fmtCount(std::uint64_t v) {
  std::string s = std::to_string(v), out;
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (i && (s.size() - i) % 3 == 0) out += ',';
    out += s[i];
  }
  return out;
}

std::string fmtBytes(std::uint64_t v) {
  static const char* u[] = {"B", "KB", "MB", "GB", "TB"};
  double d = static_cast<double>(v);
  int i = 0;
  while (d >= 1024 && i < 4) { d /= 1024; ++i; }
  char b[32];
  if (i == 0) std::snprintf(b, sizeof b, "%llu B", static_cast<unsigned long long>(v));
  else std::snprintf(b, sizeof b, "%.1f %s", d, u[i]);
  return b;
}

std::string fmtDuration(double s) {
  char b[32];
  s = std::max(0.0, std::min(s, 1e9));  // capture timestamps may be nonsense
  if (s < 1) std::snprintf(b, sizeof b, "%.0f ms", s * 1000);
  else if (s < 60) std::snprintf(b, sizeof b, "%.1f s", s);
  else if (s < 3600) std::snprintf(b, sizeof b, "%dm %02ds", static_cast<int>(s) / 60, static_cast<int>(s) % 60);
  else std::snprintf(b, sizeof b, "%dh %02dm", static_cast<int>(s) / 3600, (static_cast<int>(s) % 3600) / 60);
  return b;
}

namespace {
std::function<void()> gBackground;

// repaintBackground redraws what a popup covers, at the current size.
void repaintBackground() {
  if (gBackground) gBackground();
  touchwin(stdscr);
  wnoutrefresh(stdscr);
}
}  // namespace

void setBackground(std::function<void()> paint) { gBackground = std::move(paint); }

// readKey is the only place that reads the keyboard.
int readKey() {
  const int ch = getch();
#ifdef PDCURSES
  // ncurses follows SIGWINCH by itself; PDCurses (Windows) has to be told to adopt the new size.
  if (ch == KEY_RESIZE || is_termresized()) {
    resize_term(0, 0);
    clearok(curscr, TRUE);
    return KEY_RESIZE;
  }
#endif
  return ch;
}

// drawTitleBar paints row 0.
void drawTitleBar(const std::string& crumb) {
  attron(COLOR_PAIR(kTitle));
  mvhline(0, 0, ' ', COLS);
  mvprintw(0, 0, " Float64  Aperture%s", crumb.empty() ? "" : ("  >  " + crumb).c_str());
  attroff(COLOR_PAIR(kTitle));
  attron(COLOR_PAIR(kBrand));
  mvprintw(0, 0, " Float64 ");
  attroff(COLOR_PAIR(kBrand));
}

// runPager scrolls a list of lines, rebuilding it when the width changes.
std::uint64_t runPager(const std::string& crumb, const std::function<std::vector<StyledLine>(int)>& build,
                       bool selectable, const std::string& hint, std::uint64_t startTag, int closeKey) {
  std::vector<StyledLine> lines = build(COLS);
  int top = 0, cur = 0;
  if (selectable) {
    while (cur < static_cast<int>(lines.size()) && !lines[static_cast<std::size_t>(cur)].tag) ++cur;
    if (cur >= static_cast<int>(lines.size())) cur = 0;
    for (std::size_t i = 0; startTag && i < lines.size(); ++i)
      if (lines[i].tag == startTag) cur = static_cast<int>(i);
  }
  int lastCols = COLS;
  timeout(200);  // not blocking: Windows resizes are found by polling
  for (;;) {
    if (COLS != lastCols) { lines = build(COLS); lastCols = COLS; }
    const int h = LINES - 2, total = static_cast<int>(lines.size());
    if (selectable) {
      cur = std::clamp(cur, 0, std::max(0, total - 1));
      if (cur < top) top = cur;
      if (cur >= top + h) top = cur - h + 1;
    }
    top = std::clamp(top, 0, std::max(0, total - h));
    erase();
    drawTitleBar(crumb);
    for (int i = 0; i < h && top + i < total; ++i) {
      const StyledLine& l = lines[static_cast<std::size_t>(top + i)];
      int attr = l.attr | ((selectable && top + i == cur) ? A_REVERSE : 0);
      attron(attr);
      if (selectable && top + i == cur) mvhline(1 + i, 0, ' ', COLS);
      mvprintw(1 + i, 0, "%.*s", COLS, l.text.c_str());
      attroff(attr);
    }
    attron(A_DIM);
    mvprintw(LINES - 1, 0, " %s", hint.c_str());
    if (total > h) mvprintw(LINES - 1, std::max(0, COLS - 14), " %d-%d/%d ", top + 1, std::min(total, top + h), total);
    attroff(A_DIM);
    refresh();

    int ch = readKey();
    if (closeKey && ch == closeKey) { timeout(100); return 0; }
    MEVENT me;
    switch (ch) {
      case 'q': case 27: case KEY_BACKSPACE: case 127: case 8: case KEY_F(1): timeout(100); return 0;
      case '\n': case KEY_ENTER:
        if (selectable && total) { std::uint64_t t = lines[static_cast<std::size_t>(cur)].tag; if (t) { timeout(100); return t; } }
        else { timeout(100); return 0; }
        break;
      case KEY_DOWN: case 'j':
        if (selectable) { int n = cur + 1; while (n < total && !lines[static_cast<std::size_t>(n)].tag) ++n; if (n < total) cur = n; }
        else ++top;
        break;
      case KEY_UP: case 'k':
        if (selectable) { int n = cur - 1; while (n >= 0 && !lines[static_cast<std::size_t>(n)].tag) --n; if (n >= 0) cur = n; }
        else --top;
        break;
      case KEY_NPAGE: case ' ': top += h - 1; cur += h - 1; break;
      case KEY_PPAGE: case 'b': top -= h - 1; cur -= h - 1; break;
      case KEY_HOME: case 'g': top = 0; cur = 0; break;
      case KEY_END: case 'G': top = total; cur = total - 1; break;
      case KEY_MOUSE:
        if (getmouse(&me) == OK) {
          if (me.bstate & BUTTON4_PRESSED) { top -= 3; cur -= 3; }
          else if (me.bstate & BUTTON5_PRESSED) { top += 3; cur += 3; }
          else if (selectable && (me.bstate & (BUTTON1_CLICKED | BUTTON1_PRESSED)) && me.y >= 1 && me.y <= h) {
            int idx = top + me.y - 1;
            if (idx < total && lines[static_cast<std::size_t>(idx)].tag) cur = idx;
          }
        }
        break;
      default: break;
    }
  }
}

// readLine edits one line on the bottom row. It returns false if cancelled, and
// leaves text unchanged.
bool readLine(const std::string& label, std::string& text, std::vector<std::string>& history,
              const std::function<std::string(const std::string&)>& validate, const std::vector<std::string>* words) {
  std::string buf = text;
  std::string choices;  // shown after an ambiguous Tab, until the next key
  std::size_t pos = buf.size();
  int hist = static_cast<int>(history.size());
  std::string saved;
  curs_set(1);
  timeout(200);  // not blocking: Windows resizes are found by polling
  bool accepted = false;
  for (;;) {
    std::string err = validate ? validate(buf) : "";
    const int y = LINES - 1;
    attron(COLOR_PAIR(kTitle));
    mvhline(y, 0, ' ', COLS);
    mvprintw(y, 0, " %s ", label.c_str());
    attroff(COLOR_PAIR(kTitle));
    int x0 = static_cast<int>(label.size()) + 3;
    int room = std::max(1, COLS - x0 - 1);
    std::size_t start = pos > static_cast<std::size_t>(room - 1) ? pos - static_cast<std::size_t>(room - 1) : 0;
    mvprintw(y, x0, "%-*.*s", room, room, buf.substr(start).c_str());
    if (!err.empty()) {
      std::string e = " " + err + " ";
      int ex = std::max(x0 + 1, COLS - static_cast<int>(e.size()));
      attron(COLOR_PAIR(kBad) | A_BOLD);
      mvprintw(y, ex, "%.*s", COLS - ex, e.c_str());
      attroff(COLOR_PAIR(kBad) | A_BOLD);
    } else if (validate && !buf.empty()) {
      attron(COLOR_PAIR(kGood));
      mvprintw(y, COLS - 3, "ok");
      attroff(COLOR_PAIR(kGood));
    }
    if (!choices.empty()) {
      attron(COLOR_PAIR(kTitle));
      mvhline(y - 1, 0, ' ', COLS);
      mvprintw(y - 1, 0, "%.*s", COLS, choices.c_str());
      attroff(COLOR_PAIR(kTitle));
    }
    move(y, x0 + static_cast<int>(pos - start));
    refresh();

    int ch = readKey();
    if (ch == KEY_RESIZE) { repaintBackground(); continue; }
    if (!choices.empty() && ch != ERR) { choices.clear(); repaintBackground(); }
    if (ch == '\t' && words) {
      std::size_t from = pos;
      while (from > 0 && !std::strchr(" ()!&|<>=\"", buf[from - 1])) --from;
      const std::string stem = buf.substr(from, pos - from);
      std::string common;
      std::vector<const std::string*> found;
      for (const std::string& w : *words) {
        if (stem.empty() || w.compare(0, stem.size(), stem) != 0) continue;
        if (found.empty()) common = w;
        std::size_t k = 0;
        while (k < common.size() && k < w.size() && common[k] == w[k]) ++k;
        common.resize(k);
        found.push_back(&w);
      }
      if (found.empty()) { flash(); continue; }
      if (found.size() == 1) common += ' ';
      else if (common.size() == stem.size())
        for (const std::string* w : found) choices += " " + *w;
      buf.replace(from, stem.size(), common);
      pos = from + common.size();
      continue;
    }
    // Backspace is Esc everywhere, except that here it deletes while there is
    // something to delete.
    if (ch == 27 || ((ch == KEY_BACKSPACE || ch == 127 || ch == 8) && buf.empty())) break;
    if (ch == '\n' || ch == KEY_ENTER) {
      if (!validate || validate(buf).empty()) { accepted = true; break; }
      flash();
      continue;
    }
    switch (ch) {
      case KEY_LEFT: if (pos) --pos; break;
      case KEY_RIGHT: if (pos < buf.size()) ++pos; break;
      case KEY_HOME: case 1: pos = 0; break;
      case KEY_END: case 5: pos = buf.size(); break;
      case 21: buf.clear(); pos = 0; break;  // Ctrl-U
      case 23: {                              // Ctrl-W: delete previous word
        std::size_t e = pos;
        while (e > 0 && buf[e - 1] == ' ') --e;
        while (e > 0 && buf[e - 1] != ' ') --e;
        buf.erase(e, pos - e);
        pos = e;
        break;
      }
      case KEY_BACKSPACE: case 127: case 8: if (pos) { buf.erase(pos - 1, 1); --pos; } break;
      case KEY_DC: if (pos < buf.size()) buf.erase(pos, 1); break;
      case KEY_UP:
        if (hist > 0) { if (hist == static_cast<int>(history.size())) saved = buf; --hist; buf = history[static_cast<std::size_t>(hist)]; pos = buf.size(); }
        break;
      case KEY_DOWN:
        if (hist < static_cast<int>(history.size())) {
          ++hist;
          buf = hist == static_cast<int>(history.size()) ? saved : history[static_cast<std::size_t>(hist)];
          pos = buf.size();
        }
        break;
      default:
        if (ch >= 32 && ch < 127) { buf.insert(pos, 1, static_cast<char>(ch)); ++pos; }
    }
  }
  curs_set(0);
  timeout(100);
  if (accepted) {
    text = buf;
    if (!buf.empty() && (history.empty() || history.back() != buf)) history.push_back(buf);
  }
  return accepted;
}

// pickList shows a centred box of choices.
int pickList(const std::string& title, std::vector<std::string> items, int initial,
             const std::function<bool(std::vector<std::string>&)>& refresh) {
  int sel = std::clamp(initial, 0, std::max(0, static_cast<int>(items.size()) - 1)), top = 0;
  timeout(500);
  int result = -1;
  for (;;) {
    const int n = static_cast<int>(items.size());
    int w = static_cast<int>(title.size()) + 6;
    for (auto& s : items) w = std::max(w, static_cast<int>(s.size()) + 4);
    w = std::min(w, COLS - 2);
    const int h = std::min(n + 4, LINES - 2), rows = h - 4;
    const int y = std::max(0, (LINES - h) / 2), x = std::max(0, (COLS - w) / 2);
    if (sel < top) top = sel;
    if (sel >= top + rows) top = sel - rows + 1;
    WINDOW* win = newwin(h, w, y, x);
    wbkgd(win, COLOR_PAIR(kTitle));
    box(win, 0, 0);
    wattron(win, A_BOLD);
    mvwprintw(win, 0, 2, " %.*s ", w - 6, title.c_str());
    wattroff(win, A_BOLD);
    for (int i = 0; i < rows && top + i < n; ++i) {
      if (top + i == sel) wattron(win, A_REVERSE);
      mvwprintw(win, 2 + i, 1, " %-*.*s", w - 3, w - 3, items[static_cast<std::size_t>(top + i)].c_str());
      if (top + i == sel) wattroff(win, A_REVERSE);
    }
    mvwprintw(win, h - 1, 2, " Enter select   q cancel ");
    wrefresh(win);
    delwin(win);

    int ch = readKey();
    if (ch == KEY_RESIZE) { repaintBackground(); top = 0; continue; }
    if (ch == ERR) { if (refresh && refresh(items)) {} continue; }
    if (ch == 'q' || ch == 27 || ch == KEY_BACKSPACE || ch == 127 || ch == 8) break;
    if (ch == '\n' || ch == KEY_ENTER) { result = n ? sel : -1; break; }
    if (ch == KEY_DOWN || ch == 'j') sel = std::min(sel + 1, n - 1);
    else if (ch == KEY_UP || ch == 'k') sel = std::max(sel - 1, 0);
    else if (ch == KEY_NPAGE) sel = std::min(sel + rows, n - 1);
    else if (ch == KEY_PPAGE) sel = std::max(sel - rows, 0);
    else if (ch == KEY_HOME || ch == 'g') sel = 0;
    else if (ch == KEY_END || ch == 'G') sel = n - 1;
  }
  timeout(100);
  touchwin(stdscr);
  return result;
}

}  // namespace aperture
