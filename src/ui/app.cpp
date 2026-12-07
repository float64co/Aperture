// (C) Float64 2016 MIT license

// The interactive application: the packet list, the detail pane, the menus and
// the other screens.
//
// All drawing and all access to the Store happen on this one thread. Capture runs
// on the Session's thread and is drained a little at a time by pump(), so the
// keyboard stays responsive even when packets pour in.
//
// The main screen, top to bottom: title bar, menu bar, filter and status line,
// column headings, packet list, legend, then the detail and analysis pane, and a
// hint line. It is redrawn in full each time; curses sends only the differences
// to the terminal.

#include "ui/app.hpp"

#include "ui/curses_compat.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <functional>
#include <fstream>
#include <map>

#include "core/store.hpp"
#include "core/triage.hpp"
#include "dissect/dissectors.hpp"
#include "parse/format.hpp"
#include "core/export.hpp"
#include "core/flow_analysis.hpp"
#include "core/intel_setup.hpp"
#include "core/stream.hpp"
#include "filter/filter.hpp"
#include "io/pcap_io.hpp"
#include "net/resolver.hpp"
#include "parse/decode.hpp"
#include "session/session.hpp"
#include "ui/theme.hpp"
#include "ui/widgets.hpp"

namespace aperture {
namespace {

using SteadyClock = std::chrono::steady_clock;

// Column formatting helpers.
std::string pad(const std::string& s, int w) {
  if (w <= 0) return "";
  if (static_cast<int>(s.size()) > w) return s.substr(0, static_cast<std::size_t>(w));
  return s + std::string(static_cast<std::size_t>(w) - s.size(), ' ');
}
std::string padL(const std::string& s, int w) {
  if (static_cast<int>(s.size()) >= w) return s.substr(s.size() - static_cast<std::size_t>(w));
  return std::string(static_cast<std::size_t>(w) - s.size(), ' ') + s;
}

// Time formatting for the three time modes.
std::string fmtClock(TimePoint tp) {
  std::time_t t = std::chrono::system_clock::to_time_t(tp);
  auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(tp.time_since_epoch()).count() % 1000;
  char b[32], out[48];
  std::strftime(b, sizeof b, "%H:%M:%S", std::localtime(&t));
  std::snprintf(out, sizeof out, "%s.%03d", b, static_cast<int>(ms < 0 ? ms + 1000 : ms));
  return out;
}

double secsBetween(TimePoint a, TimePoint b) { return std::chrono::duration<double>(b - a).count(); }

std::string fmtSecs(double s) {
  char b[32];
  std::snprintf(b, sizeof b, "%.6f", s);
  return b;
}

// defaultSaveName proposes a timestamped file name.
std::string defaultSaveName() {
  std::time_t t = std::time(nullptr);
  char b[64];
  std::strftime(b, sizeof b, "aperture-%Y%m%d-%H%M%S.pcap", std::localtime(&t));
  return b;
}

// readable reports whether a file can be opened.
bool readable(const std::string& p) { return !p.empty() && std::ifstream(p).good(); }

enum class View { Packets, Flows };

// App holds all UI state: the capture it is showing, what is selected, and the
// view settings.
//
// The selection is remembered as a capture number rather than a row, so that it
// stays on the same packet while filtering and eviction move rows around.
struct App {
  explicit App(const AppOptions& o) : opt(o), store(o.maxPackets), theme(o.theme) {}

  AppOptions opt;
  Store store;
  Session session;
  Resolver resolver;
  mutable FlowAnalyzer analyzer;
  std::vector<std::string> exportHist, commentHist, keylogHist, recHist, dirHist;
  SteadyClock::time_point lastHousekeeping{};

  // list state
  int sel = 0, top = 0;
  std::uint64_t selNo = 0;
  bool follow = true, paused = false;
  int timeMode = 0, nameMode = 1, theme = 0, panelScroll = 0;
  std::uint64_t panelNo = 0;
  bool showHex = true, showLegend = true;
  int splitAdj = 0;
  bool splitFitted = false;  // the lower pane is sized to its contents once, on the first packet
  int listY = 3, listH = 5;  // cached for mouse hit-testing

  std::string status;
  SteadyClock::time_point statusUntil{};
  std::string lastFind;
  std::vector<std::string> filterHist, findHist, saveHist;
  std::vector<Preset> presets;
  std::string presetsFrom, captureNote;
  int flowSort = 0;

  // setStatus shows a temporary message on the bottom line.
  // ---------------------------------------------------------------- helpers
  void setStatus(const std::string& m, double secs = 4) {
    status = m;
    statusUntil = SteadyClock::now() + std::chrono::milliseconds(static_cast<int>(secs * 1000));
  }

  // Moves decoded packets into the store for at most ~30 ms, so the screen stays responsive under heavy load.
  void pump() {
    const auto tick = SteadyClock::now();
    if (tick - lastHousekeeping > std::chrono::seconds(1)) {  // decrypt TLS flows and harvest credentials found inside
      lastHousekeeping = tick;
      analyzer.pump(store);
    }
    if (paused) return;
    const auto deadline = SteadyClock::now() + std::chrono::milliseconds(30);
    std::vector<DecodedPacket> batch;
    do {
      batch.clear();
      if (session.drain(batch, 2000) == 0) break;
      for (auto& d : batch) store.add(std::move(d.raw), std::move(d.info));
    } while (SteadyClock::now() < deadline);
  }

  // nameOf and endpoint apply the chosen host-name mode to an address.
  std::string nameOf(const std::string& ip) const {
    if (nameMode == 0) return "";
    return nameMode == 1 ? store.learnedFrom(ip) : store.nameFor(ip);
  }

  std::string endpoint(const PacketInfo& i, bool src) const {
    const std::string& a = src ? i.src : i.dst;
    std::string shown = a;
    if (i.ipProto >= 0) {
      std::string n = nameOf(a);
      if (!n.empty()) shown = n;
    }
    if (i.hasPorts) {
      if (shown.find(':') != std::string::npos) shown = "[" + shown + "]";
      shown += ":" + std::to_string(src ? i.sport : i.dport);
    }
    return shown;
  }

  const char* nameModeLabel() const { return nameMode == 0 ? "off" : nameMode == 1 ? "from DNS in capture" : "DNS + reverse lookups"; }

  // Selected packet number -> index in the visible list.
  void syncSelection() {
    const auto& vis = store.visible();
    const int count = static_cast<int>(vis.size());
    if (count == 0) { sel = 0; selNo = 0; return; }
    if (follow) sel = count - 1;
    else {
      sel = static_cast<int>(std::lower_bound(vis.begin(), vis.end(), selNo) - vis.begin());
      sel = std::clamp(sel, 0, count - 1);
    }
    selNo = vis[static_cast<std::size_t>(sel)];
  }

  // Selection movement. Moving down onto the last packet turns "follow" on again.
  void moveSel(int delta) {
    const int count = static_cast<int>(store.visible().size());
    if (!count) return;
    sel = std::clamp(sel + delta, 0, count - 1);
    selNo = store.visible()[static_cast<std::size_t>(sel)];
    follow = delta > 0 && sel == count - 1;
  }

  void jumpToIndex(int idx) {
    const int count = static_cast<int>(store.visible().size());
    if (!count) return;
    sel = std::clamp(idx, 0, count - 1);
    selNo = store.visible()[static_cast<std::size_t>(sel)];
    follow = false;
  }

  bool jumpToPacket(std::uint64_t no) {
    const auto& vis = store.visible();
    auto it = std::lower_bound(vis.begin(), vis.end(), no);
    if (it == vis.end() || *it != no) {
      setStatus("packet #" + std::to_string(no) + " is hidden by the current filter (press / and clear it)");
      return false;
    }
    jumpToIndex(static_cast<int>(it - vis.begin()));
    return true;
  }

  const Captured* selected() const { return selNo ? store.find(selNo) : nullptr; }

  // applyFilter applies a filter and reports the outcome.
  bool applyFilter(const std::string& expr) {
    std::string err;
    if (!store.setFilter(expr, err)) { setStatus("filter: " + err); return false; }
    syncSelection();
    setStatus(expr.empty() ? "filter cleared" : "filter applied: " + std::to_string(store.visible().size()) + " packets match", 3);
    return true;
  }

  // ------------------------------------------------------------ going back
  // Every narrowing of the view is remembered, so that Esc undoes one step.

  struct Step {
    std::string before;         // the filter in force until then
    std::string crumb;          // what the step added, for the filter bar
    bool replaced = false;      // the new filter did not build on the old one
    bool fromSummary = false;   // going back reopens the summary...
    std::string summaryLine;    // ...on this line (its filter)
    std::uint64_t selNo = 0;    // where the cursor was
    bool follow = false;
  };
  std::vector<Step> trail;

  // narrow applies a filter as a step that can be undone. Applying "" ends the
  // trail instead.
  bool narrow(const std::string& expr, const std::string& crumb, bool replaced, bool fromSummary = false) {
    Step step{store.filterText(), crumb, replaced, fromSummary, fromSummary ? expr : "", selNo, follow};
    if (!applyFilter(expr)) return false;
    if (expr.empty()) trail.clear();
    else if (expr != step.before || fromSummary) {
      if (trail.size() >= 64) trail.erase(trail.begin());
      trail.push_back(std::move(step));
    }
    return true;
  }

  // goBack undoes the latest step. A filter that is not on the trail (given with
  // -f) is simply cleared.
  void goBack() {
    if (trail.empty()) {
      if (!store.filterText().empty()) applyFilter("");
      return;
    }
    const Step step = trail.back();
    trail.pop_back();
    if (!applyFilter(step.before)) return;
    follow = step.follow;
    if (!follow && step.selNo) jumpToPacket(step.selNo);
    setStatus(step.before.empty() ? "back: all packets" : "back: " + step.before, 2);
    if (step.fromSummary) showSummary(step.summaryLine);
  }

  // breadcrumbs shows how the current filter was reached.
  std::string breadcrumbs() const {
    std::size_t from = trail.size();
    while (from > 0) {
      --from;
      if (trail[from].replaced || trail[from].fromSummary) break;
    }
    std::string out = trail[from].fromSummary ? "summary" : "";
    for (std::size_t i = from; i < trail.size(); ++i) out += (out.empty() ? "" : " > ") + trail[i].crumb;
    return out;
  }

  // loadPresets uses the first readable preset file, from the most specific
  // (command line) to the most general (installed copy).
  void loadPresets() {
    std::vector<std::string> cands;
    if (!opt.presetsPath.empty()) cands.push_back(opt.presetsPath);
    if (const char* e = std::getenv("APERTURE_PRESETS")) cands.push_back(e);
    if (const char* h = std::getenv("HOME")) cands.push_back(std::string(h) + "/.config/aperture/filters.txt");
    cands.push_back("examples/filters.txt");
#ifdef _WIN32
    // An installed copy keeps its examples next to the .exe.
    char* exe = nullptr;
    if (_get_pgmptr(&exe) == 0 && exe) {
      const std::string path = exe;
      cands.push_back(path.substr(0, path.find_last_of("\\/") + 1) + "examples/filters.txt");
    }
#endif
    cands.push_back("/usr/local/share/aperture/examples/filters.txt");
    cands.push_back("/usr/share/aperture/examples/filters.txt");
    for (auto& c : cands) {
      if (!readable(c)) continue;
      std::vector<std::string> errs;
      presets = aperture::loadPresets(c, errs);
      presetsFrom = c;
      if (!errs.empty()) setStatus("presets: " + errs[0], 6);
      return;
    }
  }


  // Menus. Most items simply replay the keyboard shortcut, so that each command
  // has one implementation.
  // ------------------------------------------------------------------ menus
  struct MenuItem {
    std::string label, key;
    std::function<void()> action;           // empty + label "-" = separator
    std::function<bool()> checked = nullptr;
  };
  struct Menu {
    std::string title;
    std::vector<MenuItem> items;
    int x = 0, w = 0;  // title position on the bar (set when drawn)
  };
  std::vector<Menu> menus;
  bool wantQuit = false;

  static MenuItem sep() { return {"-", "", nullptr, nullptr}; }
  static bool isSep(const MenuItem& m) { return m.label == "-"; }

  void buildMenus() {
    auto key = [this](int k) { return [this, k] { handleKey(k); }; };
    menus = {
        {"File", {
            {"Save shown packets...", "w", key('w')},
            {"Save marked packets...", "W", key('W')},
            {"Export as CSV / JSON / text...", "e", key('e')},
            {"Save HTTP objects...", "E", key('E')},
            sep(),
            {"Quit", "q", [this] { wantQuit = true; }},
        }},
        {"Capture", {
            {"Pause / resume", "Space", key(' '), [this] { return paused; }},
            {"Follow newest packets", "G", key('G'), [this] { return follow; }},
            sep(),
            {"Record to file...", "R", key('R'), [this] { return session.recording().active; }},
            {"Load TLS key log...", "K", key('K'), [this] { return analyzer.hasKeyLog(); }},
        }},
        {"View", {
            {"Summary: what's wrong?", "i", key('i')},
            {"Flows (conversations)", "Tab", key('\t')},
            {"Statistics", "s", key('s')},
            {"Security findings", "F", key('F')},
            {"Cleartext credentials", "c", key('c')},
            {"HTTP objects", "E", key('E')},
            sep(),
            {"Hex dump", "h", key('h'), [this] { return showHex; }},
            {"Colour legend", "L", key('L'), [this] { return showLegend; }},
            {"Time format", "r", key('r')},
            {"Host names", "d", key('d')},
            {"Colour theme", "T", key('T')},
            sep(),
            {"Bigger packet list", "+ > S-Dn", key('+')},
            {"Smaller packet list", "- < S-Up", key('-')},
        }},
        {"Packet", {
            {"Full detail", "Enter", key('\n')},
            {"Follow stream", "t", key('t')},
            {"Add / edit comment...", ";", key(';')},
            sep(),
            {"Mark / unmark", "m", key('m')},
            {"Next marked packet", "M", key('M')},
            sep(),
            {"Hide this flow", "x", key('x')},
            {"Show hidden flows", "X", key('X')},
        }},
        {"Filter", {
            {"Edit display filter...", "/", key('/')},
            {"Preset filters...", "P", key('P')},
            {"Back one step", "Esc", [this] { goBack(); }},
            {"Clear filter", "", [this] { narrow("", "", true); }},
            {"Filter on a value...", "v", key('v')},
            sep(),
            {"Find text...", "f", key('f')},
            {"Find next", "n", key('n')},
            {"Find previous", "N", key('N')},
        }},
        {"Help", {
            {"Keys, filter syntax, about", "?", key('?')},
        }},
    };
  }

  // drawMenuBar also records where each title is, for mouse clicks.
  // Draws the bar on row 1; `open` is the highlighted menu (or -1).
  void drawMenuBar(int open) {
    attron(COLOR_PAIR(kMenu) | A_BOLD);
    mvhline(1, 0, ' ', COLS);
    int x = 1;
    for (std::size_t i = 0; i < menus.size(); ++i) {
      std::string t = " " + menus[i].title + " ";
      menus[i].x = x;
      menus[i].w = static_cast<int>(t.size());
      if (x + menus[i].w > COLS) break;
      if (static_cast<int>(i) == open) attron(COLOR_PAIR(kTitle));
      mvprintw(1, x, "%s", t.c_str());
      if (static_cast<int>(i) == open) attroff(COLOR_PAIR(kTitle)), attron(COLOR_PAIR(kMenu) | A_BOLD);
      x += menus[i].w + 1;
    }
    const char* hint = "F10 / click: menu ";
    if (COLS > x + static_cast<int>(std::strlen(hint)) + 2) { attroff(A_BOLD); mvprintw(1, COLS - static_cast<int>(std::strlen(hint)), "%s", hint); }
    attroff(COLOR_PAIR(kMenu) | A_BOLD);
  }

  // menuAt returns which menu title is at a screen position, or -1.
  int menuAt(int x, int y) const {
    if (y != 1) return -1;
    for (std::size_t i = 0; i < menus.size(); ++i)
      if (menus[i].w && x >= menus[i].x && x < menus[i].x + menus[i].w) return static_cast<int>(i);
    return -1;
  }

  // drawDropdown draws an open menu and reports its rectangle.
  void drawDropdown(int mi, int sel, int& bx, int& by, int& bw, int& bh) {
    const Menu& m = menus[static_cast<std::size_t>(mi)];
    int w = 12;
    for (auto& it : m.items) w = std::max(w, static_cast<int>(it.label.size() + it.key.size()) + 10);
    bw = std::min(w, COLS);
    bh = static_cast<int>(m.items.size()) + 2;
    bx = std::min(m.x, std::max(0, COLS - bw));
    by = 2;
    attron(COLOR_PAIR(kMenu));
    for (int r = 0; r < bh; ++r) mvhline(by + r, bx, ' ', bw);
    mvaddch(by, bx, ACS_ULCORNER); mvhline(by, bx + 1, ACS_HLINE, bw - 2); mvaddch(by, bx + bw - 1, ACS_URCORNER);
    mvaddch(by + bh - 1, bx, ACS_LLCORNER); mvhline(by + bh - 1, bx + 1, ACS_HLINE, bw - 2); mvaddch(by + bh - 1, bx + bw - 1, ACS_LRCORNER);
    for (int r = 1; r < bh - 1; ++r) { mvaddch(by + r, bx, ACS_VLINE); mvaddch(by + r, bx + bw - 1, ACS_VLINE); }
    for (std::size_t i = 0; i < m.items.size(); ++i) {
      const MenuItem& it = m.items[i];
      int y = by + 1 + static_cast<int>(i);
      if (isSep(it)) { mvhline(y, bx + 1, ACS_HLINE, bw - 2); continue; }
      bool on = static_cast<int>(i) == sel;
      if (on) attron(A_REVERSE);
      mvhline(y, bx + 1, ' ', bw - 2);
      std::string box = it.checked ? (it.checked() ? "[x] " : "[ ] ") : "    ";
      mvprintw(y, bx + 1, "%s%s", box.c_str(), it.label.c_str());
      if (!it.key.empty()) mvprintw(y, bx + bw - 2 - static_cast<int>(it.key.size()), "%s", it.key.c_str());
      if (on) attroff(A_REVERSE);
    }
    attroff(COLOR_PAIR(kMenu));
  }

  // runMenu drives an open menu. Capture keeps updating behind it, and the chosen
  // action runs after the menu has closed.
  void runMenu(int mi) {
    auto firstSel = [&](int m) {
      const auto& items = menus[static_cast<std::size_t>(m)].items;
      for (std::size_t i = 0; i < items.size(); ++i) if (!isSep(items[i])) return static_cast<int>(i);
      return 0;
    };
    int sel = firstSel(mi);
    std::function<void()> chosen;
    timeout(150);
    for (;;) {
      pump();
      drawPacketsNoRefresh();
      drawMenuBar(mi);
      int bx, by, bw, bh;
      drawDropdown(mi, sel, bx, by, bw, bh);
      refresh();
      int ch = readKey();
      if (ch == ERR || ch == KEY_RESIZE) continue;
      const auto& items = menus[static_cast<std::size_t>(mi)].items;
      const int n = static_cast<int>(items.size());
      if (ch == 27 || ch == KEY_BACKSPACE || ch == 127 || ch == 8 || ch == KEY_F(10) || ch == 'q') break;
      if (ch == KEY_LEFT) { mi = (mi + static_cast<int>(menus.size()) - 1) % static_cast<int>(menus.size()); sel = firstSel(mi); }
      else if (ch == KEY_RIGHT) { mi = (mi + 1) % static_cast<int>(menus.size()); sel = firstSel(mi); }
      else if (ch == KEY_DOWN || ch == 'j') { do sel = (sel + 1) % n; while (isSep(items[static_cast<std::size_t>(sel)])); }
      else if (ch == KEY_UP || ch == 'k') { do sel = (sel + n - 1) % n; while (isSep(items[static_cast<std::size_t>(sel)])); }
      else if (ch == '\n' || ch == KEY_ENTER) { chosen = items[static_cast<std::size_t>(sel)].action; break; }
      else if (ch == KEY_MOUSE) {
        MEVENT me;
        if (getmouse(&me) != OK) continue;
        if (!(me.bstate & (BUTTON1_CLICKED | BUTTON1_DOUBLE_CLICKED))) continue;
        int over = menuAt(me.x, me.y);
        if (over >= 0) {
          if (over == mi) break;  // click the open title again: close
          mi = over;
          sel = firstSel(mi);
        } else if (me.x > bx && me.x < bx + bw - 1 && me.y > by && me.y < by + bh - 1) {
          std::size_t i = static_cast<std::size_t>(me.y - by - 1);
          if (!isSep(items[i])) { chosen = items[i].action; break; }
        } else {
          break;  // click anywhere else closes the menu
        }
      }
    }
    timeout(100);
    if (chosen) chosen();
  }

  // analysisLines assembles the right-hand panel for a packet: notes, names,
  // location, flow, decrypted data and text found in the payload.
  // ------------------------------------------------------------ packet view
  std::vector<StyledLine> analysisLines(const Captured& c, int pw) const {
    std::vector<StyledLine> out;
    out.push_back({"ANALYSIS", A_BOLD | A_UNDERLINE, 0});
    auto push = [&](const std::string& t, int attr) { for (auto& w : wrapText(t, pw)) out.push_back({w, attr, 0}); };
    if (!c.raw.comment.empty()) push("Comment: " + c.raw.comment, COLOR_PAIR(kWarn) | A_BOLD);
    for (auto& n : c.info.notes) {
      bool bad = n.rfind("EXPERT:", 0) == 0 || n.rfind("!!", 0) == 0;
      push(n, bad ? (COLOR_PAIR(kBad) | A_BOLD) : A_NORMAL);
    }
    if (c.info.ipProto >= 0) {
      for (bool src : {true, false}) {
        const std::string& ip = src ? c.info.src : c.info.dst;
        std::uint64_t no = 0;
        std::string learned = store.learnedFrom(ip, &no);
        std::string name = learned.empty() ? (nameMode == 2 ? store.nameFor(ip) : "") : learned;
        if (!name.empty())
          push(std::string(src ? "Source " : "Dest   ") + ip + " is " + name +
                   (learned.empty() ? " (reverse lookup)" : " (from the DNS answer in packet #" + std::to_string(no) + ")"), COLOR_PAIR(kInfo));
      }
    }
    if (c.info.ipProto >= 0 && store.geo()) {
      for (bool src : {true, false}) {
        const std::string& ip = src ? c.info.src : c.info.dst;
        GeoDb::Info g;
        if (store.geo()->lookup(ip, g))
          push(std::string(src ? "Source " : "Dest   ") + ip + " location: " + g.country + (g.asn.empty() ? "" : "  AS" + g.asn) + (g.org.empty() ? "" : "  " + g.org), COLOR_PAIR(kInfo));
      }
    }
    if (const Flow* f = store.flow(c.flowId)) {
      push("Flow #" + std::to_string(f->id) + ": " + f->state + ", " + fmtCount(f->totalPackets()) + " packets, " + fmtBytes(f->totalBytes()) +
               ", " + fmtDuration(secsBetween(f->first, f->last)) + (f->expertCount ? ", " + std::to_string(f->expertCount) + " problem(s)" : ""), A_NORMAL);
    }
    if (c.flowId) {
      const FlowAnalysis& fa = analyzer.get(store, c.flowId);
      if (fa.tls.tls) {
        push("TLS decryption: " + (fa.tls.status.empty() ? std::string("no result") : fa.tls.status), fa.tls.decrypted ? (COLOR_PAIR(kGood) | A_BOLD) : A_DIM);
      } else if (c.info.proto == "TLS" && !analyzer.hasKeyLog()) {
        push("TLS is encrypted. Press K to load a key log (SSLKEYLOGFILE) and read it.", A_DIM);
      }
      auto tn = fa.tls.notes.find(c.no);
      if (tn != fa.tls.notes.end()) for (auto& l : tn->second) push(l, COLOR_PAIR(kGood));
      auto an = fa.app.notes.find(c.no);
      if (an != fa.app.notes.end() && (fa.appFromTls || fa.app.protocol == "HTTP/2")) {
        push(fa.appFromTls ? "Decoded from decrypted TLS data:" : "Decoded application data:", A_BOLD | A_UNDERLINE);
        for (auto& l : an->second) push(l, l.rfind("!!", 0) == 0 ? (COLOR_PAIR(kBad) | A_BOLD) : COLOR_PAIR(kGood));
      }
    }
    out.push_back({"", 0, 0});
    out.push_back({"TEXT IN PAYLOAD (" + std::to_string(c.info.strings.size()) + ")", A_BOLD | A_UNDERLINE, 0});
    if (c.info.strings.empty()) out.push_back({"(none found)", A_DIM, 0});
    for (auto& t : c.info.strings) push("> " + t, COLOR_PAIR(kGood));
    return out;
  }

  // drawLegend shows the colour key on the separator line.
  void drawLegend(int y) {
    mvhline(y, 0, ACS_HLINE, COLS);
    int x = 1;
    for (int k = 0; k < static_cast<int>(Cat::Count); ++k) {
      Cat c = static_cast<Cat>(k);
      std::string l = std::string(" ") + catLabel(c) + " ";
      if (x + static_cast<int>(l.size()) >= COLS) break;
      attron(catAttr(c));
      mvprintw(y, x, "%s", l.c_str());
      attroff(catAttr(c));
      x += static_cast<int>(l.size()) + 1;
    }
  }

  void drawPackets() {
    drawPacketsNoRefresh();
    refresh();
  }

  // drawPacketsNoRefresh draws the main screen without pushing it to the terminal,
  // so a menu can be drawn on top first.
  void drawPacketsNoRefresh() {
    erase();
    drawTitleBar();
    drawMenuBar(-1);
    const auto& vis = store.visible();
    const int count = static_cast<int>(vis.size());

    // filter / status bar
    {
      mvhline(2, 0, ' ', COLS);
      attron(A_BOLD);
      mvprintw(2, 1, "Filter:");
      attroff(A_BOLD);
      std::string f = store.filterText();
      std::vector<std::pair<std::string, int>> parts;
      parts.push_back({fmtCount(static_cast<std::uint64_t>(count)) + " shown / " + fmtCount(store.totalSeen()) + " captured", A_NORMAL});
      if (store.hiddenFlows()) parts.push_back({"  " + std::to_string(store.hiddenFlows()) + " flow(s) hidden", A_NORMAL});
      if (store.markedCount()) parts.push_back({"  " + std::to_string(store.markedCount()) + " marked", A_NORMAL});
      if (std::size_t med = store.findingCount(Severity::Medium))
        parts.push_back({"  " + std::to_string(med) + " finding" + (med == 1 ? "" : "s") + " (F)", COLOR_PAIR(store.findingCount(Severity::High) ? kBad : kWarn) | A_BOLD});
      if (analyzer.hasKeyLog()) parts.push_back({"  TLS keys: " + std::to_string(analyzer.keyLog().sessions()), COLOR_PAIR(kGood)});
      {
        auto rec = session.recording();
        if (rec.active) {
          std::string base = rec.file.substr(rec.file.find_last_of("/\\") == std::string::npos ? 0 : rec.file.find_last_of("/\\") + 1);
          parts.push_back({"  REC " + base + " " + fmtCount(rec.packets), COLOR_PAIR(kBad) | A_BOLD});
        }
      }
      if (std::uint64_t d = session.drops()) parts.push_back({"  " + fmtCount(d) + " DROPPED", COLOR_PAIR(kBad) | A_BOLD});
      if (follow) parts.push_back({"  [FOLLOW]", A_NORMAL});
      if (paused) parts.push_back({"  [PAUSED +" + fmtCount(session.buffered()) + "]", A_NORMAL});
      if (session.eof() && session.buffered() == 0) parts.push_back({"  [END OF FILE]", A_NORMAL});
      int total = 0;
      for (auto& pr : parts) total += static_cast<int>(pr.first.size());
      int rx = std::max(10, COLS - total - 1);
      if (!f.empty() && !trail.empty()) {
        f = breadcrumbs() + "   (Esc: back)";
        const std::size_t room = static_cast<std::size_t>(std::max(0, rx - 10));
        if (f.size() > room && room > 3) f = "..." + f.substr(f.size() - (room - 3));  // keep the newest end
      }
      if (f.empty()) { attron(A_DIM); mvprintw(2, 9, "none  (press / to filter, P for presets)"); attroff(A_DIM); }
      else { attron(COLOR_PAIR(kInfo) | A_BOLD); mvprintw(2, 9, "%.*s", std::max(0, rx - 10), f.c_str()); attroff(COLOR_PAIR(kInfo) | A_BOLD); }
      int x = rx;
      for (auto& pr : parts) {
        attron(pr.second);
        mvprintw(2, x, "%.*s", std::max(0, COLS - x), pr.first.c_str());
        attroff(pr.second);
        x += static_cast<int>(pr.first.size());
      }
    }

    // layout
    const int avail = std::max(6, LINES - 6);
    const int kHexW = 74;
    const bool panel = COLS >= kHexW + 32;
    const int baseListH = avail * 55 / 100;
    syncSelection();
    if (const Captured* first = splitFitted ? nullptr : selected()) {
      std::size_t need = 1 + first->expert.size() + first->info.detail.size();
      if (showHex) need += 1 + (first->raw.data.size() + 15) / 16;
      if (panel) need = std::max(need, analysisLines(*first, COLS - kHexW - 3).size());
      // Only ever shrink the pane: long contents must not crowd out the packet list.
      splitAdj = std::max(0, avail - 1 - static_cast<int>(need) - baseListH);
      splitFitted = true;
    }
    listH = std::clamp(baseListH + splitAdj, 3, std::max(3, avail - 3));
    const int bodyH = avail - listH;
    listY = 4;
    const int tw = 12;
    const int pre = 2 + 7 + 1 + tw + 1, post = 1 + 7 + 1 + 5 + 1;
    const int rest = COLS - pre - post;
    const int addrW = std::clamp((rest - 24) / 2, 10, 38);

    // column header
    {
      attron(A_BOLD | A_UNDERLINE);
      mvhline(3, 0, ' ', COLS);
      std::string tl = timeMode == 0 ? "Time" : timeMode == 1 ? "Rel (s)" : "Delta (s)";
      std::string h = "   " + padL("No.", 7) + " " + pad(tl, tw) + " " + pad("Source", addrW) + " " + pad("Destination", addrW) + " " +
                      pad("Proto", 7) + " " + padL("Len", 5) + " Info";
      mvprintw(3, 0, "%.*s", COLS, h.c_str());
      attroff(A_BOLD | A_UNDERLINE);
    }

    if (sel < top) top = sel;
    if (sel >= top + listH) top = sel - listH + 1;
    top = std::clamp(top, 0, std::max(0, count - listH));

    for (int row = 0; row < listH; ++row) {
      int i = top + row;
      if (i >= count) break;
      const Captured* c = store.find(vis[static_cast<std::size_t>(i)]);
      if (!c) continue;
      const bool isSel = i == sel;
      const int attr = c->marked ? markedAttr(isSel) : rowAttr(c->info) | (isSel ? A_REVERSE : 0);
      std::string ts;
      if (timeMode == 0) ts = fmtClock(c->raw.ts);
      else if (timeMode == 1) ts = padL(fmtSecs(secsBetween(store.firstTime(), c->raw.ts)), tw);
      else {
        const Captured* prev = i > 0 ? store.find(vis[static_cast<std::size_t>(i - 1)]) : nullptr;
        ts = padL(prev ? fmtSecs(secsBetween(prev->raw.ts, c->raw.ts)) : "0.000000", tw);
      }
      std::string line = padL(std::to_string(c->no), 7) + " " + pad(ts, tw) + " " + pad(endpoint(c->info, true), addrW) + " " +
                         pad(endpoint(c->info, false), addrW) + " " + pad(c->info.proto, 7) + " " + padL(std::to_string(c->raw.wireLen), 5) + " " +
                         c->info.summary + (c->raw.comment.empty() ? "" : "   // " + c->raw.comment);
      attron(attr);
      mvhline(listY + row, 0, ' ', COLS);
      mvprintw(listY + row, 2, "%.*s", std::max(0, COLS - 2), line.c_str());
      if (c->marked) mvaddch(listY + row, 0, '*');
      if (!c->expert.empty()) mvaddch(listY + row, 1, '!');
      attroff(attr);
    }

    // separator or legend
    const int sepY = listY + listH;
    if (showLegend) drawLegend(sepY); else mvhline(sepY, 0, ACS_HLINE, COLS);

    // detail + hex + analysis
    const int bodyTop = sepY + 1;
    const int bodyRows = bodyH - 1;
    const Captured* c = selected();
    const int leftW = panel ? kHexW : COLS - 2;
    if (c && bodyRows > 0) {
      if (c->no != panelNo) { panelNo = c->no; panelScroll = 0; }
      int r = bodyTop;
      auto put = [&](const std::string& t, int attr) {
        if (r >= bodyTop + bodyRows) return;
        attron(attr);
        mvprintw(r++, 1, "%.*s", leftW, t.c_str());
        attroff(attr);
      };
      put("Packet #" + std::to_string(c->no) + (c->flowId ? "   flow #" + std::to_string(c->flowId) : "") + "   " +
              std::to_string(c->raw.data.size()) + " of " + std::to_string(c->raw.wireLen) + " bytes captured", A_BOLD);
      for (auto& e : c->expert) put("! " + e, COLOR_PAIR(kBad) | A_BOLD);
      for (auto& l : c->info.detail) put(l, A_NORMAL);
      if (showHex) {
        ++r;
        std::size_t rows = static_cast<std::size_t>(std::max(0, bodyTop + bodyRows - r));
        for (auto& l : hexdump(c->raw.data.data(), std::min(c->raw.data.size(), rows * 16))) put(l, A_NORMAL);
      }
      if (panel) {
        const int px = kHexW + 2, pw = COLS - px - 1;
        mvvline(bodyTop, px - 2, ACS_VLINE, bodyRows);
        auto lines = analysisLines(*c, pw);
        const int total = static_cast<int>(lines.size());
        panelScroll = std::clamp(panelScroll, 0, std::max(0, total - bodyRows));
        for (int k = 0; k < bodyRows && panelScroll + k < total; ++k) {
          const auto& ln = lines[static_cast<std::size_t>(panelScroll + k)];
          attron(ln.attr);
          mvprintw(bodyTop + k, px, "%.*s", pw, ln.text.c_str());
          attroff(ln.attr);
        }
        if (total > bodyRows) {
          attron(A_DIM);
          mvprintw(LINES - 2, std::max(px, COLS - 14), " %d-%d/%d ", panelScroll + 1, std::min(total, panelScroll + bodyRows), total);
          attroff(A_DIM);
        }
      } else {
        attron(A_DIM);
        mvprintw(LINES - 2, std::max(0, COLS - 40), " Enter: full analysis (terminal too narrow) ");
        attroff(A_DIM);
      }
    } else if (!c && bodyRows > 0) {
      attron(A_DIM);
      mvprintw(bodyTop, 1, count ? "(no packet selected)" : session.eof() ? "No packets." : "Waiting for packets...  (if nothing arrives: is the interface right, and is there traffic?)");
      attroff(A_DIM);
    }

    // hint / status row
    mvhline(LINES - 1, 0, ' ', COLS);
    if (!status.empty() && SteadyClock::now() < statusUntil) {
      attron(A_BOLD | COLOR_PAIR(kWarn));
      mvprintw(LINES - 1, 1, "%.*s", COLS - 2, status.c_str());
      attroff(A_BOLD | COLOR_PAIR(kWarn));
    } else {
      attron(A_DIM);
      mvprintw(LINES - 1, 0, " F10:menu  ?:help  /:filter  f:find  Tab:flows  s:stats  c:creds  t:stream  Enter:detail  m:mark  w:save  q:quit");
      attroff(A_DIM);
    }
  }

  // detailLines is the full-screen view of one packet.
  // ---------------------------------------------------------------- pagers
  std::vector<StyledLine> detailLines(const Captured& c, int width) const {
    std::vector<StyledLine> v;
    v.push_back({"Packet #" + std::to_string(c.no) + "    " + std::to_string(c.raw.data.size()) + " of " + std::to_string(c.raw.wireLen) + " bytes captured" +
                     (c.flowId ? "    flow #" + std::to_string(c.flowId) : ""), A_BOLD, 0});
    v.push_back({fmtClock(c.raw.ts), A_DIM, 0});
    v.push_back({"", 0, 0});
    for (auto& e : c.expert) v.push_back({"! " + e, COLOR_PAIR(kBad) | A_BOLD, 0});
    for (auto& l : c.info.detail) v.push_back({l, A_NORMAL, 0});
    v.push_back({"", 0, 0});
    for (auto& l : analysisLines(c, width - 2)) v.push_back(l);
    v.push_back({"", 0, 0});
    v.push_back({"HEX DUMP", A_BOLD | A_UNDERLINE, 0});
    for (auto& l : hexdump(c.raw.data.data(), c.raw.data.size())) v.push_back({l, A_NORMAL, 0});
    return v;
  }

  void showDetail() {
    const Captured* c = selected();
    if (!c) return;
    runPager("Packet #" + std::to_string(c->no), [&](int w) { return detailLines(*c, w); }, false,
             "j/k scroll   PgUp/PgDn   g/G top/bottom   Backspace, q or Enter: back");
  }

  // Renders chunks of bytes as text lines: yellow for the client, cyan for the server.
  static void appendChunkLines(std::vector<StyledLine>& v, const StreamChunk& ch, bool udp) {
    int attr = ch.gap ? (COLOR_PAIR(kBad) | A_BOLD) : (ch.dir == 0 ? (COLOR_PAIR(kWarn) | A_BOLD) : (COLOR_PAIR(kInfo) | A_BOLD));
    if (udp) v.push_back({(ch.dir == 0 ? "> " : "< ") + std::string("datagram, ") + std::to_string(ch.data.size()) + " bytes (packet #" + std::to_string(ch.firstPacket) + ")", static_cast<int>(attr | A_DIM), 0});
    std::string line;
    auto flush = [&] {
      v.push_back({(ch.gap ? "" : (ch.dir == 0 ? "> " : "< ")) + line, attr, 0});
      line.clear();
    };
    for (unsigned char b : ch.data) {
      if (b == '\r') continue;
      if (b == '\n') { flush(); continue; }
      line += (b >= 32 && b < 127) || b == '\t' ? static_cast<char>(b) : '.';
      if (static_cast<int>(line.size()) >= COLS - 6) flush();
    }
    if (!line.empty() || ch.data.empty()) flush();
  }

  // showStream is "follow stream", showing decrypted data when available.
  void showStream(std::uint32_t flowId) {
    const Flow* f = store.flow(flowId);
    if (!f) { setStatus("this packet is not part of a flow"); return; }
    if (f->ipProto != 6 && f->ipProto != 17) { setStatus("stream follow works on TCP and UDP flows"); return; }

    // Lines are laid out by the builder below, so that a resize rewraps them.
    std::vector<StyledLine> body;     // unwrapped lines shown first
    std::vector<StreamChunk> chunks;  // then the conversation itself
    bool udp = false;
    std::string title = f->ipProto == 6 ? "TCP stream" : "UDP datagrams";
    std::string summary, legend = "yellow = client, cyan = server";
    FlowAnalysis fa;
    if (f->ipProto == 6) fa = analyzer.get(store, flowId);

    if (fa.tls.decrypted && fa.app.protocol == "HTTP/2") {  // frames are binary: show them decoded
      title = "Decrypted HTTP/2 (" + fa.tls.version + ")";
      for (auto& kv : fa.app.notes)
        for (auto& l : kv.second)
          body.push_back({l, static_cast<int>(l.rfind("!!", 0) == 0 ? (COLOR_PAIR(kBad) | A_BOLD) : l.rfind("HTTP/2 stream", 0) == 0 ? (COLOR_PAIR(kInfo) | A_BOLD) : A_NORMAL), 0});
      summary = fa.tls.status;
      legend = "headers and data decoded from HTTP/2 frames";
    } else {
      Stream s;
      if (fa.tls.decrypted) {
        title = "Decrypted " + fa.tls.version + " stream";
        std::vector<const DecRecord*> recs;
        for (auto& r : fa.tls.records) if (r.type == 23) recs.push_back(&r);
        std::stable_sort(recs.begin(), recs.end(), [](const DecRecord* a, const DecRecord* b) { return a->packetNo < b->packetNo; });
        for (const DecRecord* r : recs) {
          s.bytes[r->role] += r->plain.size();
          if (!s.chunks.empty() && s.chunks.back().dir == r->role) { s.chunks.back().data += r->plain; continue; }
          StreamChunk ch;
          ch.dir = r->role;
          ch.firstPacket = r->packetNo;
          ch.data = r->plain;
          s.chunks.push_back(std::move(ch));
        }
        s.client = f->a + ":" + std::to_string(f->pa);
        s.server = f->b + ":" + std::to_string(f->pb);
        summary = fa.tls.status;
      } else {
        s = followStream(store, flowId);
        if (f->tls) setStatus(analyzer.hasKeyLog() ? "this TLS stream could not be decrypted: " + fa.tls.status : "this TLS stream is encrypted: press K to load a key log (SSLKEYLOGFILE)", 7);
      }
      if (s.chunks.empty()) { setStatus("no payload bytes in this flow (or the packets were evicted)"); return; }
      body.push_back({title + ", flow #" + std::to_string(flowId) + ": " + s.client + " <-> " + s.server, A_BOLD, 0});
      body.push_back({"client -> server: " + fmtBytes(s.bytes[0]) + "   server -> client: " + fmtBytes(s.bytes[1]) +
                          (s.missingBytes ? "   " + fmtCount(s.missingBytes) + " bytes missing from capture" : ""), A_DIM, 0});
      if (!summary.empty()) body.push_back({summary, COLOR_PAIR(kGood) | A_BOLD, 0});
      body.push_back({"[client] " + s.client, COLOR_PAIR(kWarn) | A_BOLD, 0});
      body.push_back({"[server] " + s.server, COLOR_PAIR(kInfo) | A_BOLD, 0});
      body.push_back({"", 0, 0});
      chunks = std::move(s.chunks);
      udp = s.udp;
    }
    if (body.empty()) { setStatus("nothing to show for this flow"); return; }
    auto build = [&](int width) {
      std::vector<StyledLine> v;
      for (const StyledLine& l : body)
        for (const std::string& part : wrapText(l.text, width)) v.push_back({part, l.attr, 0});
      for (const StreamChunk& ch : chunks) appendChunkLines(v, ch, udp);  // wraps at the current width
      return v;
    };
    runPager(title + ", flow #" + std::to_string(flowId), build, false, legend + "   j/k scroll   t, Backspace or q: back", 0, 't');
  }

  // The next screens list credentials, findings and downloadable objects. Enter on
  // a line jumps to the packet or saves the object.
  void showCreds() {
    auto build = [&](int w) {
      std::vector<StyledLine> v;
      v.push_back({"Cleartext secrets seen on the wire (" + std::to_string(store.credentials().size()) + ")", A_BOLD, 0});
      v.push_back({"Only inspect traffic you are authorized to capture. Enter jumps to the packet.", A_DIM, 0});
      v.push_back({"", 0, 0});
      if (store.credentials().empty()) v.push_back({"Nothing yet. (HTTP basic auth and forms, FTP, POP3, IMAP, SMTP AUTH, IRC PASS, MQTT are checked.)", A_NORMAL, 0});
      for (auto& c : store.credentials()) {
        std::string t = padL("#" + std::to_string(c.no), 8) + "  " + pad(c.kind, 32) + " " + c.detail + "   (" + c.src + " -> " + c.dst + ")";
        v.push_back({t.substr(0, static_cast<std::size_t>(std::max(10, w))), COLOR_PAIR(kBad), c.no});
      }
      return v;
    };
    std::uint64_t no = runPager("Cleartext credentials", build, true, "j/k move   Enter: jump to packet   Backspace or q: back");
    if (no) jumpToPacket(no);
  }

  void showFindings() {
    auto build = [&](int w) {
      std::vector<StyledLine> v;
      std::vector<const Finding*> order;
      for (auto& f : store.findings()) order.push_back(&f);
      std::stable_sort(order.begin(), order.end(), [](const Finding* a, const Finding* b) { return a->severity != b->severity ? a->severity > b->severity : a->id < b->id; });
      v.push_back({"Security findings (" + std::to_string(order.size()) + "): " + std::to_string(store.findingCount(Severity::High)) + " high", A_BOLD, 0});
      v.push_back({"Heuristics over the captured traffic: hints worth checking, not proof. Enter jumps to the packet.", A_DIM, 0});
      v.push_back({"", 0, 0});
      if (order.empty()) v.push_back({"Nothing suspicious so far. (Checked: scans and floods, ARP/NDP/DHCP attacks, DNS abuse, beaconing and exfiltration, certificates and TLS quality, cleartext protocols, brute force, and any blocklist/GeoIP you supplied.)", A_NORMAL, 0});
      for (const Finding* f : order) {
        int attr = f->severity == Severity::High ? (COLOR_PAIR(kBad) | A_BOLD) : f->severity == Severity::Medium ? (COLOR_PAIR(kWarn) | A_BOLD)
                   : f->severity == Severity::Low ? COLOR_PAIR(kInfo) : A_DIM;
        v.push_back({"[" + std::string(severityName(f->severity)) + "] " + f->kind + ": " + f->title + (f->count > 1 ? "  (x" + std::to_string(f->count) + ")" : "") + "   packet #" + std::to_string(f->packetNo),
                     attr, f->packetNo ? f->packetNo : 1});
        for (auto& l : wrapText(f->detail, std::max(20, w - 6))) v.push_back({"      " + l, A_DIM, 0});
        v.push_back({"", 0, 0});
      }
      return v;
    };
    std::uint64_t no = runPager("Security findings", build, true, "j/k move   Enter: jump to the packet   Backspace or q: back");
    if (no) jumpToPacket(no);
  }

  void showObjects() {
    setStatus("decoding HTTP in every flow...", 1);
    drawPackets();
    std::vector<HttpObject> objs = analyzer.allObjects(store);
    if (objs.empty()) {
      bool encrypted = false;
      for (auto& f : store.flows()) encrypted |= f.tls;
      setStatus(encrypted && !analyzer.hasKeyLog() ? "no HTTP objects in the clear; the TLS flows are encrypted (press K to load a key log)" : "no HTTP objects found in this capture", 6);
      return;
    }
    for (;;) {
      auto build = [&](int w) {
        std::vector<StyledLine> v;
        std::uint64_t bytes = 0;
        for (auto& o : objs) bytes += o.body.size();
        v.push_back({"HTTP objects (" + std::to_string(objs.size()) + ", " + fmtBytes(bytes) + "): files that were downloaded in this capture", A_BOLD, 0});
        v.push_back({"Enter saves the highlighted object, or all of them, into a directory.", A_DIM, 0});
        v.push_back({"", 0, 0});
        v.push_back({"  >>  Save ALL " + std::to_string(objs.size()) + " objects...", COLOR_PAIR(kGood) | A_BOLD, 1});
        for (std::size_t k = 0; k < objs.size(); ++k) {
          const HttpObject& o = objs[k];
          std::string t = padL("#" + std::to_string(k + 1), 4) + " " + pad(o.status, 4) + " " + pad(o.method, 5) + " " + pad((o.host.empty() ? "" : o.host) + o.url, std::max(20, w - 62)) + " " +
                          pad(o.contentType.substr(0, o.contentType.find(';')), 24) + " " + padL(fmtBytes(o.body.size()), 9) + (o.http2 ? "  h2" : "") + (o.note.empty() ? "" : "  [" + o.note + "]");
          v.push_back({t.substr(0, static_cast<std::size_t>(std::max(10, w))), static_cast<int>(o.status.rfind("2", 0) == 0 ? A_NORMAL : COLOR_PAIR(kWarn)), k + 2});
        }
        return v;
      };
      std::uint64_t tag = runPager("HTTP objects", build, true, "j/k move   Enter: save   Backspace or q: back");
      if (!tag) break;
      std::string dir = "aperture-objects";
      if (!readLine(tag == 1 ? "Save all objects into directory:" : "Save this object into directory:", dir, dirHist) || dir.empty()) continue;
      std::vector<HttpObject> pick;
      if (tag == 1) pick = objs; else pick.push_back(objs[static_cast<std::size_t>(tag - 2)]);
      std::string err;
      std::uint64_t bytes = 0;
      long n = saveObjects(pick, dir, err, &bytes);
      pickList(n < 0 ? "Could not save: " + err : "Saved " + std::to_string(n) + " file(s), " + fmtBytes(bytes) + ", into " + dir + "/", {"OK"}, 0);
      timeout(100);
    }
  }

  // showHelp lists every key and the filter language.
  void showHelp() {
    auto build = [&](int) {
      std::vector<StyledLine> v;
      auto h = [&](const std::string& t) { v.push_back({"", 0, 0}); v.push_back({t, A_BOLD | A_UNDERLINE, 0}); };
      auto l = [&](const std::string& t) { v.push_back({t, A_NORMAL, 0}); };
      v.push_back({"Aperture", A_BOLD, 0});
      v.push_back({"A terminal packet sniffer", A_NORMAL, 0});
      v.push_back({"", 0, 0});
      v.push_back({"by Float64", COLOR_PAIR(kInfo) | A_BOLD, 0});
      v.push_back({"C++17 / ncurses    capture: " + (session.describe().empty() ? std::string("none") : session.describe()), A_DIM, 0});
      if (!session.note().empty()) v.push_back({session.note(), A_DIM, 0});
      h("Moving around");
      l("  F10 or click the bar   menus (arrows, Enter, Esc; or click an item)     click the filter bar: edit the filter     click \"Float64 Aperture\": this help");
      l("  j k / arrows / PgUp PgDn   move        g  first packet        G  last packet and follow new ones");
      l("  space                      pause (packets keep buffering)       mouse: click, wheel, double-click for detail");
      l("  Tab                        flows view (top row / a = back to all packets)   s  statistics   c  cleartext credentials   ?  this help   q  quit");
      h("Finding things");
      l("  i  summary: what is wrong in this capture     v  filter on a value from the selected packet     Esc or Backspace  go back one step");
      l("  /  display filter (live syntax check, Up/Down = history)    P  pick a preset filter from examples/filters.txt");
      l("  f  find text in packets     n / N  next / previous match");
      l("  F  security findings (scans, floods, ARP spoofing, DNS tunneling, certificates...)     E  HTTP objects: list and save downloaded files");
      l("  e  export shown packets (.csv .json .txt)     ;  comment on a packet (saved in .pcapng)     R  record new packets to a file");
      l("  K  load a TLS key log (SSLKEYLOGFILE): decrypts HTTPS, HTTP/2 and shows what is inside");
      l("  m  mark packet     M  next marked packet     x  hide the selected packet's flow     X  show hidden flows");
      h("Looking closer");
      l("  Enter  full-screen detail (all layers, analysis, text, hex)       t  follow the TCP stream of this packet (t again to leave)");
      l("  h  show/hide hex dump       + / - / > / <  or  Shift+Down / Shift+Up  =  bigger / smaller packet list      [ ]  scroll the analysis panel");
      l("  r  time column: clock / since start / since previous       d  host names: off / from DNS in capture / + reverse lookups");
      l("  L  colour legend (on by default)     T  theme (" + std::string(themeName(0)) + ", " + themeName(1) + ", " + themeName(2) + ")");
      h("Saving");
      l("  w  save the shown packets (.pcap, or .pcapng to keep comments)     W  save only marked packets      (open again with  aperture -r FILE)");
      h("Filter language (case-insensitive)");
      l("  protocols   tcp udp icmp icmpv6 arp ip ipv6 dns mdns http http2 tls quic ssh irc dhcp ntp smb mqtt ftp pop3 smtp imap telnet ssdp");
      l("  addresses   host A  src host A  dst host A (IPs or learned names)    net 10.0.0.0/8    mac aa:bb:..");
      l("  ports       port 443    src port 80    dst port 8000-8100       sport / dport are shorthands");
      l("  other       len > 1000    ttl < 10    flag syn,ack    flow 3    marked    comment [\"text\"]    expert [\"text\"]    contains \"text\"    name example (any domain containing it)");
      l("  fields      http.status >= 400    dns.qname contains \"example\"    tls.sni    (list in examples/README.md)");
      l("  combine     and  or  not  ( )   also && || !          examples:  tcp and port 443     not (arp or mdns)     http and contains \"password\"");
      h("Colours");
      for (int k = 0; k < static_cast<int>(Cat::Count); ++k) v.push_back({std::string("  ") + catLabel(static_cast<Cat>(k)), catAttr(static_cast<Cat>(k)), 0});
      l("  ('*' and a yellow row = marked (magenta under the cursor), '!' = a TCP problem was detected on this packet)");
      return v;
    };
    runPager("Help", build, false, "j/k scroll   Backspace or q: back");
  }

  // showStats refreshes live until a key is pressed.
  // ----------------------------------------------------------------- stats
  void showStats() {
    timeout(100);
    for (;;) {
      pump();
      erase();
      drawTitleBar("Statistics");
      const auto& st = store.stats();
      int y = 2;
      auto line = [&](const std::string& t, int attr = A_NORMAL) { if (y < LINES - 1) { attron(attr); mvprintw(y, 2, "%.*s", COLS - 3, t.c_str()); attroff(attr); } ++y; };
      double span = st.packets > 1 ? secsBetween(store.firstTime(), st.last) : 0;
      line("Capture: " + fmtCount(st.packets) + " packets, " + fmtBytes(st.bytes) + (span > 0 ? " over " + fmtDuration(span) + "  (" + fmtBytes(static_cast<std::uint64_t>(static_cast<double>(st.bytes) / span)) + "/s)" : ""), A_BOLD);
      if (session.drops() || session.rejectedByFilter())
        line("Dropped by kernel: " + fmtCount(session.drops()) + "   rejected by capture filter: " + fmtCount(session.rejectedByFilter()), session.drops() ? COLOR_PAIR(kBad) | A_BOLD : A_DIM);
      ++y;

      // packets per second sparkline (last 60 s)
      auto pps = store.packetsPerSecond(std::min(60, std::max(10, COLS - 30)));
      unsigned mx = 1;
      for (unsigned v : pps) mx = std::max(mx, v);
      static const char ramp[] = " .:-=+*#%@";
      std::string spark;
      for (unsigned v : pps) spark += ramp[v == 0 ? 0 : 1 + static_cast<std::size_t>(v) * 8 / mx];
      line("Packets per second, last " + std::to_string(pps.size()) + " s (peak " + std::to_string(mx) + "):", A_BOLD);
      line("[" + spark + "]", COLOR_PAIR(kGood));
      ++y;

      // by protocol
      line("By protocol", A_BOLD | A_UNDERLINE);
      std::vector<std::pair<std::string, Counter>> protos(st.byProto.begin(), st.byProto.end());
      std::sort(protos.begin(), protos.end(), [](auto& a, auto& b) { return a.second.bytes > b.second.bytes; });
      const int barW = std::max(10, COLS - 52);
      for (std::size_t i = 0; i < protos.size() && i < 12; ++i) {
        double frac = st.bytes ? static_cast<double>(protos[i].second.bytes) / static_cast<double>(st.bytes) : 0;
        std::string bar(static_cast<std::size_t>(frac * barW + 0.5), '#');
        char b[160];
        std::snprintf(b, sizeof b, "%-8s %9s pkts %10s %5.1f%%  %s", protos[i].first.c_str(), fmtCount(protos[i].second.packets).c_str(),
                      fmtBytes(protos[i].second.bytes).c_str(), frac * 100, bar.c_str());
        PacketInfo fake;
        fake.proto = protos[i].first;
        line(b, rowAttr(fake));
      }
      ++y;

      // top hosts / services side by side if wide, else stacked
      auto hosts = store.top(st.hosts, 8), svc = store.top(st.services, 8);
      line("Top hosts (bytes, both directions)", A_BOLD | A_UNDERLINE);
      for (auto& h : hosts) {
        std::string n = store.learnedFrom(h.first);
        line(pad(h.first, 40) + padL(fmtCount(h.second.packets), 9) + " pkts " + padL(fmtBytes(h.second.bytes), 10) + (n.empty() ? "" : "   " + n));
      }
      ++y;
      line("Top services (by port)", A_BOLD | A_UNDERLINE);
      for (auto& s : svc) line(pad(s.first, 12) + padL(fmtCount(s.second.packets), 9) + " pkts " + padL(fmtBytes(s.second.bytes), 10));
      attron(A_DIM);
      mvprintw(LINES - 1, 0, " any key: back");
      attroff(A_DIM);
      refresh();
      int ch = readKey();
      if (ch != ERR && ch != KEY_RESIZE && ch != KEY_MOUSE) return;
    }
  }

  // flowEndpoint formats one side of a flow, falling back to the TLS server name.
  // ----------------------------------------------------------------- flows
  std::string flowEndpoint(const std::string& ip, unsigned port, const std::string& sni = "") const {
    std::string n = nameOf(ip);
    if (n.empty()) n = sni;
    std::string s = n.empty() ? ip : n;
    if (s.find(':') != std::string::npos) s = "[" + s + "]";
    return port ? s + ":" + std::to_string(port) : s;
  }

  // showFlows lists conversations, sortable, and can filter to one of them.
  void showFlows() {
    int fsel = 0, ftop = 0;
    timeout(100);
    for (;;) {
      pump();
      std::vector<const Flow*> order;
      for (auto& f : store.flows()) order.push_back(&f);
      auto key = [&](const Flow* f) -> double {
        switch (flowSort) {
          case 1: return static_cast<double>(std::chrono::duration_cast<std::chrono::microseconds>(f->last.time_since_epoch()).count());
          case 2: return static_cast<double>(f->totalBytes());
          case 3: return static_cast<double>(f->totalPackets());
          case 4: return f->expertCount;
          default: return -static_cast<double>(f->id);
        }
      };
      std::stable_sort(order.begin(), order.end(), [&](const Flow* a, const Flow* b) { return key(a) > key(b); });
      const int n = static_cast<int>(order.size()), h = LINES - 4;
      const int total = n + 1;  // row 0 is the "All packets" shortcut, flows follow
      fsel = std::clamp(fsel, 0, total - 1);
      if (fsel < ftop) ftop = fsel;
      if (fsel >= ftop + h) ftop = fsel - h + 1;

      erase();
      drawTitleBar("Flows");
      static const char* sorts[] = {"creation order", "last activity", "bytes", "packets", "problems"};
      attron(A_BOLD);
      mvprintw(1, 1, "%d flows, sorted by %s (o to change)%s", n, sorts[flowSort], store.filterText().empty() ? "" : ("    current filter: " + store.filterText()).c_str());
      attroff(A_BOLD);
      const int ew = std::max(14, (COLS - 76) / 2);
      attron(A_BOLD | A_UNDERLINE);
      mvhline(2, 0, ' ', COLS);
      mvprintw(2, 0, "%s", (padL("ID", 5) + " " + pad("Proto", 5) + " " + pad("Endpoint A (initiator)", ew) + " " + pad("Endpoint B", ew) + " " + padL("Pkts", 7) + " " +
                           padL("Bytes", 9) + " " + padL("Dur", 8) + " State").c_str());
      attroff(A_BOLD | A_UNDERLINE);
      for (int r = 0; r < h && ftop + r < total; ++r) {
        if (ftop + r == 0) {  // "All packets": leaves the flow filter
          int attr = COLOR_PAIR(kInfo) | A_BOLD | (fsel == 0 ? A_REVERSE : 0);
          attron(attr);
          mvhline(3 + r, 0, ' ', COLS);
          mvprintw(3 + r, 0, "%.*s", COLS, ("  *  All packets  (" + fmtCount(store.totalSeen()) + " captured; Enter clears the filter and shows them all)").c_str());
          attroff(attr);
          continue;
        }
        const Flow& f = *order[static_cast<std::size_t>(ftop + r - 1)];
        const char* pn = f.ipProto == 6 ? "TCP" : f.ipProto == 17 ? "UDP" : f.ipProto == 1 ? "ICMP" : f.ipProto == 58 ? "ICMP6" : "IP";
        std::string state = f.state == "SYN sent" ? "SYN sent, no reply" : f.state;
        if (f.expertCount) state += "  ! " + std::to_string(f.expertCount) + " problem(s)";
        std::string t = padL(std::to_string(f.id), 5) + " " + pad(pn, 5) + " " + pad(flowEndpoint(f.a, f.pa), ew) + " " + pad(flowEndpoint(f.b, f.pb, f.sni), ew) + " " +
                        padL(fmtCount(f.totalPackets()), 7) + " " + padL(fmtBytes(f.totalBytes()), 9) + " " + padL(fmtDuration(secsBetween(f.first, f.last)), 8) + " " + state;
        PacketInfo fake;
        fake.proto = pn;
        if (f.ipProto == 6) fake.proto = "TCP";
        int attr = rowAttr(fake);
        if (f.state == "Reset") attr = catAttr(Cat::Rst);
        if (f.state == "SYN sent" || f.expertCount) attr = COLOR_PAIR(kWarn) | A_BOLD;
        if (ftop + r == fsel) attr |= A_REVERSE;
        attron(attr);
        mvhline(3 + r, 0, ' ', COLS);
        mvprintw(3 + r, 0, "%.*s", COLS, t.c_str());
        attroff(attr);
      }
      attron(A_DIM);
      mvprintw(LINES - 1, 0, " j/k move   Enter: show its packets   a: all packets   t: follow stream   x: hide   o: sort   Backspace/q: back");
      attroff(A_DIM);
      if (!status.empty() && SteadyClock::now() < statusUntil) { attron(A_BOLD | COLOR_PAIR(kWarn)); mvhline(LINES - 1, 0, ' ', COLS); mvprintw(LINES - 1, 1, "%.*s", COLS - 2, status.c_str()); attroff(A_BOLD | COLOR_PAIR(kWarn)); }
      refresh();

      int ch = readKey();
      MEVENT me;
      switch (ch) {
        case 'q': case 27: case '\t': case KEY_BACKSPACE: case 127: case 8: return;
        case KEY_DOWN: case 'j': ++fsel; break;
        case KEY_UP: case 'k': --fsel; break;
        case KEY_NPAGE: fsel += h - 1; break;
        case KEY_PPAGE: fsel -= h - 1; break;
        case 'g': case KEY_HOME: fsel = 0; break;
        case 'G': case KEY_END: fsel = total - 1; break;
        case 'a': case 'A':  // back to every packet
          narrow("", "", true);
          follow = true;
          return;
        case 'o': flowSort = (flowSort + 1) % 5; break;
        case 'x': if (fsel > 0) { store.hideFlow(order[static_cast<std::size_t>(fsel - 1)]->id); setStatus("flow hidden from the packet list (X in packet view restores)"); } break;
        case 't': if (fsel > 0) { showStream(order[static_cast<std::size_t>(fsel - 1)]->id); timeout(100); } break;
        case '\n': case KEY_ENTER:
          if (fsel == 0) { narrow("", "", true); follow = true; return; }
          {
            const std::string flow = "flow " + std::to_string(order[static_cast<std::size_t>(fsel - 1)]->id);
            narrow(flow, flow, true);
          }
          follow = false;
          return;
        case KEY_MOUSE:
          if (getmouse(&me) == OK) {
            if (me.bstate & BUTTON4_PRESSED) fsel -= 3;
            else if (me.bstate & BUTTON5_PRESSED) fsel += 3;
            else if (me.y >= 3 && me.y < 3 + h && ftop + me.y - 3 < total) fsel = ftop + me.y - 3;
          }
          break;
        default: break;
      }
    }
  }

  // Actions bound to single keys. Each prompts if needed and reports the result on
  // the status line.
  // -------------------------------------------------------------- actions
  void promptFilter() {
    std::string text = store.filterText();
    auto validate = [](const std::string& s) { std::string err; return Filter::compile(s, err) ? std::string() : err; };
    static const std::vector<std::string> words = [] {
      std::vector<std::string> w = dissect::fieldNames();
      for (const char* k : {"and", "or", "not", "contains", "host", "src", "dst", "net", "port", "name", "domain", "flag", "flow", "len", "ttl",
                            "expert", "marked", "comment", "country", "asn", "tcp", "udp", "icmp", "arp", "ipv6", "dns", "http", "tls", "quic"})
        w.push_back(k);
      return w;
    }();
    if (readLine("Filter (Tab completes):", text, filterHist, validate, &words)) narrow(text, text, true);
  }

  // showSummary answers "what's wrong here?". Enter on a line filters the packet
  // list down to what is behind it.
  void showSummary(const std::string& startAt = "") {
    analyzer.pump(store);
    const std::vector<TriageSection> sections = triage(store);
    std::vector<std::string> filters;
    for (const TriageSection& s : sections)
      for (const TriageItem& item : s.items)
        if (!item.filter.empty()) filters.push_back(item.filter);
    auto build = [&](int w) {
      std::vector<StyledLine> v;
      std::uint64_t tag = 0;
      for (const TriageSection& s : sections) {
        v.push_back({s.title, A_BOLD | A_UNDERLINE, 0});
        for (const TriageItem& item : s.items) {
          const std::string t = (item.bad ? "  ! " : "    ") + item.text;
          v.push_back({t.substr(0, static_cast<std::size_t>(std::max(10, w))), item.bad ? static_cast<int>(COLOR_PAIR(kWarn) | A_BOLD) : static_cast<int>(A_NORMAL),
                       item.filter.empty() ? 0 : ++tag});
        }
        v.push_back({"", 0, 0});
      }
      return v;
    };
    std::uint64_t start = 0;
    for (std::size_t i = 0; i < filters.size() && !start; ++i)
      if (filters[i] == startAt) start = i + 1;
    const std::uint64_t chosen = runPager("Summary", build, true, "j/k move   Enter: show those packets   Esc or Backspace: back", start);
    if (chosen && chosen <= filters.size()) {
      const std::string& expr = filters[static_cast<std::size_t>(chosen - 1)];
      if (narrow(expr, expr, true, true)) {
        follow = false;
        jumpToIndex(0);
        setStatus("from the summary (Esc goes back to it)", 6);
      }
    }
  }

  // filterOnValue lists the selected packet's values as ready-made filters.
  void filterOnValue() {
    const Captured* c = selected();
    if (!c) return;
    const PacketInfo& i = c->info;
    std::vector<std::string> choices;
    auto add = [&](const std::string& expr) {
      std::string err;
      if (std::find(choices.begin(), choices.end(), expr) == choices.end() && Filter::compile(expr, err)) choices.push_back(expr);
    };
    for (const auto& f : i.fields)
      if (!f.value.empty() && f.value.size() <= 80 && f.value.find('"') == std::string::npos && std::string(f.name) != "dns.id")
        add(std::string(f.name) + " == \"" + fmt::printable(f.value) + "\"");
    if (!i.sni.empty() && i.sni.find('"') == std::string::npos) add("name \"" + fmt::printable(i.sni) + "\"");
    if (i.ipProto >= 0) {
      add("host " + i.src);
      add("host " + i.dst);
      add("not host " + i.src);
    }
    if (i.hasPorts) { add("port " + std::to_string(i.dport)); add("port " + std::to_string(i.sport)); }
    if (c->flowId) add("flow " + std::to_string(c->flowId));
    std::string proto = i.proto;
    for (auto& ch : proto) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    add(proto);
    if (choices.empty()) { setStatus("nothing in this packet to filter on"); return; }
    const int pick = pickList("Filter on", choices, 0);
    timeout(100);
    if (pick < 0) return;
    const std::string& value = choices[static_cast<std::size_t>(pick)];
    const std::string current = store.filterText();
    if (current.empty()) { narrow(value, value, true); return; }
    // Narrow what is shown, or start over with just this value.
    const std::string both = "(" + current + ") and " + value;
    const int how = pickList(value, {"Add to the current filter", "Replace the current filter"}, 0);
    timeout(100);
    if (how == 0) narrow(both, value, false);
    else if (how == 1) narrow(value, value, true);
  }

  void promptFind(int dir) {
    std::string text = lastFind;
    if (!readLine("Find:", text, findHist)) return;
    if (text.empty()) return;
    lastFind = text;
    findNext(dir);
  }

  void findNext(int dir) {
    if (lastFind.empty()) { setStatus("press f to search first"); return; }
    int idx = store.findText(lastFind, sel, dir);
    if (idx < 0) setStatus("not found: " + lastFind);
    else { jumpToIndex(idx); setStatus("match " + std::to_string(idx + 1) + " of " + std::to_string(store.visible().size()), 2); }
  }

  void pickPreset() {
    if (presets.empty()) {
      setStatus("no presets file found; use --presets FILE (see examples/filters.txt)", 6);
      return;
    }
    std::vector<std::string> items;
    std::size_t w = 0;
    for (auto& p : presets) w = std::max(w, p.name.size());
    for (auto& p : presets) items.push_back(pad(p.name, static_cast<int>(w)) + "  " + p.expr);
    int i = pickList("Preset filters (" + presetsFrom + ")", items, 0);
    if (i >= 0) narrow(presets[static_cast<std::size_t>(i)].expr, presets[static_cast<std::size_t>(i)].expr, true);
  }

  void savePackets(bool markedOnly) {
    std::string name = defaultSaveName();
    if (!readLine(markedOnly ? "Save marked packets to (.pcapng keeps comments):" : "Save shown packets to (.pcapng keeps comments):", name, saveHist) || name.empty()) return;
    AnyWriter w;
    std::string err;
    if (!w.open(name, err)) { setStatus(err, 6); return; }
    std::size_t n = 0;
    for (std::uint64_t no : store.visible()) {
      const Captured* c = store.find(no);
      if (!c || (markedOnly && !c->marked)) continue;
      w.write(c->raw);
      ++n;
    }
    setStatus("saved " + std::to_string(n) + " packets to " + name + (n ? "" : "  (nothing matched!)"), 6);
  }

  void exportShown() {
    std::string name = "aperture-export.csv";
    if (!readLine("Export shown packets to (.csv, .json or .txt):", name, exportHist) || name.empty()) return;
    std::string err;
    long n = exportPackets(store, name, false, err);
    setStatus(n < 0 ? err : "exported " + std::to_string(n) + " packets to " + name, 6);
  }

  void editComment() {
    const Captured* c = selected();
    if (!c) return;
    std::string text = c->raw.comment;
    if (!readLine("Comment on packet #" + std::to_string(c->no) + " (empty removes it):", text, commentHist)) return;
    store.setComment(c->no, text);
    syncSelection();
    setStatus(text.empty() ? "comment removed" : "comment added (save as .pcapng to keep it)", 3);
  }

  void toggleRecording() {
    if (!opt.readFile.empty()) { setStatus("recording is for live captures; use w to save packets from a file", 5); return; }
    auto st = session.recording();
    if (st.active) {
      session.stopRecording();
      setStatus("stopped recording " + st.file + " (" + fmtCount(st.packets) + " packets, " + fmtBytes(st.bytes) + ")", 6);
      return;
    }
    std::time_t t = std::time(nullptr);
    char b[64];
    std::strftime(b, sizeof b, "aperture-live-%Y%m%d-%H%M%S.pcapng", std::localtime(&t));
    std::string name = b;
    if (!readLine("Record new packets to (.pcap or .pcapng):", name, recHist) || name.empty()) return;
    RecorderOptions ro;
    ro.path = name;
    std::string err;
    if (!session.startRecording(ro, err)) { setStatus(err, 6); return; }
    setStatus("recording to " + name + " (R stops; packets already captured are not included, use w for those)", 6);
  }

  void loadKeyLogPrompt() {
    std::string path = analyzer.hasKeyLog() ? analyzer.keyLog().path() : (opt.keylogFile.empty() ? std::string() : opt.keylogFile);
    if (!readLine("TLS key log file (SSLKEYLOGFILE format):", path, keylogHist) || path.empty()) return;
    std::string err;
    if (!analyzer.loadKeyLog(path, err)) { setStatus(err, 6); return; }
    analyzer.pump(store);
    setStatus("loaded " + std::to_string(analyzer.keyLog().sessions()) + " TLS sessions from " + path + "; the file is re-read as it grows", 7);
  }

  void nextMarked() {
    const auto& vis = store.visible();
    const int count = static_cast<int>(vis.size());
    for (int step = 1; step <= count; ++step) {
      int idx = (sel + step) % count;
      const Captured* c = store.find(vis[static_cast<std::size_t>(idx)]);
      if (c && c->marked) { jumpToIndex(idx); return; }
    }
    setStatus("no marked packets (press m to mark)");
  }

  // handleKey is the main screen's dispatch table. It returns true to quit.
  bool handleKey(int ch) {
    MEVENT me;
    const int count = static_cast<int>(store.visible().size());
    switch (ch) {
      case 'q': wantQuit = true; break;
      case KEY_F(10): runMenu(0); break;
      case KEY_DOWN: case 'j': moveSel(1); break;
      case KEY_UP: case 'k': moveSel(-1); break;
      case KEY_NPAGE: moveSel(listH - 1); break;
      case KEY_PPAGE: moveSel(-(listH - 1)); break;
      case KEY_HOME: case 'g': jumpToIndex(0); break;
      case KEY_END: case 'G': if (count) { jumpToIndex(count - 1); follow = true; } break;
      case ' ': paused = !paused; setStatus(paused ? "paused: capture continues, new packets wait in a buffer" : "resumed", 2); break;
      case '/': promptFilter(); break;
      case 'i': showSummary(); timeout(100); break;
      case 'v': filterOnValue(); break;
      case 27: case KEY_BACKSPACE: case 127: case 8: goBack(); break;
      case 'f': promptFind(1); break;
      case 'n': findNext(1); break;
      case 'N': findNext(-1); break;
      case 'P': pickPreset(); break;
      case '\t': showFlows(); timeout(100); break;
      case 's': showStats(); timeout(100); break;
      case 'c': showCreds(); timeout(100); break;
      case 'F': showFindings(); timeout(100); break;
      case 'E': showObjects(); timeout(100); break;
      case 'e': exportShown(); break;
      case ';': editComment(); break;
      case 'R': toggleRecording(); break;
      case 'K': loadKeyLogPrompt(); break;
      case 't': if (const Captured* c = selected()) showStream(c->flowId); timeout(100); break;
      case '?': showHelp(); timeout(100); break;
      case '\n': case KEY_ENTER: showDetail(); timeout(100); break;
      case 'm': if (selNo) { store.toggleMark(selNo); syncSelection(); } break;
      case 'M': nextMarked(); break;
      case 'x': if (const Captured* c = selected()) { if (c->flowId) { store.hideFlow(c->flowId); syncSelection(); setStatus("flow #" + std::to_string(c->flowId) + " hidden (X restores)"); } else setStatus("this packet has no flow"); } break;
      case 'X': store.unhideAll(); syncSelection(); setStatus("all flows visible again", 2); break;
      case 'h': showHex = !showHex; break;
      case 'L': showLegend = !showLegend; break;
      case 'r': timeMode = (timeMode + 1) % 3; setStatus(timeMode == 0 ? "time: wall clock" : timeMode == 1 ? "time: seconds since the first packet" : "time: seconds since the previous shown packet", 2); break;
      case 'd':
        nameMode = (nameMode + 1) % 3;
        resolver.setEnabled(nameMode == 2);
        setStatus(std::string("host names: ") + nameModeLabel() + (nameMode == 2 ? "  (sends DNS queries from this machine!)" : ""), nameMode == 2 ? 6 : 3);
        break;
      case 'T': theme = (theme + 1) % themeCount(); applyTheme(theme); setStatus(std::string("theme: ") + themeName(theme), 2); break;
      case 'w': savePackets(false); break;
      case 'W': savePackets(true); break;
      case '+': case '=': case '>': splitAdj = std::min(splitAdj + 2, 500); break;
      case '-': case '_': case '<': splitAdj = std::max(splitAdj - 2, -500); break;
#ifdef KEY_SF
      case KEY_SF: splitAdj = std::min(splitAdj + 2, 500); break;   // Shift+Down: bigger packet list
#endif
#ifdef KEY_SR
      case KEY_SR: splitAdj = std::max(splitAdj - 2, -500); break;  // Shift+Up: smaller packet list
#endif
      case ']': panelScroll += 3; break;
      case '[': panelScroll = std::max(0, panelScroll - 3); break;
      case 12: clearok(stdscr, TRUE); break;  // Ctrl-L
      case KEY_MOUSE:
        if (getmouse(&me) == OK) {
          if (me.bstate & BUTTON4_PRESSED) moveSel(-3);
          else if (me.bstate & BUTTON5_PRESSED) moveSel(3);
          else if (me.y == 0) { showHelp(); timeout(100); }
          else if (me.y == 1) { int m = menuAt(me.x, me.y); if (m >= 0) runMenu(m); }
          else if (me.y == 2) promptFilter();
          else if (me.y >= listY && me.y < listY + listH) {
            int idx = top + me.y - listY;
            if (idx < count) {
              jumpToIndex(idx);
              if (me.bstate & BUTTON1_DOUBLE_CLICKED) { showDetail(); timeout(100); }
            }
          }
        }
        break;
      default: break;
    }
    return wantQuit;
  }

  // chooseInterface offers the interfaces with live packet rates, preselecting the
  // first one that is up and not loopback.
  // ------------------------------------------------------- interface picker
  bool chooseInterface(std::string& out) {
    auto ifs = listInterfaces();
    if (ifs.size() <= 1) return true;
    std::map<std::string, std::pair<std::uint64_t, SteadyClock::time_point>> prev;
    auto render = [&](std::vector<std::string>& items) {
      auto now = SteadyClock::now();
      auto cur = listInterfaces();
      items.clear();
      for (auto& i : cur) {
        std::string rate;
        if (i.rxPackets != ~0ull) {
          auto it = prev.find(i.name);
          if (it != prev.end()) {
            double dt = std::chrono::duration<double>(now - it->second.second).count();
            if (dt > 0.2) rate = "  +" + fmtCount(static_cast<std::uint64_t>(static_cast<double>(i.rxPackets - std::min(i.rxPackets, it->second.first)) / dt)) + " pkt/s";
          }
          if (it == prev.end() || std::chrono::duration<double>(now - it->second.second).count() > 0.9) prev[i.name] = {i.rxPackets, now};
        }
        items.push_back(pad(i.name, 14) + pad(i.up ? "up" : "down", 6) + padL(i.rxPackets == ~0ull ? "?" : fmtCount(i.rxPackets), 14) + " rx packets" + rate + "   " + i.description);
      }
      return true;
    };
    std::vector<std::string> items;
    render(items);
    int initial = 0;
    for (std::size_t k = 0; k < ifs.size(); ++k) if (ifs[k].up && ifs[k].name != "lo") { initial = static_cast<int>(k); break; }
    int pick = pickList("Capture on which interface?", items, initial, render);
    if (pick < 0) return false;
    out = ifs[static_cast<std::size_t>(pick)].name;
    return true;
  }

  // run sets up the terminal and the capture, then loops: take in packets, draw,
  // handle a key.
  // ------------------------------------------------------------------ main
  int run() {
    initscr();
    cbreak();
    noecho();
    keypad(stdscr, TRUE);
#ifdef NCURSES_VERSION
    set_escdelay(100);  // Esc is a command here; don't wait a second to be sure it isn't an arrow key
#endif
    curs_set(0);
    timeout(100);
    if (has_colors()) {
      start_color();
      use_default_colors();
    }
    applyTheme(theme);
    setBackground([] { erase(); drawTitleBar(); });  // until there is a capture to show
    if (opt.mouse) mousemask(BUTTON1_CLICKED | BUTTON1_DOUBLE_CLICKED | BUTTON4_PRESSED | BUTTON5_PRESSED, nullptr);

    SessionOptions so;
    so.iface = opt.iface;
    so.readFile = opt.readFile;
    so.captureFilter = opt.captureFilter;
    so.ringMb = opt.ringMb;
    so.record = opt.record;
    so.remote = opt.remote;
    if (so.iface.empty() && so.readFile.empty() && so.remote.host.empty()) {
      if (!chooseInterface(so.iface)) { endwin(); return 0; }
    }
    std::string err;
    if (!session.start(so, err)) {
      endwin();
      std::fprintf(stderr, "aperture: %s\n", err.c_str());
      return 1;
    }
    store.setReverseLookup([this](const std::string& ip) { return resolver.lookup(ip); });
    buildMenus();
    setBackground([this] { drawPacketsNoRefresh(); });
    if (opt.intel.any()) {
      std::string ierr;
      if (!applyIntel(store, opt.intel, ierr)) setStatus(ierr, 8);
    }
    if (!opt.keylogFile.empty()) {
      std::string kerr;
      if (analyzer.loadKeyLog(opt.keylogFile, kerr)) setStatus("TLS key log: " + std::to_string(analyzer.keyLog().sessions()) + " sessions from " + opt.keylogFile, 6);
      else setStatus(kerr, 6);
    }
    loadPresets();
    if (!opt.displayFilter.empty() && !applyFilter(opt.displayFilter)) { /* message already shown */ }
    if (!session.note().empty()) setStatus(session.note(), 8);

    // A file opens on its summary, once all of it is in.
    bool summaryDue = opt.openSummary && !opt.readFile.empty() && opt.displayFilter.empty();
    for (;;) {
      pump();
      drawPackets();
      if (summaryDue && session.eof() && session.buffered() == 0) {
        summaryDue = false;
        showSummary();
        continue;
      }
      timeout(!paused && session.buffered() > 0 ? 0 : 100);  // backlog: don't sit waiting for a key
      int ch = readKey();
      if (ch == ERR) continue;
      summaryDue = false;  // already working: don't interrupt
      if (handleKey(ch)) break;
    }
    setBackground(nullptr);
    endwin();
    session.stop();
    return 0;
  }
};

}  // namespace

// runApp is the UI's entry point.
int runApp(const AppOptions& opt) {
  App app(opt);
  return app.run();
}

}  // namespace aperture
