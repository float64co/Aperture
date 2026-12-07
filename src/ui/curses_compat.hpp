// (C) Float64 2016 MIT license
#pragma once
// One include for both ncurses (Linux/macOS) and PDCurses (Windows).
#if defined(_WIN32)
#define PDC_NCMOUSE  // ncurses-style getmouse()/MEVENT instead of PDCurses' own mouse API
#endif
#include <curses.h>

// Fallbacks for constants that not every curses defines.
#ifndef BUTTON5_PRESSED
#define BUTTON5_PRESSED 0  // wheel-down; absent in older curses
#endif
#ifndef A_DIM
#define A_DIM A_NORMAL
#endif
