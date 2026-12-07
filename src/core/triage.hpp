// (C) Float64 2016 MIT license
#pragma once
// "What's wrong in this capture?": a one-screen summary in which every line
// leads to the packets behind it.

#include <string>
#include <vector>

#include "core/store.hpp"

namespace aperture {

struct TriageItem {
  std::string text;
  std::string filter;  // display filter showing the packets behind the line ("" = none)
  bool bad = false;    // worth attention
};

struct TriageSection {
  std::string title;
  std::vector<TriageItem> items;
};

// triage reads the packets the Store holds. Sections with nothing to say are
// left out.
std::vector<TriageSection> triage(const Store& store);

}  // namespace aperture
