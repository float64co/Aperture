#pragma once
#include "core/intel.hpp"
#include "core/store.hpp"

namespace aperture {

// Loads the files named in `opt` and attaches them to the store. Returns false (with a message) on a bad file.
bool applyIntel(Store& store, const IntelOptions& opt, std::string& err);

}  // namespace aperture
