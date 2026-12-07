// (C) Float64 2016 MIT license
#pragma once
// "aperture dump": a command line that behaves like tcpdump's.
//
// It is also selected when the program is run under the name "tcpdump".

namespace aperture {

// runDump parses tcpdump-style arguments (argv[0] is skipped) and captures.
int runDump(int argc, char** argv);

}  // namespace aperture
