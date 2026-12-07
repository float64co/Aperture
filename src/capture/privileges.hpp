// (C) Float64 2016 MIT license
#pragma once
// Giving up privileges once the capture is open.
//
// Opening a capture needs root or a capability; reading from it does not. Every
// byte parsed afterwards is chosen by strangers, so the process should hold as
// little as possible by then.

#include <string>

namespace aperture {

// dropPrivileges switches back to the invoking user when run under sudo, and on
// Linux discards all capabilities. It returns false, with a reason, if something
// that should have been given up could not be. It does nothing on Windows.
//
// Capabilities belong to threads on Linux, so call this before starting any.
bool dropPrivileges(std::string& err);

}  // namespace aperture
