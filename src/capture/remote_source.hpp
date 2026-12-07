// (C) Float64 2016 MIT license
#pragma once
// Capturing on another machine: tcpdump runs there over ssh and its pcap stream
// is read here.

#include <memory>
#include <string>

#include "capture/capture_source.hpp"

namespace aperture {

struct RemoteOptions {
  std::string host;                    // "user@host", as ssh takes it
  std::string iface = "any";           // interface on that machine
  std::string filter = "not port 22";  // tcpdump syntax; the default keeps our own session out
  bool sudo = false;                   // run tcpdump with "sudo -n" there
};

// remoteCommand is the command line given to the remote shell. Every value in it
// is quoted.
std::string remoteCommand(const RemoteOptions& opt);

// makeRemoteSource returns null on platforms without it. open() takes no
// interface name: everything comes from the options.
std::unique_ptr<CaptureSource> makeRemoteSource(const RemoteOptions& opt);

}  // namespace aperture
