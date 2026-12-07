// (C) Float64 2016 MIT license
#pragma once
// Stream reassembly for TCP flows, and datagram listing for UDP flows ("follow stream").
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "app/dirdata.hpp"
#include "core/store.hpp"

namespace aperture {

// StreamChunk is a run of bytes sent in one direction.
struct StreamChunk {
  int dir = 0;  // 0 = client (flow initiator) -> server, 1 = server -> client
  std::string data;
  std::uint64_t firstPacket = 0;
  bool gap = false;  // data is a "[N bytes missing]" marker
};

// Stream is a conversation laid out for reading.
struct Stream {
  std::vector<StreamChunk> chunks;
  std::uint64_t bytes[2] = {0, 0};
  std::uint64_t missingBytes = 0;
  std::string client, server;
  bool udp = false;  // one chunk per datagram
};

// Rebuilds the byte streams of a TCP flow (or the datagrams of a UDP flow) from the packets still in the store.
Stream followStream(const Store& store, std::uint32_t flowId);

// Reassembled is the two byte streams of a TCP flow, kept separate, for the
// protocol decoders.
struct Reassembled {
  DirData dir[2];  // [0] flow initiator -> other side, [1] the reverse
  std::string client, server;
};

// reassemble builds those streams, noting where bytes are missing.
Reassembled reassemble(const Store& store, std::uint32_t flowId);

}  // namespace aperture
