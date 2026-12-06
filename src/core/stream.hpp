#pragma once
// TCP stream reassembly ("follow stream").
#include <string>
#include <vector>

#include "core/store.hpp"

namespace photon {

struct StreamChunk {
  int dir = 0;  // 0 = client (flow initiator) -> server, 1 = server -> client
  std::string data;
  std::uint64_t firstPacket = 0;
  bool gap = false;  // data is a "[N bytes missing]" marker
};

struct Stream {
  std::vector<StreamChunk> chunks;
  std::uint64_t bytes[2] = {0, 0};
  std::uint64_t missingBytes = 0;
  std::string client, server;
};

// Rebuilds the byte streams of a TCP flow from the packets still in the store.
Stream followStream(const Store& store, std::uint32_t flowId);

}  // namespace photon
