// (C) Float64 2016 MIT license
#pragma once
// Putting TCP messages back together before they are dissected.
//
// A message that spans segments is collected, and the packet that completes it
// is analysed as if it had carried the whole thing. Earlier segments keep their
// own partial analysis. Only segments that arrive in order are joined: a gap
// abandons the message. Memory is bounded both per message and in the number of
// messages being collected.

#include <cstddef>
#include <cstdint>
#include <string>

#include "core/capped.hpp"
#include "parse/decode.hpp"

namespace aperture {
namespace dissect {

constexpr std::size_t kMaxMessage = 64 * 1024;

// messageSize returns the size of the message that starts at d, as far as its
// protocol tells. A result larger than n means more bytes are needed; zero means
// the protocol is not one that can be joined.
std::size_t messageSize(const std::uint8_t* d, std::size_t n, const PacketInfo& p);

class MessageAssembler {
 public:
  // add looks at one decoded frame. If it completes a message begun in earlier
  // segments, p is analysed again with the whole message and the result is the
  // number of segments used. Otherwise it returns zero and leaves p alone.
  std::size_t add(const std::uint8_t* frame, std::size_t len, std::size_t wireLen, PacketInfo& p);

 private:
  struct Pending {
    std::uint32_t next = 0;  // sequence number expected next
    std::string data;
    std::size_t segments = 0;
  };
  Capped<std::string, Pending, 512> pending_;  // one per direction of a connection
};

}  // namespace dissect
}  // namespace aperture
