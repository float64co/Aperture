// (C) Float64 2016 MIT license
#pragma once
// QUIC Initial packets are encrypted with keys anyone can derive from the connection ID (RFC 9001 section 5.2),
// so a passive observer can read the TLS ClientHello inside: server name, ALPN, versions.
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace aperture {

// QuicHello is what the ClientHello revealed.
struct QuicHello {
  std::string sni;
  std::vector<std::string> notes;  // lines describing the decoded ClientHello
};

// QuicInitialTracker collects each connection's ClientHello, which may be split
// over several packets and arrive out of order.
class QuicInitialTracker {
 public:
  enum class Result {
    NotInitial,     // not a QUIC Initial we understand (short header, other version, ...)
    Undecryptable,  // looked like an Initial but authentication failed
    Fragment,       // decrypted; the ClientHello continues in another packet
    HelloComplete,  // the ClientHello is now complete: `hello` is filled in
    AlreadyDone,    // decrypted, but this connection's hello was already reported
  };
  // `udp` is one UDP payload sent by the client. Safe on arbitrary bytes.
  Result feed(const std::uint8_t* udp, std::size_t n, QuicHello& hello);
  void clear() { conns_.clear(); }

 private:
  struct Conn {
    std::map<std::size_t, std::string> frags;  // CRYPTO data by offset
    bool done = false;
  };
  std::map<std::string, Conn> conns_;  // keyed by the client's original destination connection ID
};

}  // namespace aperture
