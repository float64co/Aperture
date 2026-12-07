// (C) Float64 2016 MIT license

// Tests for reading the ClientHello out of QUIC Initial packets.

#include <cassert>
#include <iostream>

#include "app/quic_initial.hpp"
#include "core/store.hpp"
#include "crypto/crypto.hpp"
#include "packet_builder.hpp"
#include "quic_builder.hpp"

using qb::quicInitial;

using namespace aperture;
using crypto::Bytes;

int main() {
  const Bytes dcid = crypto::fromHex("8394c8f03e515708");
  Bytes rec = pb::tlsClientHello("quic.example.org");
  Bytes hello(rec.begin() + 5, rec.end());  // the handshake message without its TLS record header

  QuicInitialTracker t;
  QuicHello h;
  Bytes first = quicInitial(dcid, 0, 0, hello), second = quicInitial(dcid, 1, 0, hello);
  auto r = t.feed(first.data(), first.size(), h);
  assert(r == QuicInitialTracker::Result::HelloComplete && h.sni == "quic.example.org");
  bool alpn = false;
  for (auto& n : h.notes) alpn |= n.find("ALPN protocols: h2") != std::string::npos;
  assert(alpn);
  assert(t.feed(second.data(), second.size(), h) == QuicInitialTracker::Result::AlreadyDone);

  {  // ClientHello split over two packets (large post-quantum hellos do this)
    QuicInitialTracker t2;
    const Bytes dcid2 = crypto::fromHex("0102030405060708");
    Bytes a(hello.begin(), hello.begin() + 100), b(hello.begin() + 100, hello.end());
    Bytes p1 = quicInitial(dcid2, 0, 0, a, 600), p2 = quicInitial(dcid2, 1, 100, b, 600);
    QuicHello h2;
    assert(t2.feed(p2.data(), p2.size(), h2) == QuicInitialTracker::Result::Fragment);       // out of order is fine
    assert(t2.feed(p1.data(), p1.size(), h2) == QuicInitialTracker::Result::HelloComplete && h2.sni == "quic.example.org");
  }

  {  // garbage and tampering are rejected, never crash
    Bytes p = quicInitial(dcid, 5, 0, hello);
    p[300] ^= 0x55;
    QuicInitialTracker t3;
    QuicHello h3;
    assert(t3.feed(p.data(), p.size(), h3) == QuicInitialTracker::Result::Undecryptable);
    Bytes shortHdr = {0x40, 1, 2, 3, 4, 5, 6, 7, 8};
    assert(t3.feed(shortHdr.data(), shortHdr.size(), h3) == QuicInitialTracker::Result::NotInitial);
    for (std::size_t n = 0; n < 60; ++n) t3.feed(p.data(), n, h3);  // truncations
  }

  {  // end to end through the store: the SNI shows up on the packet and its flow
    Store st;
    const std::string me = "10.0.0.1", srv = "142.250.80.46";
    Bytes a(hello.begin(), hello.begin() + 100), b(hello.begin() + 100, hello.end());
    auto feed = [&](const Bytes& udp, double t) {
      RawPacket r;
      r.data = pb::udp4(me, srv, 55555, 443, udp);
      r.wireLen = static_cast<std::uint32_t>(r.data.size());
      r.ts = std::chrono::system_clock::time_point{} + std::chrono::milliseconds(static_cast<int>(t * 1000));
      PacketInfo i = decode(r.data.data(), r.data.size(), r.wireLen);
      st.add(std::move(r), std::move(i));
    };
    feed(quicInitial(dcid, 0, 0, a, 600), 0.0);
    assert(st.find(1)->info.sni.empty());
    feed(quicInitial(dcid, 1, 100, b, 600), 0.01);
    assert(st.find(2)->info.sni == "quic.example.org");
    assert(st.find(1)->info.sni == "quic.example.org");  // the earlier fragment was updated
    assert(st.flow(1)->sni == "quic.example.org");
    std::string err;
    assert(st.setFilter("name quic.example.org", err) && st.visible().size() == 2);
  }
  std::cout << "ok\n";
}
