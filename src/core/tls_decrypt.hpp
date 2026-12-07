// (C) Float64 2016 MIT license
#pragma once
// TLS decryption from an SSLKEYLOGFILE (NSS key log format), for TLS 1.2 and 1.3 with
// AES-128/256-GCM and ChaCha20-Poly1305. CBC suites and 0-RTT early data are not supported.
#include <map>
#include <string>
#include <vector>

#include "app/dirdata.hpp"
#include "core/store.hpp"
#include "crypto/crypto.hpp"

namespace aperture {

// KeyLog holds the session secrets a browser or library wrote to the file named
// by SSLKEYLOGFILE, indexed by each connection's client random.
class KeyLog {
 public:
  struct Secrets {
    crypto::Bytes master;                          // TLS 1.2: CLIENT_RANDOM
    crypto::Bytes cHs, sHs, cAp, sAp;              // TLS 1.3 traffic secrets
  };
  bool load(const std::string& path, std::string& err);
  bool refresh();  // re-reads the file if it grew (browsers append as they go); true if new secrets appeared
  const Secrets* find(const std::string& clientRandomHex) const;
  std::size_t sessions() const { return map_.size(); }
  const std::string& path() const { return path_; }

 private:
  bool parse(const std::string& text);
  std::map<std::string, Secrets> map_;
  std::string path_;
  std::uintmax_t seenSize_ = 0;
};

// DecRecord is one decrypted TLS record.
struct DecRecord {
  int role = 0;                 // 0 = client -> server, 1 = server -> client
  std::uint64_t packetNo = 0;   // packet carrying the start of the record
  unsigned type = 0;            // inner content type: 22 handshake, 23 application data, 21 alert
  std::string plain;
};

// TlsDecrypted is the outcome for one connection. status explains in words why
// nothing could be read, when that is the case.
struct TlsDecrypted {
  bool tls = false;             // this flow carries a TLS handshake we could parse
  bool decrypted = false;       // at least one record was decrypted
  std::string version, cipher, status;
  std::vector<DecRecord> records;
  DirData app[2];               // decrypted application data per role (client, server)
  std::map<std::uint64_t, std::vector<std::string>> notes;  // packet -> lines about what was decrypted
  std::size_t undecryptable = 0;
};

// decryptFlow reassembles a flow and decrypts it.
TlsDecrypted decryptFlow(const Store& store, const KeyLog& keys, std::uint32_t flowId);

// Same, from two already-reassembled directions (dir 0 = flow initiator). Exposed for tests.
TlsDecrypted decryptStreams(const DirData dir[2], const KeyLog& keys);

}  // namespace aperture
