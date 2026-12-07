// (C) Float64 2016 MIT license

// Reverse DNS in the background.

#include "net/resolver.hpp"

#if defined(__unix__) || defined(__APPLE__)
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#define APERTURE_HAVE_GETNAMEINFO 1
#elif defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#define APERTURE_HAVE_GETNAMEINFO 1
#endif

namespace aperture {
namespace {

// reverse does one blocking lookup.
std::string reverse(const std::string& ip) {
#ifdef APERTURE_HAVE_GETNAMEINFO
#ifdef _WIN32
  // Winsock must be started once; it is released when the process exits.
  static const bool started = [] { WSADATA data; return WSAStartup(MAKEWORD(2, 2), &data) == 0; }();
  if (!started) return "";
#endif
  char host[256];
  sockaddr_in a4{};
  sockaddr_in6 a6{};
  int rc;
  if (inet_pton(AF_INET, ip.c_str(), &a4.sin_addr) == 1) {
    a4.sin_family = AF_INET;
    rc = getnameinfo(reinterpret_cast<sockaddr*>(&a4), sizeof a4, host, sizeof host, nullptr, 0, NI_NAMEREQD);
  } else if (inet_pton(AF_INET6, ip.c_str(), &a6.sin6_addr) == 1) {
    a6.sin6_family = AF_INET6;
    rc = getnameinfo(reinterpret_cast<sockaddr*>(&a6), sizeof a6, host, sizeof host, nullptr, 0, NI_NAMEREQD);
  } else {
    return "";
  }
  return rc == 0 ? host : "";
#else
  (void)ip;
  return "";
#endif
}

}  // namespace

Resolver::Resolver() = default;

Resolver::~Resolver() {
  stop_ = true;
  cv_.notify_all();
  if (th_.joinable()) th_.join();
}

// Resolver::lookup never blocks: it answers from the cache and queues misses.
std::string Resolver::lookup(const std::string& ip) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = cache_.find(ip);
  if (it != cache_.end()) return it->second;
  if (enabled_ && queue_.size() < 1000) {
    cache_[ip] = "";  // placeholder so we only ask once
    queue_.push_back(ip);
    // Started on first use, which is after the capture has dropped privileges.
    if (!th_.joinable()) th_ = std::thread([this] { run(); });
    cv_.notify_one();
  }
  return "";
}

// Resolver::run works through the queue, without holding the lock during a
// lookup.
void Resolver::run() {
  for (;;) {
    std::string ip;
    {
      std::unique_lock<std::mutex> lk(mu_);
      cv_.wait(lk, [&] { return stop_ || !queue_.empty(); });
      if (stop_) return;
      ip = queue_.front();
      queue_.pop_front();
    }
    std::string name = reverse(ip);
    std::lock_guard<std::mutex> lk(mu_);
    cache_[ip] = name;
  }
}

}  // namespace aperture
