// (C) Float64 2016 MIT license

// See privileges.hpp.

#include "capture/privileges.hpp"

#if !defined(_WIN32)
#include <grp.h>
#include <pwd.h>
#include <sys/types.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#endif
#if defined(__linux__)
#include <linux/capability.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif

namespace aperture {

bool dropPrivileges(std::string& err) {
#if defined(_WIN32)
  (void)err;
  return true;
#else
  // Under sudo, become the person who typed the command again. Files written
  // from here on (recordings, exports) then belong to them. A plain root login
  // has no one to return to and keeps its user id.
  const char* su = std::getenv("SUDO_UID");
  const char* sg = std::getenv("SUDO_GID");
  if (geteuid() == 0 && su && sg) {
    const uid_t uid = static_cast<uid_t>(std::strtoul(su, nullptr, 10));
    const gid_t gid = static_cast<gid_t>(std::strtoul(sg, nullptr, 10));
    if (uid != 0) {
      const passwd* pw = getpwuid(uid);
      // Order matters: groups first, because changing them needs root.
      if ((pw ? initgroups(pw->pw_name, gid) : setgroups(0, nullptr)) != 0 || setgid(gid) != 0 || setuid(uid) != 0) {
        err = std::string("could not drop root: ") + std::strerror(errno);
        return false;
      }
      if (pw) setenv("HOME", pw->pw_dir, 1);
    }
  }
#if defined(__linux__)
  __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
  __user_cap_data_struct none[2] = {};
  if (syscall(SYS_capset, &header, none) != 0 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
    err = std::string("could not drop capabilities: ") + std::strerror(errno);
    return false;
  }
#endif
  return true;
#endif
}

}  // namespace aperture
