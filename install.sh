#!/bin/sh
# (C) Float64 2016 MIT license

# Install Aperture for all users into /usr/local.  Usage: ./install.sh [uninstall]
#
# /usr/local/bin/aperture is a small launcher. Members of the "aperture" group get the
# copy that holds CAP_NET_RAW; everyone else gets the ordinary binary.
set -eu
cd "$(dirname "$0")"

PREFIX=/usr/local
LIBEXEC=$PREFIX/libexec/aperture
GROUP=aperture

as_root() { if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi; }
# Under sudo, still build as the invoking user so build files are not owned by root.
as_user() { if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then sudo -u "$SUDO_USER" "$@"; else "$@"; fi; }

case "${1:-install}" in
  uninstall)
    as_root rm -rf "$PREFIX/bin/aperture" "$LIBEXEC" "$PREFIX/share/aperture"
    echo "Uninstalled. The '$GROUP' group was kept (remove it with: sudo groupdel $GROUP)."
    exit 0 ;;
  install) ;;
  *) echo "usage: $0 [uninstall]" >&2; exit 2 ;;
esac

as_user cmake -S . -B build-install -DCMAKE_BUILD_TYPE=Release
as_user cmake --build build-install --target aperture --parallel 8

# The real binary goes to libexec; the launcher takes its place in bin.
as_root install -d -m 755 "$PREFIX/bin" "$LIBEXEC" "$PREFIX/share/aperture/examples"
as_root install -m 755 build-install/aperture "$LIBEXEC/aperture"
as_root cp -R examples/. "$PREFIX/share/aperture/examples/"
as_root cp LICENSE THIRD_PARTY_LICENSES "$PREFIX/share/aperture/"
as_root chmod -R a+rX "$PREFIX/share/aperture"

if [ "$(uname -s)" = Linux ] && command -v setcap >/dev/null 2>&1 || [ -x /usr/sbin/setcap ]; then
  getent group "$GROUP" >/dev/null || as_root groupadd --system "$GROUP"
  as_root install -m 750 -g "$GROUP" build-install/aperture "$LIBEXEC/aperture-capture"
  as_root setcap cap_net_raw+ep "$LIBEXEC/aperture-capture"
  capture="To allow live capture without sudo: sudo usermod -aG $GROUP NAME  (then log in again)"
else
  as_root rm -f "$LIBEXEC/aperture-capture"
  capture="setcap not available: live capture needs sudo."
fi

launcher=build-install/aperture-launcher
as_user tee "$launcher" >/dev/null <<LAUNCHER
#!/bin/sh
[ -x "$LIBEXEC/aperture-capture" ] && exec "$LIBEXEC/aperture-capture" "\$@"
exec "$LIBEXEC/aperture" "\$@"
LAUNCHER
as_root install -m 755 "$launcher" "$PREFIX/bin/aperture"

echo "Installed: $PREFIX/bin/aperture"
echo "$capture"
