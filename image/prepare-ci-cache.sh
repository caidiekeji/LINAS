#!/usr/bin/env bash
# Prepare Debian package cache and ZFS kernel modules on a GitHub-hosted runner.
# Must run on an amd64 Linux host with Docker and the repository mounted.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

KERNEL_VERSION="6.12.122+deb13-amd64"
ZFS_MODULES_DIR="image/.cache/zfs-modules/${KERNEL_VERSION}"
DEB_CACHE_DIR="image/.cache/trixie-debs"

if [[ -f "${ZFS_MODULES_DIR}/zfs.ko" && -f "${ZFS_MODULES_DIR}/spl.ko" ]] \
   && compgen -G "${DEB_CACHE_DIR}/zfsutils-linux_*.deb" >/dev/null \
   && compgen -G "${DEB_CACHE_DIR}/btrfs-progs_*.deb" >/dev/null \
   && compgen -G "${DEB_CACHE_DIR}/duperemove_*.deb" >/dev/null \
   && compgen -G "${DEB_CACHE_DIR}/mdadm_*.deb" >/dev/null \
   && compgen -G "${DEB_CACHE_DIR}/7zip_*.deb" >/dev/null; then
  echo "CI image cache already prepared"
  exit 0
fi

mkdir -p "$DEB_CACHE_DIR" "$ZFS_MODULES_DIR"

docker run --rm \
  -v "${ROOT}:/work" \
  -w /work \
  -e DEBIAN_FRONTEND=noninteractive \
  -e KERNEL_VERSION="${KERNEL_VERSION}" \
  debian:trixie bash -euxo pipefail -c '
    rm -f /etc/apt/apt.conf.d/docker-clean
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/debian.sources
    cat > /etc/apt/sources.list.d/linas-ci.list <<'EOF_SOURCES'
deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] http://deb.debian.org/debian trixie main contrib non-free-firmware
deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] http://deb.debian.org/debian trixie-updates main contrib non-free-firmware
deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] http://deb.debian.org/debian-security trixie-security main contrib non-free-firmware
EOF_SOURCES
    apt-get update
    apt-get install -y --no-install-recommends ca-certificates python3

    mapfile -t PKGS < <(python3 - <<PY
import json
print("\n".join(json.load(open("image/profiles.json"))["minimal"]["packages"]))
PY
)
    apt-get install -y --no-install-recommends --download-only "${PKGS[@]}"

    apt-get install -y --no-install-recommends \
      build-essential autoconf automake libtool pkg-config file lsb-release \
      dkms libssl-dev libelf-dev bc bison flex libncurses-dev zstd \
      python3-setuptools python3-cffi libffi-dev \
      uuid-dev libblkid-dev libudev-dev zlib1g-dev libaio-dev libattr1-dev gawk
    apt-get install -y --no-install-recommends \
      "linux-headers-${KERNEL_VERSION}" \
      "linux-headers-$(echo "${KERNEL_VERSION}" | sed s/-amd64$/-common/)"
    apt-get install -y --no-install-recommends zfs-dkms || true
    dpkg --configure -a || true

    mkdir -p /lib/modules/"${KERNEL_VERSION}"
    ln -sfn "/usr/src/linux-headers-${KERNEL_VERSION}" "/lib/modules/${KERNEL_VERSION}/build"

    ZFS_VERSION="$(awk -F= "/^PACKAGE_VERSION=/{gsub(/\"/,\"\",\$2);print \$2}" /usr/src/zfs-*/dkms.conf | head -1)"
    test -n "${ZFS_VERSION}"
    copy_module() {
      local name="$1"
      local base
      for base in "/lib/modules/${KERNEL_VERSION}/updates/dkms" \
                  "/var/lib/dkms/zfs/${ZFS_VERSION}/build/module" \
                  "/var/lib/dkms/zfs/${ZFS_VERSION}/${KERNEL_VERSION}/module"; do
        if [ -f "${base}/${name}.ko" ]; then
          cp -f "${base}/${name}.ko" "image/.cache/zfs-modules/${KERNEL_VERSION}/${name}.ko"
          return 0
        fi
        if [ -f "${base}/${name}.ko.xz" ]; then
          xz -dc "${base}/${name}.ko.xz" > "image/.cache/zfs-modules/${KERNEL_VERSION}/${name}.ko"
          return 0
        fi
      done
      return 1
    }
    if ! copy_module zfs || ! copy_module spl; then
      MODDIR="/var/lib/dkms/zfs/${ZFS_VERSION}/build/module"
      dkms add -m zfs -v "${ZFS_VERSION}" || true
      dkms build -m zfs -v "${ZFS_VERSION}" -k "${KERNEL_VERSION}" --force
      cp -f "${MODDIR}/zfs.ko" "${MODDIR}/spl.ko" "image/.cache/zfs-modules/${KERNEL_VERSION}/"
    fi
    ls -lh "image/.cache/zfs-modules/${KERNEL_VERSION}"/*.ko
    test -f "image/.cache/zfs-modules/${KERNEL_VERSION}/spl.ko"
    test -f "image/.cache/zfs-modules/${KERNEL_VERSION}/zfs.ko"

    mkdir -p image/.cache/trixie-debs
    cp -f /var/cache/apt/archives/*.deb image/.cache/trixie-debs/
  '
