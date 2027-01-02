#!/usr/bin/env bash
# Prepare Debian package cache, self-maintained LINAS kernel (+ matching initramfs
# and ZFS modules) on a GitHub-hosted runner.
# Must run on an amd64 Linux host with Docker and the repository mounted.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

read_env() {
  local key="$1"
  sed -n "s/^${key}=//p" kernel/version.env | tail -n 1 | tr -d '"' | tr -d "'"
}
KERNEL_BASE="$(read_env KERNEL_BASE_VERSION)"
KERNEL_SUFFIX="$(read_env KERNEL_LINAS_SUFFIX)"
KERNEL_VERSION="${KERNEL_BASE}${KERNEL_SUFFIX}"
LINAS_KERNEL_DIR="image/.cache/linas-kernel"
ZFS_MODULES_DIR="image/.cache/zfs-modules/${KERNEL_VERSION}"
DEB_CACHE_DIR="image/.cache/trixie-debs"

if [[ -f "${LINAS_KERNEL_DIR}/vmlinuz-${KERNEL_VERSION}" \
   && -f "${LINAS_KERNEL_DIR}/modules-${KERNEL_VERSION}.tar.gz" \
   && -f "${LINAS_KERNEL_DIR}/initrd.img-${KERNEL_VERSION}" \
   && -f "${LINAS_KERNEL_DIR}/build-info.json" \
   && -f "${LINAS_KERNEL_DIR}/config" \
   && -f "${ZFS_MODULES_DIR}/zfs.ko" && -f "${ZFS_MODULES_DIR}/spl.ko" ]] \
   && compgen -G "${DEB_CACHE_DIR}/zfsutils-linux_*.deb" >/dev/null \
   && compgen -G "${DEB_CACHE_DIR}/btrfs-progs_*.deb" >/dev/null \
   && compgen -G "${DEB_CACHE_DIR}/duperemove_*.deb" >/dev/null \
   && compgen -G "${DEB_CACHE_DIR}/mdadm_*.deb" >/dev/null \
   && compgen -G "${DEB_CACHE_DIR}/7zip_*.deb" >/dev/null \
   && compgen -G "${DEB_CACHE_DIR}/efibootmgr_*.deb" >/dev/null \
   && compgen -G "${DEB_CACHE_DIR}/docker.io_*.deb" >/dev/null \
   && compgen -G "${DEB_CACHE_DIR}/tini_*.deb" >/dev/null \
   && [[ -s image/.cache/tools/k3s ]]; then
  echo "CI image cache already prepared"
  exit 0
fi

mkdir -p "$DEB_CACHE_DIR" "$ZFS_MODULES_DIR" "$LINAS_KERNEL_DIR"

docker run --rm \
  -v "${ROOT}:/work" \
  -w /work \
  -e DEBIAN_FRONTEND=noninteractive \
  -e KERNEL_VERSION="${KERNEL_VERSION}" \
  -e KERNEL_BASE="${KERNEL_BASE}" \
  -e LINAS_KERNEL_DIR="${LINAS_KERNEL_DIR}" \
  -e ZFS_MODULES_DIR="${ZFS_MODULES_DIR}" \
  debian:trixie bash -euxo pipefail -c '
    rm -f /etc/apt/apt.conf.d/docker-clean
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/debian.sources
    cat > /etc/apt/sources.list.d/linas-ci.list <<'EOF_SOURCES'
deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] http://deb.debian.org/debian trixie main contrib non-free-firmware
deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] http://deb.debian.org/debian trixie-updates main contrib non-free-firmware
deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] http://deb.debian.org/debian-security trixie-security main contrib non-free-firmware
EOF_SOURCES
    apt-get update
    apt-get install -y --no-install-recommends ca-certificates python3 curl

    mapfile -t PKGS < <(python3 - <<PY
import json
print("\n".join(json.load(open("image/profiles.json"))["minimal"]["packages"]))
PY
)
    apt-get install -y --no-install-recommends --download-only "${PKGS[@]}"
    # ISO 离线运行时组件仓库所需的 Docker/containerd 包（--download-only 落入 apt 缓存后统一复制到 trixie-debs）
    apt-get install -y --no-install-recommends --download-only \
      docker.io docker-cli docker-compose containerd runc tini

    apt-get install -y --no-install-recommends \
      build-essential autoconf automake libtool pkg-config file lsb-release \
      dkms libssl-dev libelf-dev bc bison flex libncurses-dev zstd \
      xz-utils cpio kmod patch \
      python3-setuptools python3-cffi libffi-dev \
      uuid-dev libblkid-dev libudev-dev zlib1g-dev libaio-dev libattr1-dev gawk \
      initramfs-tools
    apt-get install -y --no-install-recommends zfs-dkms || true
    dpkg --configure -a || true

    ZFS_VERSION="$(awk -F= "/^PACKAGE_VERSION=/{gsub(/\"/,\"\",\$2);print \$2}" /usr/src/zfs-*/dkms.conf | head -1)"
    test -n "${ZFS_VERSION}"

    # 1) 编译自研内核（补丁零 fuzz 应用、fragment 生效校验均在 kernel/build.py 内完成）
    python3 kernel/build.py \
      --work-dir /tmp/linas-kernel-work \
      --out "${LINAS_KERNEL_DIR}" \
      --jobs "$(nproc)"
    REL="${KERNEL_VERSION}"
    KOUT="${LINAS_KERNEL_DIR}"
    test -s "${KOUT}/vmlinuz-${REL}"
    test -s "${KOUT}/modules-${REL}.tar.gz"
    test -s "${KOUT}/config"

    # 2) 安装自研内核模块树与配置，生成版本匹配的 initramfs（供 UKI 使用）
    tar -xzf "${KOUT}/modules-${REL}.tar.gz" -C /
    mkdir -p /boot "/lib/modules/${REL}"
    cp -f "${KOUT}/config" "/boot/config-${REL}"
    ln -sfn "/tmp/linas-kernel-work/linux-${KERNEL_BASE}" "/lib/modules/${REL}/build"
    update-initramfs -c -k "${REL}"
    cp -f "/boot/initrd.img-${REL}" "${KOUT}/initrd.img-${REL}"
    test -s "${KOUT}/initrd.img-${REL}"

    # 3) 针对自研内核源码编译 OpenZFS（ZFS 模块必须与镜像内核 vermagic 完全一致）
    ln -sfn "/tmp/linas-kernel-work/linux-${KERNEL_BASE}" "/lib/modules/${REL}/build"
    dkms add -m zfs -v "${ZFS_VERSION}" || true
    dkms build -m zfs -v "${ZFS_VERSION}" -k "${REL}" --force
    copy_ko() {
      local name="$1"
      # DKMS 3.x 产物位于 /var/lib/dkms/zfs/<ver>/<kernel>/<arch>/module/<name>.ko
      local found=""
      found="$(find "/var/lib/dkms/zfs/${ZFS_VERSION}/${REL}" -type f -name "${name}.ko*" 2>/dev/null | head -1)"
      if [ -z "${found}" ]; then
        found="$(find "/var/lib/dkms/zfs/${ZFS_VERSION}/build" -type f -name "${name}.ko*" 2>/dev/null | head -1)"
      fi
      if [ -z "${found}" ]; then
        echo "cannot locate ${name}.ko under /var/lib/dkms/zfs/${ZFS_VERSION}" >&2
        find "/var/lib/dkms/zfs/${ZFS_VERSION}" -type f -name "*.ko*" -ls || true
        return 1
      fi
      case "${found}" in
        *.ko) cp -f "${found}" "${ZFS_MODULES_DIR}/${name}.ko" ;;
        *.ko.xz) xz -dc "${found}" > "${ZFS_MODULES_DIR}/${name}.ko" ;;
        *.ko.gz) gzip -dc "${found}" > "${ZFS_MODULES_DIR}/${name}.ko" ;;
        *.ko.zst) zstd -dc "${found}" > "${ZFS_MODULES_DIR}/${name}.ko" ;;
        *) echo "unsupported module format: ${found}" >&2; return 1 ;;
      esac
    }
    copy_ko zfs
    copy_ko spl
    ls -lh "${ZFS_MODULES_DIR}"/{zfs,spl}.ko
    test -s "${ZFS_MODULES_DIR}/spl.ko"
    test -s "${ZFS_MODULES_DIR}/zfs.ko"

    mkdir -p image/.cache/trixie-debs
    cp -f /var/cache/apt/archives/*.deb image/.cache/trixie-debs/
  '

test -s "${LINAS_KERNEL_DIR}/vmlinuz-${KERNEL_VERSION}"
test -s "${LINAS_KERNEL_DIR}/modules-${KERNEL_VERSION}.tar.gz"
test -s "${LINAS_KERNEL_DIR}/initrd.img-${KERNEL_VERSION}"
test -s "${ZFS_MODULES_DIR}/zfs.ko"
test -s "${ZFS_MODULES_DIR}/spl.ko"

# K3s 离线组件：复用 build.py 的固定版本、URL 与 SHA-256 校验下载到缓存目录
python3 - <<'PYK3S'
import sys
sys.path.insert(0, "image")
import build
build.ensure_download(build.K3S_URL, build.TOOLS / "k3s", build.K3S_SHA256)
PYK3S
