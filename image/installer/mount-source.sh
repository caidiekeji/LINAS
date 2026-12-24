#!/bin/sh
# 挂载安装 ISO 介质；兼容虚拟光驱、USB 光驱、U 盘 DD/ISO 模式与 NVMe/SATA 安装介质。
set -u
MNT=/mnt/linas-iso
mkdir -p "$MNT"
if [ -f "$MNT/INSTALL/LAYOUT.DAT" ]; then
    exit 0
fi
for dev in /dev/sr* /dev/sd[a-z] /dev/sd[a-z][0-9] /dev/nvme*n1 /dev/nvme*n*p* /dev/vd[a-z] /dev/vd[a-z][0-9] /dev/mmcblk[0-9] /dev/mmcblk[0-9]p*; do
    [ -b "$dev" ] || continue
    if mount -t iso9660 -o ro "$dev" "$MNT" 2>/dev/null || mount -t vfat -o ro "$dev" "$MNT" 2>/dev/null; then
        if [ -f "$MNT/INSTALL/LAYOUT.DAT" ]; then
            exit 0
        fi
        umount "$MNT" 2>/dev/null || true
    fi
done
echo "未找到包含 INSTALL/LAYOUT.DAT 的安装介质" >&2
exit 1
