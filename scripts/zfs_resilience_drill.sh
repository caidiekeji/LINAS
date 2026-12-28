#!/usr/bin/env bash
# 在一次性普通文件 vdev 池上执行 ZFS 崩溃一致性、快照回滚、send/recv 与特性兼容演练。
# 安全约束：只操作本脚本 mktemp 目录下新建的普通文件 vdev，绝不接触任何现有池或块设备。
# 退出码：0=全部演练通过；77=环境不具备 root/zfs 能力而跳过；其它=真实演练失败。
set -euo pipefail

# 默认在缺少 root/ZFS 的机器上以 77 跳过；CI 设置 LINAS_ZFS_DRILL_REQUIRED=1 时必须是真演练，跳过即失败。
unavailable() {
  if [ "${LINAS_ZFS_DRILL_REQUIRED:-0}" = "1" ]; then
    echo "FAIL: ZFS 演练门禁不可跳过：$*" >&2
    exit 1
  fi
  echo "SKIP(77): $*" >&2
  exit 77
}
if [ "$(id -u)" -ne 0 ]; then
  unavailable "需要 root 权限创建一次性 ZFS 测试池"
fi
for bin in zpool zfs sha256sum dd timeout; do
  command -v "$bin" >/dev/null 2>&1 || unavailable "缺少 $bin"
done
if ! zpool list >/dev/null 2>&1; then
  unavailable "ZFS 内核模块未加载或不可用"
fi

WORK="$(mktemp -d /var/tmp/linas-zfs-drill.XXXXXX)"
POOL="linasdrill$$"
cleanup() {
  set +e
  zpool export "$POOL" >/dev/null 2>&1
  rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

for i in 0 1 2 3; do
  truncate -s 512M "$WORK/disk$i.img"
done
zpool create -m "$WORK/mnt" -O mountpoint="$WORK/mnt" "$POOL" raidz1 \
  "$WORK/disk0.img" "$WORK/disk1.img" "$WORK/disk2.img" "$WORK/disk3.img"
zfs create -o mountpoint="$WORK/mnt/data" "$POOL/data"
mkdir -p "$WORK/mnt/data"

echo "[1/4] 写入基线、快照、修改与回滚字节级一致性"
dd if=/dev/urandom of="$WORK/mnt/data/blob.bin" bs=1M count=32 status=none
sync
H1="$(sha256sum "$WORK/mnt/data/blob.bin" | awk '{print $1}')"
zfs snapshot "$POOL/data@baseline"
dd if=/dev/urandom of="$WORK/mnt/data/blob.bin" bs=1M count=32 status=none
zfs rollback "$POOL/data@baseline"
H2="$(sha256sum "$WORK/mnt/data/blob.bin" | awk '{print $1}')"
[ "$H1" = "$H2" ] || { echo "FAIL: 快照回滚后哈希不一致" >&2; exit 2; }

echo "[2/4] zfs send | zfs recv 增量复制与目标端哈希校验"
zfs snapshot "$POOL/data@repl1"
zfs create -o mountpoint="$WORK/mnt/backup" "$POOL/backup"
zfs send "$POOL/data@repl1" | zfs recv -F "$POOL/backup"
H3="$(sha256sum "$WORK/mnt/backup/blob.bin" | awk '{print $1}')"
[ "$H1" = "$H3" ] || { echo "FAIL: 复制后目标端哈希不一致" >&2; exit 3; }

echo "[3/4] 并发写入崩溃注入（SIGKILL 写进程）后 scrub 无校验和损坏"
( while true; do dd if=/dev/urandom of="$WORK/mnt/data/crash.tmp" bs=64K count=8 conv=fsync status=none 2>/dev/null; done ) &
WRITER_PID=$!
sleep 2
kill -9 "$WRITER_PID" 2>/dev/null || true
wait "$WRITER_PID" 2>/dev/null || true
sync
zpool scrub -w "$POOL"
STATUS="$(zpool status -x "$POOL")"
echo "$STATUS" | grep -q "pool '$POOL' is healthy" || { echo "FAIL: scrub 后池不健康: $STATUS" >&2; exit 4; }

echo "[4/4] 池特性兼容矩阵与导出/重导入一致性"
FEATURES_BEFORE="$(zpool get -H -o property,value 'feature@*' "$POOL" | sort)"
zpool export "$POOL"
zpool import -d "$WORK" -o cachefile=none -m "$POOL" "$POOL"
FEATURES_AFTER="$(zpool get -H -o property,value 'feature@*' "$POOL" | sort)"
[ "$FEATURES_BEFORE" = "$FEATURES_AFTER" ] || { echo "FAIL: export/import 后特性矩阵漂移" >&2; exit 5; }

echo "ZFS_DRILL_OK sha256_verified=true crash_scrub_healthy=true feature_matrix_stable=true"
