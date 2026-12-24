-- 多文件系统存储池（ZFS/Btrfs/ext4+mdadm）、ZFS 去重与外部盘自动挂载元数据。
ALTER TABLE storage_pools ADD COLUMN fs_type TEXT NOT NULL DEFAULT 'zfs';
ALTER TABLE storage_pools ADD COLUMN fs_device TEXT NOT NULL DEFAULT '';
ALTER TABLE storage_datasets ADD COLUMN dedup INTEGER NOT NULL DEFAULT 0;
ALTER TABLE external_mounts ADD COLUMN auto_mount INTEGER NOT NULL DEFAULT 0;
ALTER TABLE external_mounts ADD COLUMN uuid TEXT NOT NULL DEFAULT '';
