-- 为存量使用 nobody(65534) 公共 GID 的非 Owner 用户分配独立私有 GID（61000–64999）。
-- Owner 保留 20000（owner 组）不动；使用 rowid 稳定映射避免 UPDATE 过程中扫描目标列。
CREATE TEMP TABLE posix_gid_remap (rowid_old INTEGER PRIMARY KEY, new_gid INTEGER NOT NULL UNIQUE);

INSERT INTO posix_gid_remap (rowid_old, new_gid)
SELECT rowid, 61000 + (row_number() OVER (ORDER BY uid ASC) - 1)
FROM users
WHERE gid = 65534 AND uid >= 10000 AND uid <= 60000;

UPDATE users
SET gid = (SELECT new_gid FROM posix_gid_remap WHERE rowid_old = users.rowid)
WHERE rowid IN (SELECT rowid_old FROM posix_gid_remap);

DROP TABLE posix_gid_remap;
