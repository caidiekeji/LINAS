-- 跨进程转码租约由主控统一仲裁：硬件会话租约与 CPU 并发槽位都落在同一张表，
-- 媒体进程只能通过主控 Unix socket 内部 API 申请/续期/释放，避免各进程本地计数互不可见。
CREATE TABLE IF NOT EXISTS transcode_leases (
    id TEXT PRIMARY KEY,
    app TEXT NOT NULL,
    media_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('hw', 'cpu')),
    pci_address TEXT NOT NULL DEFAULT '',
    hw_detail TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'released', 'expired')),
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_transcode_leases_active ON transcode_leases (status, kind, expires_at);
CREATE INDEX IF NOT EXISTS idx_transcode_leases_pci ON transcode_leases (pci_address, kind, status);

-- 旧版本媒体进程直接写 gpu_assignments 留下的转码会话行没有心跳，升级后全部作废；
-- 新的租约只记录在 transcode_leases。
DELETE FROM gpu_assignments WHERE assigned_type = 'transcode';