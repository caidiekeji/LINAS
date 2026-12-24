-- F-67: OS type is guest metadata and only drives recommendations (e.g. Windows 11), never forces TPM.
ALTER TABLE vms ADD COLUMN os_type TEXT NOT NULL DEFAULT 'linux';
