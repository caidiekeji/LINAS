-- F-67: persist TPM 2.0 and autostart settings alongside extended VM runtime config.
ALTER TABLE vm_runtime_configs ADD COLUMN tpm INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vm_runtime_configs ADD COLUMN autostart INTEGER NOT NULL DEFAULT 0;
