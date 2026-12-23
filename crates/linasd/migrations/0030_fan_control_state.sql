ALTER TABLE fan_policies ADD COLUMN hysteresis_c INTEGER NOT NULL DEFAULT 3;
ALTER TABLE fan_policies ADD COLUMN manual_pwm INTEGER NOT NULL DEFAULT 140;
ALTER TABLE fan_policies ADD COLUMN last_pwm INTEGER;
ALTER TABLE fan_policies ADD COLUMN last_temp_c INTEGER;
ALTER TABLE fan_policies ADD COLUMN applied_status TEXT NOT NULL DEFAULT 'applied';
ALTER TABLE fan_policies ADD COLUMN applied_error TEXT;
ALTER TABLE fan_policies ADD COLUMN last_applied_at TEXT;

CREATE TABLE IF NOT EXISTS fan_tests (
    id TEXT PRIMARY KEY,
    chip TEXT NOT NULL,
    fan TEXT NOT NULL,
    pwm INTEGER NOT NULL,
    started_at TEXT NOT NULL,
    ends_at TEXT NOT NULL,
    started_by TEXT NOT NULL,
    UNIQUE(chip, fan)
);
