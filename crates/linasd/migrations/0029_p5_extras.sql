-- P5 completion extras: persist scheduled install payload (signed bundle directory/options).
ALTER TABLE install_schedules ADD COLUMN payload_json TEXT NOT NULL DEFAULT '{}';
