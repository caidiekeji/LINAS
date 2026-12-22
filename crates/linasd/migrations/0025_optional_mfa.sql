-- 双因素认证改为默认可选：修复旧版本初始化时被强制写入的 Owner mfa_required。
UPDATE users
SET mfa_required = 0, updated_at = datetime('now')
WHERE role = 'owner'
  AND auth_source = 'local'
  AND mfa_required = 1
  AND mfa_methods = '[]';
