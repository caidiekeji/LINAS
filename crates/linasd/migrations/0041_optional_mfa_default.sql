-- 双因素认证默认可选：覆盖 0026 强制写入的管理员 MFA 策略，保留用户主动开启的选项。
UPDATE system_settings
SET value = json_set(value, '$.admin_mfa_required', json('false')),
    updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
WHERE key = 'auth.policy'
  AND COALESCE(json_extract(value, '$.admin_mfa_required'), 0) != 0;

-- 清理旧版本为未绑定 MFA 方式的 Owner/Admin 自动写入的账户级强制标志；已绑定验证器的不受影响。
UPDATE users
SET mfa_required = 0,
    updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
WHERE role IN ('owner', 'admin')
  AND mfa_required = 1
  AND mfa_methods = '[]';
