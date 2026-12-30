-- 影音子应用统一使用主 NAS 身份（linas_session）与 linasd 用户/组目录，
-- 删除应用本地账号与会话孤岛表，并清理应用本地旁路保存的 DLNA 配置。
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS users;
DELETE FROM app_settings WHERE key = 'media.dlna';
