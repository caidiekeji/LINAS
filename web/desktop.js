'use strict';
/* LINAS web desktop: browser-accessible desktop operating experience.
   The shell is native DOM; each business app runs in its own same-origin iframe
   so window state, focus, geometry and reloads stay isolated per application. */

// Each media app is now an independent backend + account system on its own HTTPS port.
const OS_APP_PORTS = { videos: 8005, photos: 8006, music: 8007 };
const OS_APP_ENTRIES = Object.fromEntries(Object.entries(OS_APP_PORTS).map(([k, port]) => [k, `https://${location.hostname}:${port}/`]));
const OS_APPS = [
  { id:'settings', name:'系统设置', icon:'i-settings', group:'系统管理', caps:[], tile:['var(--tile-settings-a)','var(--tile-settings-b)'], w:1180, h:760, desktop:false, native:true, keywords:'系统设置 控制面板 外观 壁纸 主题 Dock 玻璃 桌面 快捷方式' },
  { id:'dashboard', name:'资源监控', icon:'i-home', group:'系统管理', caps:[], tile:['var(--tile-dashboard-a)','var(--tile-dashboard-b)'], w:1080, h:720, desktop:true, pinned:true, keywords:'首页 概览 资源 状态' },
  { id:'files', name:'文件管理', icon:'i-folder', group:'文件与存储', caps:['files.use'], tile:['var(--tile-files-a)','var(--tile-files-b)'], w:1080, h:720, desktop:true, pinned:true, keywords:'文件 文件夹 上传 下载 回收站 分享' },
  { id:'videos', name:'影视', icon:'i-film', group:'影音娱乐', caps:['media.use'], tile:['var(--tile-videos-a)','var(--tile-videos-b)'], w:1100, h:740, desktop:true, pinned:true, keywords:'影视 电影 视频 影片 片库 放映厅 继续观看 播放 转码 DLNA 媒体库' },
  { id:'photos', name:'相册', icon:'i-image', group:'影音娱乐', caps:['media.use'], tile:['var(--tile-photos-a)','var(--tile-photos-b)'], w:1080, h:720, desktop:true, pinned:false, keywords:'相册 照片 人物 收藏 相册共享 去重 时光轴' },
  { id:'music', name:'音乐', icon:'i-music', group:'影音娱乐', caps:['media.use'], tile:['var(--tile-music-a)','var(--tile-music-b)'], w:1060, h:700, desktop:true, pinned:false, keywords:'音乐 歌单 音频 播放 继续听 听歌' },
  { id:'storage', name:'存储空间管理', icon:'i-hard-drive', group:'文件与存储', caps:['storage.manage','storage.operate'], tile:['var(--tile-storage-a)','var(--tile-storage-b)'], w:1060, h:720, desktop:true, pinned:true, keywords:'存储池 数据集 磁盘 ZFS 快照' },
  { id:'apps', name:'Docker 应用', icon:'i-container', group:'应用与虚拟机', caps:['apps.manage','apps.operate'], tile:['var(--tile-apps-a)','var(--tile-apps-b)'], w:1080, h:720, desktop:true, pinned:true, keywords:'应用 容器 Docker' },
  { id:'network', name:'网络设置', icon:'i-globe', group:'网络与远程', caps:['network.manage'], tile:['var(--tile-network-a)','var(--tile-network-b)'], w:1040, h:700, desktop:true, pinned:true, keywords:'网络 接口 IP 防火墙 代理 VPN' },
  { id:'help', name:'帮助与诊断', icon:'i-help-circle', group:'系统管理', caps:[], tile:['var(--tile-help-a)','var(--tile-help-b)'], w:820, h:660, desktop:true, pinned:true, native:true, keywords:'帮助 快捷键 问题 诊断' },
  { id:'shares', name:'文件共享', icon:'i-share', group:'文件与存储', caps:['shares.manage'], tile:['var(--tile-shares-a)','var(--tile-shares-b)'], w:1000, h:700, desktop:true, keywords:'共享 文件夹 SMB NFS WebDAV' },
  { id:'mounts', name:'外接与远程挂载', icon:'i-server', group:'文件与存储', caps:['storage.manage','storage.operate'], tile:['var(--tile-mounts-a)','var(--tile-mounts-b)'], w:980, h:680, desktop:true, keywords:'外接 USB 远程挂载' },
  { id:'iscsi', name:'iSCSI 存储', icon:'i-database', group:'文件与存储', caps:['storage.manage','storage.operate'], tile:['var(--tile-iscsi-a)','var(--tile-iscsi-b)'], w:1000, h:680, desktop:true, keywords:'iSCSI LUN target' },
  { id:'versions', name:'同步与版本', icon:'i-history', group:'文件与存储', caps:['files.use'], tile:['var(--tile-versions-a)','var(--tile-versions-b)'], w:1000, h:680, desktop:true, keywords:'同步 版本 历史' },
  { id:'seek', name:'素材库 Seek', icon:'i-image', group:'影音娱乐', caps:['media.use'], tile:['var(--tile-seek-a)','var(--tile-seek-b)'], w:1040, h:700, desktop:true, keywords:'素材 索引 搜索 图片' },
  { id:'backup', name:'备份和还原', icon:'i-archive', group:'备份与保护', caps:['backup.manage'], tile:['var(--tile-backup-a)','var(--tile-backup-b)'], w:1040, h:700, desktop:true, keywords:'备份 恢复 restic' },
  { id:'replication', name:'存储复制', icon:'i-git-branch', group:'备份与保护', caps:['backup.manage'], tile:['var(--tile-replication-a)','var(--tile-replication-b)'], w:1040, h:700, desktop:true, keywords:'复制 异地 ZFS send' },
  { id:'compose', name:'应用中心', icon:'i-store', group:'应用与虚拟机', caps:['apps.manage','apps.operate'], tile:['var(--tile-compose-a)','var(--tile-compose-b)'], w:1040, h:700, desktop:true, keywords:'应用中心 应用 仓 仓库 模板 compose' },
  { id:'vms', name:'虚拟机', icon:'i-monitor', group:'应用与虚拟机', caps:['vms.manage','vms.operate'], tile:['var(--tile-vms-a)','var(--tile-vms-b)'], w:1040, h:700, desktop:true, keywords:'虚拟机 KVM VM VNC' },
  { id:'downloads', name:'下载器', icon:'i-download', group:'应用与虚拟机', caps:['apps.operate'], tile:['var(--tile-downloads-a)','var(--tile-downloads-b)'], w:980, h:680, desktop:true, keywords:'下载 任务 磁力' },
  { id:'ddns', name:'DDNS 与证书', icon:'i-key', group:'网络与远程', caps:['network.manage'], tile:['var(--tile-ddns-a)','var(--tile-ddns-b)'], w:1000, h:680, desktop:true, keywords:'DDNS 域名 证书 TLS' },
  { id:'account', name:'个人账户', icon:'i-user', group:'系统管理', caps:[], tile:['var(--tile-account-a)','var(--tile-account-b)'], w:980, h:700, desktop:true, keywords:'个人账户 资料 偏好 通行密钥 会话 令牌 配额 活动' },
  { id:'users', name:'用户管理', icon:'i-users', group:'系统管理', caps:['system.manage'], tile:['var(--tile-users-a)','var(--tile-users-b)'], w:980, h:680, desktop:true, keywords:'用户 账户 群组 权限 MFA' },
  { id:'directory', name:'目录服务', icon:'i-server', group:'系统管理', caps:['system.manage'], tile:['var(--tile-directory-a)','var(--tile-directory-b)'], w:960, h:660, desktop:true, keywords:'目录 LDAP AD' },
  { id:'security', name:'安全中心', icon:'i-shield', group:'安全与监控', caps:['security.manage'], tile:['var(--tile-security-a)','var(--tile-security-b)'], w:1060, h:720, desktop:true, keywords:'安全 基线 病毒 事件 防火墙' },
  { id:'alerts', name:'告警中心', icon:'i-bell', group:'安全与监控', caps:['monitor.read'], tile:['var(--tile-alerts-a)','var(--tile-alerts-b)'], w:1040, h:700, desktop:true, keywords:'告警 规则 通知' },
  { id:'hardware', name:'硬件与电源', icon:'i-cpu', group:'安全与监控', caps:['monitor.read'], tile:['var(--tile-hardware-a)','var(--tile-hardware-b)'], w:980, h:680, desktop:true, keywords:'硬件 传感器 风扇 UPS 电源' },
  { id:'audit', name:'审计日志', icon:'i-audit', group:'安全与监控', caps:['monitor.read'], tile:['var(--tile-audit-a)','var(--tile-audit-b)'], w:1040, h:700, desktop:true, keywords:'审计 日志 操作记录' },
  { id:'tasks', name:'定时任务', icon:'i-clock', group:'系统管理', caps:['system.manage'], tile:['var(--tile-tasks-a)','var(--tile-tasks-b)'], w:980, h:680, desktop:true, keywords:'计划任务 定时 cron' },
  { id:'logs', name:'日志与运维', icon:'i-terminal', group:'安全与监控', caps:['monitor.read'], tile:['var(--tile-logs-a)','var(--tile-logs-b)'], w:1020, h:700, desktop:true, keywords:'日志 诊断 维护 模式' },
  { id:'ops', name:'更新与运行模式', icon:'i-settings', group:'系统管理', caps:['monitor.read'], tile:['var(--tile-ops-a)','var(--tile-ops-b)'], w:1000, h:700, desktop:true, keywords:'更新 重启 重置 离线模式 系统设置' },
  { id:'taskcenter', name:'任务中心', icon:'i-clock', group:'系统管理', caps:['monitor.read'], tile:['var(--tile-taskcenter-a)','var(--tile-taskcenter-b)'], w:820, h:620, desktop:false, native:true, keywords:'任务 活动 后台 日志' },
  { id:'sync', name:'同步与远程', icon:'i-cloud', group:'备份与保护', caps:['files.use'], tile:['var(--tile-sync-a)','var(--tile-sync-b)'], w:1080, h:720, desktop:true, pinned:false, keywords:'同步 客户端 云同步 手机 相册 整机备份 3-2-1 SSO 单点登录' },
  { id:'ai', name:'AI 与 OCR', icon:'i-sparkles', group:'应用与虚拟机', caps:['files.use'], tile:['var(--tile-ai-a)','var(--tile-ai-b)'], w:1080, h:720, desktop:true, pinned:false, keywords:'AI OCR 文字识别 向量 检索 助手' },
  { id:'k8s', name:'Kubernetes', icon:'i-layers', group:'应用与虚拟机', caps:['apps.manage'], tile:['var(--tile-k8s-a)','var(--tile-k8s-b)'], w:1080, h:720, desktop:true, pinned:false, keywords:'kubernetes k8s k3s 集群 deployment pod' },
  { id:'bandwidth', name:'带宽管理', icon:'i-activity', group:'网络与远程', caps:['network.manage'], tile:['var(--tile-bandwidth-a)','var(--tile-bandwidth-b)'], w:1000, h:680, desktop:true, pinned:false, keywords:'带宽 限速 tc 上行 下行' },
  { id:'remote', name:'远程访问', icon:'i-key', group:'网络与远程', caps:['network.manage'], tile:['var(--tile-remote-a)','var(--tile-remote-b)'], w:1000, h:700, desktop:true, pinned:false, keywords:'远程 内网穿透 P2P 中继 SSH 隧道 UPnP DDNS' }
];
const OS_WALLPAPERS = [
  {id:'linas-celadon', name:'青瓷晨雾', url:'/wallpapers/linas-celadon.jpg'},
  {id:'linas-aurora', name:'极光湖面', url:'/wallpapers/linas-aurora.jpg'},
  {id:'linas-silk', name:'丝绸曲面', url:'/wallpapers/linas-silk.jpg'},
  {id:'linas-grid-flow', name:'网格光带', url:'/wallpapers/linas-grid-flow.jpg'},
  {id:'linas-night-peaks', name:'夜峰', url:'/wallpapers/linas-night-peaks.jpg'}
];
// 颜色值与深浅变体统一由 web/tokens.css 的 data-accent 令牌管理。
const OS_ACCENTS = {
  azure:{ name:'晴空蓝' }, ocean:{ name:'海蓝' }, indigo:{ name:'暮紫' }, graphite:{ name:'石墨' }, amber:{ name:'琥珀' }
};
const OS_TILE_KINDS = {
  settings:'settings', files:'files', compose:'appcenter', dashboard:'monitor', backup:'backup', videos:'media',
  photos:'photos', music:'music',
  downloads:'downloads', apps:'docker', logs:'logs', logsAlias:'logs', help:'help', storage:'storage', network:'network',
  shares:'share', mounts:'mounts', iscsi:'iscsi', versions:'versions', seek:'seek', replication:'replication', vms:'vms',
  ddns:'ddns', users:'users', directory:'directory', security:'security', alerts:'alerts', hardware:'hardware',
  audit:'audit', tasks:'tasks', ops:'ops', taskcenter:'taskcenter'
};
const OS_SPECIAL_SHORTCUTS = [
  { key:'trash', appId:'files', name:'回收站', icon:'i-trash', kind:'trash', tile:['var(--tile-trash-a)','var(--tile-trash-b)'], caps:['files.use'], message:{type:'linas-files-view', view:'trash'}, keywords:'回收站 trash 删除 恢复' },
  { key:'settings', appId:'settings', name:'系统设置', icon:'i-settings', kind:'settings', tile:['var(--tile-settings-a)','var(--tile-settings-b)'], caps:[], keywords:'系统设置 控制面板 外观 桌面 Dock 壁纸 主题' },
  { key:'appcenter', appId:'compose', name:'应用中心', icon:'i-store', kind:'appcenter', tile:['var(--tile-appcenter-a)','var(--tile-appcenter-b)'], caps:['apps.manage','apps.operate'], keywords:'应用中心 应用 仓库 模板' },
  { key:'monitor', appId:'dashboard', name:'资源监控', icon:'i-activity', kind:'monitor', tile:['var(--tile-monitor-a)','var(--tile-monitor-b)'], caps:[], keywords:'资源 监控 CPU 内存 存储 仪表盘' },
  { key:'logs', appId:'logs', name:'日志', icon:'i-terminal', kind:'logs', tile:['var(--tile-logs-a)','var(--tile-logs-b)'], caps:['monitor.read'], keywords:'日志 系统运维 诊断' },
  { key:'downloads', appId:'downloads', name:'下载', icon:'i-download', kind:'downloads', tile:['var(--tile-downloads-a)','var(--tile-downloads-b)'], caps:['apps.operate'], keywords:'下载 任务 aria2' }
];
const OS_DEFAULT_SHORTCUTS = ['files','trash','settings','appcenter','downloads','apps','vms','backup','videos','photos','music','monitor','logs'];
const OS_SETTINGS_PANES = [
  { id:'device', name:'设备信息', icon:'i-monitor', desc:'设备概况、存储与硬件资源', kw:'设备 设备信息 系统版本 存储空间 硬件 CPU 内存 网络 运行时间 检查更新' },
  { id:'users', name:'用户管理', icon:'i-users', desc:'账户、角色与用户组', kw:'用户 用户管理 账户 角色 权限 用户组 群组 账号 管理员 mfa 目录' },
  { id:'storage', name:'存储空间管理', icon:'i-hard-drive', desc:'存储池、数据集与快照', kw:'存储 存储空间 存储池 数据集 快照 阈值 zfs raid' },
  { id:'disks', name:'硬盘信息', icon:'i-database', desc:'物理磁盘、健康状态与 SMART', kw:'硬盘 硬盘信息 磁盘 sata nvme ssd hdd smart 温度 健康 通电' },
  { id:'network', name:'网络设置', icon:'i-globe', desc:'主机、接口、地址与防火墙', kw:'网络 网络设置 主机 接口 ip dns 地址 网关 防火墙' },
  { id:'remote', name:'远程访问', icon:'i-key', desc:'内网穿透、DDNS 与证书', kw:'远程 远程访问 穿透 中继 p2p upnp ddns 证书 tls 隧道' },
  { id:'ssh', name:'SSH', icon:'i-terminal', desc:'SSH 服务、访问规则与会话', kw:'ssh 终端 端口 密钥 会话 访问规则 sftp 密码登录' },
  { id:'security', name:'安全性', icon:'i-shield', desc:'安全概览、基线、防火墙与防护', kw:'安全 安全性 基线 防火墙 审计 sso mfa 会话 令牌 证书' },
  { id:'protocols', name:'文件共享协议', icon:'i-share', desc:'SMB、NFS、WebDAV 等协议开关', kw:'共享 文件共享协议 协议 smb nfs webdav ftp afp rsync iscsi samba' },
  { id:'notifications', name:'通知设置', icon:'i-bell', desc:'通知渠道、投递记录与告警规则', kw:'通知 通知设置 告警 邮件 webhook 渠道 投递 规则 提醒' },
  { id:'ups', name:'UPS 管理', icon:'i-power', desc:'不间断电源、停电策略与断电演练', kw:'ups 电源 停电 电池 续航 自检 关机 来电自启' },
  { id:'backup', name:'备份和还原', icon:'i-archive', desc:'备份任务、目标与复制', kw:'备份 备份和还原 还原 恢复 目标 任务 复制 容灾 replication 3-2-1' },
  { id:'apps', name:'应用', icon:'i-grid', desc:'应用中心、Docker、虚拟机与运行状态', kw:'应用 应用中心 docker 容器 虚拟机 镜像 k8s kubernetes ai ocr 下载 任务' },
  { id:'appearance', name:'外观与个性化', icon:'i-palette', desc:'主题、材质与壁纸', kw:'外观 个性化 主题 颜色 壁纸 玻璃 液态玻璃 强调色 浅色 深色' },
  { id:'desktop', name:'桌面与 Dock', icon:'i-layout', desc:'快捷方式、组件与 Dock', kw:'桌面 快捷方式 图标 小组件 布局 图标大小 dock 程序坞 放大 自动隐藏 固定' },
  { id:'system', name:'更新与电源', icon:'i-power-off', desc:'系统版本、更新、重启与关机', kw:'更新 电源 系统 版本 重启 关机 运行模式 离线 运维' },
  { id:'about', name:'关于本机', icon:'i-info', desc:'设备、账户与版本', kw:'关于 关于本机 版本 设备 账户 帮助 诊断' }
];
const OS_ACTIONS = [
  { id:'settings', name:'打开系统设置', icon:'i-settings', run:()=>osOpenSettingsPane('device') },
  { id:'lock', name:'锁定屏幕', icon:'i-lock', run:()=>osLock() },
  { id:'control', name:'打开控制中心', icon:'i-sliders', run:()=>osTogglePanel('control') },
  { id:'help', name:'打开帮助与快捷键', icon:'i-help-circle', run:()=>osOpen('help') },
  { id:'newshare', name:'新建共享文件夹', icon:'i-folder-plus', caps:['shares.manage'], run:()=>osOpen('shares') },
  { id:'snapshot', name:'创建存储快照', icon:'i-history', caps:['storage.manage'], run:()=>osOpen('storage') },
  { id:'backup', name:'新建备份任务', icon:'i-archive', caps:['backup.manage'], run:()=>osOpen('backup') },
  { id:'update', name:'查看系统更新', icon:'i-refresh', run:()=>osOpen('ops') }
];
const OS_HELP = [
  {cat:'锚点', title:'桌面与窗口', kw:'窗口 隐藏 放大 关闭 分屏 移动 调整大小 Dock 液态玻璃', body:'窗口标题栏左侧显示应用标识，右侧为“隐藏 / 放大（还原）/ 关闭”窗口操作。标题栏支持拖动与左右半屏吸附，窗口边缘可调整尺寸。桌面快捷方式、小组件与 Dock 统一采用液态玻璃材质，以高光边缘与低对比层次呈现内容。'},
  {cat:'锚点', title:'启动器与全局搜索', kw:'启动器 搜索 应用 文件 Ctrl+K', body:'Ctrl+K 或顶栏搜索入口打开启动器，范围覆盖当前账户可访问的应用、设置操作与文件。文件结果在文件管理器中定位到父目录并高亮目标。'},
  {cat:'锚点', title:'通知、任务与连接状态', kw:'通知 告警 任务中心 离线 重连', body:'顶栏铃铛汇总活动告警，任务中心展示诊断包与备份运行记录。连接中断时页面顶部显示离线状态并暂停写操作，恢复后继续轮询。'},
  {cat:'数据', title:'共享文件夹与权限', kw:'共享 文件夹 ACL 权限 配额', body:'共享服务管理 SMB、NFS 与 WebDAV 入口，按用户或组授予数据集访问权限；普通用户仅能看到已授权数据。'},
  {cat:'数据', title:'回收站与版本', kw:'回收站 版本 恢复 删除', body:'删除的文件保留在数据集回收站中；版本历史记录覆盖前内容，恢复后校验字节与 SHA-256 一致性。'},
  {cat:'数据', title:'存储池与快照', kw:'存储池 ZFS 数据集 快照 扩容', body:'存储管理维护 ZFS 存储池、数据集与快照方案；销毁、替换和导出操作要求确认文本。'},
  {cat:'数据', title:'备份与恢复', kw:'备份 restic 恢复 保留 演练', body:'备份与恢复管理目标、任务、保留策略与恢复前检查；空间不足或路径异常会被服务端阻止，运行记录汇总在任务中心。'},
  {cat:'应用', title:'Docker 与虚拟机', kw:'Docker Compose 虚拟机 KVM 应用仓库', body:'应用容器以无特权最小权限运行；虚拟机提供启动、停止、快照与控制台。原始容器策略关闭时不暴露绕过入口。'},
  {cat:'影音', title:'影视、相册与音乐', kw:'影视 电影 视频 相册 照片 音乐 播放 人脸 去重 片源 DLNA 端口 独立应用', body:'影视、相册、音乐是三个独立应用，各自有独立入口、独立页面与独立端口：影视 https://<主机>:8005/（主入口 /v），相册 https://<主机>:8006/（/p），音乐 https://<主机>:8007/（/music）。影视提供放映厅、继续观看、视频片库与片源/DLNA 管理；相册提供时光轴、相册共享、人物聚类、收藏与重复项；音乐提供歌单、队列与续播同步。三者共用 LINAS 媒体库索引与登录会话，但应用页面与端口彼此隔离；视觉索引只处理照片，可关闭和清除，原图保持不变。'},
  {cat:'网络', title:'网络与防火墙', kw:'网络 接口 防火墙 代理 WireGuard DDNS', body:'网络接口、代理、WireGuard 与防火墙变更进入 120 秒试运行，未确认的配置自动回滚。'},
  {cat:'账户', title:'锁屏、切换账户与退出', kw:'锁屏 切换账户 退出 登录 密码', body:'用户菜单提供修改密码、锁定屏幕、切换账户与退出登录。桌面空闲后自动锁定；切换账户会关闭当前会话中的全部应用窗口。'}
];
const OS_SHORTCUTS = [
  ['Ctrl + K', '启动器与全局搜索'], ['F1', '帮助与快捷键'], ['Esc', '关闭面板、菜单、启动器或切换器'],
  ['Alt + Tab', '窗口切换器'], ['Ctrl + Alt + L', '锁定桌面'], ['标题栏拖动', '移动窗口；左右边缘吸附半屏'],
  ['标题栏双击', '放大或还原窗口'], ['窗口边缘', '调整窗口尺寸（最小 360 × 480）'], ['桌面右键菜单', '快捷方式、壁纸、小组件与布局'],
  ['快捷方式右键菜单', '打开、固定 Dock、移除'], ['Dock 右键菜单', '打开、关闭窗口、解除固定']
];

const OSK = {
  root:null, windows:[], active:null, z:30, mobile:false,
  pinned:[], layout:{}, settings:{theme:'light',dnd:false,wallpaper:'linas-silk',widgets:true,recent:[],accent:'azure',glass:'liquid',iconSize:'md',dockSize:'md',dockMagnify:true,dockAutoHide:false,shortcuts:null}, settingsPane:'appearance', settingsQuery:'', settingsAux:{}, netHistory:[],
  timers:[], alerts:[], tasks:null, taskTab:'running', helpTab:'docs', helpQuery:'', expandedTasks:new Set(),
  panel:null, menu:null, switcher:null, offline:false, locked:false, lastNet:null, lastInput:Date.now(), dragging:false
};

function osIcon(name, cls='') { return `<svg class="os-icon ${cls}" aria-hidden="true"><use href="/icons.svg#${name}"></use></svg>`; }
function osFocusables(root) {
  return [...root.querySelectorAll('a[href],button:not([disabled]),input:not([disabled]):not([type=hidden]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])')]
    .filter(el => el.getClientRects().length > 0 && !el.closest('.hidden'));
}
function osTrapTab(e, root) {
  if (e.key !== 'Tab') return;
  const items = osFocusables(root);
  if (!items.length) { e.preventDefault(); return; }
  const first = items[0], last = items[items.length - 1], active = document.activeElement;
  if (e.shiftKey && (active === first || !root.contains(active))) { e.preventDefault(); last.focus(); }
  else if (!e.shiftKey && (active === last || !root.contains(active))) { e.preventDefault(); first.focus(); }
}
function osApp(id) { return OS_APPS.find(a => a.id === id); }
function osCaps() { return Array.isArray(ME?.capabilities) ? ME.capabilities : []; }
function osCan(caps) { return !caps || !caps.length || caps.some(c => osCaps().includes(c)); }
function osAllowed(app) { return !!app && osCan(app.caps); }
function osAllowedApps() { return OS_APPS.filter(a => osAllowed(a) && !['taskcenter'].includes(a.id)); }
function osRoleText() { const r = ME?.effective_role; return r?.label || ({owner:'所有者',admin:'管理员',operator:'运维员',user:'普通用户'}[String(r||'').toLowerCase()] || String(r||'')); }
function osInitials() { const n = ME?.user?.display_name || ME?.user?.username || 'L'; return String(n).trim().slice(0,1).toUpperCase(); }
function osTile(app, opts={}) {
  const kind = opts.kind || app.kind || OS_TILE_KINDS[app.id] || 'default';
  const icon = opts.icon || app.icon || 'i-grid';
  const tile = opts.tile || app.tile || ['var(--tile-default-a)','var(--tile-default-b)'];
  return `<span class="os-app-tile tile-${esc(kind)}" style="--tile-a:${tile[0]};--tile-b:${tile[1]}" data-kind="${esc(kind)}">${osIcon(icon)}</span>`;
}
function osIsOwner() { const r = ME?.effective_role; return String(r?.id || r?.name || r || '').toLowerCase().includes('owner'); }
function osStorageKey() { return 'linas.os.' + (ME?.user?.id || ME?.user?.username || 'local'); }
function osToast(msg, kind='') {
  if (OSK.settings.dnd && kind !== 'critical') return;
  if (typeof window.toast === 'function') toast(msg, kind);
}
function osShortcutCatalog() {
  const list = OS_SPECIAL_SHORTCUTS.map(s => ({...s, special:true}));
  const files = osApp('files');
  if (files) list.unshift({key:'files', appId:'files', name:files.name, icon:files.icon, kind:'files', tile:files.tile, caps:files.caps, keywords:files.keywords});
  const excluded = new Set(['files','compose','dashboard','logs','downloads','taskcenter','settings', ...OS_SPECIAL_SHORTCUTS.map(s => s.appId)]);
  OS_APPS.filter(a => a.desktop !== false && !excluded.has(a.id)).forEach(a => {
    list.push({key:a.id, appId:a.id, name:a.name, icon:a.icon, kind:OS_TILE_KINDS[a.id] || a.id, tile:a.tile, caps:a.caps, keywords:a.keywords});
  });
  return list;
}
function osAllowedShortcut(sc) {
  if (!sc) return false;
  const app = osApp(sc.appId);
  return !!app && osAllowed(app) && osCan(sc.caps);
}
function osActiveShortcuts() {
  const catalog = osShortcutCatalog();
  const keys = Array.isArray(OSK.settings.shortcuts) ? OSK.settings.shortcuts : [];
  return keys.map(k => catalog.find(s => s.key === k)).filter(sc => sc && osAllowedShortcut(sc));
}
function osLoadSettings() {
  let saved = {};
  try { saved = JSON.parse(localStorage.getItem(osStorageKey()) || '{}') || {}; } catch (_) { saved = {}; }
  const defaults = {theme:'light',dnd:false,wallpaper:'linas-silk',widgets:true,recent:[],accent:'azure',glass:'liquid',iconSize:'md',dockSize:'md',dockMagnify:true,dockAutoHide:false,shortcuts:null};
  OSK.settings = Object.assign(defaults, saved.settings || {});
  if (!OS_ACCENTS[OSK.settings.accent]) OSK.settings.accent = 'azure';
  // 旧默认配色迁移：青瓷强调色 → 晴空蓝；默认青瓷晨雾壁纸 → 丝绸曲面（仅迁移一次）
  const legacy = saved.settings || {};
  if (!legacy.paletteV2) {
    if (OSK.settings.wallpaper === 'linas-celadon') OSK.settings.wallpaper = 'linas-silk';
    OSK.settings.paletteV2 = true;
  }
  if (OSK.settings.glass === 'frosted') OSK.settings.glass = 'liquid';
  if (!['liquid','clear','dense'].includes(OSK.settings.glass)) OSK.settings.glass = 'liquid';
  if (!['sm','md','lg'].includes(OSK.settings.iconSize)) OSK.settings.iconSize = 'md';
  if (!['sm','md','lg'].includes(OSK.settings.dockSize)) OSK.settings.dockSize = 'md';
  OSK.layout = saved.layout || {};
  const validApps = new Set(OS_APPS.filter(osAllowed).map(a => a.id));
  const savedPins = Array.isArray(saved.pinned) ? saved.pinned.filter(id => validApps.has(id)) : null;
  OSK.pinned = (savedPins && savedPins.length ? savedPins : OS_APPS.filter(a => a.pinned && validApps.has(a.id)).map(a => a.id)).slice(0, 16);
  const catalog = osShortcutCatalog(); const validKeys = new Set(catalog.filter(osAllowedShortcut).map(s => s.key));
  if (!Array.isArray(OSK.settings.shortcuts)) OSK.settings.shortcuts = OS_DEFAULT_SHORTCUTS.filter(k => validKeys.has(k));
  else OSK.settings.shortcuts = OSK.settings.shortcuts.filter(k => validKeys.has(k));
  OSK.mobile = window.matchMedia('(max-width: 768px)').matches;
}
function osSaveSettings() {
  try { localStorage.setItem(osStorageKey(), JSON.stringify({settings:OSK.settings, pinned:OSK.pinned, layout:OSK.layout})); } catch (_) { /* storage may be unavailable in private mode */ }
}
function osSaveSession() {
  try { sessionStorage.setItem('linas.os.open.' + (ME?.user?.id || 'local'), JSON.stringify({open:OSK.windows.map(w => w.id), active:OSK.active})); } catch (_) { /* ignore */ }
}
function osResolvedTheme() { return OSK.settings.theme === 'system' ? (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light') : OSK.settings.theme; }
function osAccentTokens() {
  const cs = getComputedStyle(document.documentElement);
  const keys = ['--os-accent','--os-accent-solid','--os-accent-hover','--os-accent-soft','--os-accent-bright'];
  return Object.fromEntries(keys.map(k => [k, cs.getPropertyValue(k).trim()]));
}
function osApplyAccent() {
  const d = document.documentElement;
  // 清理旧版内联强调色，切回 tokens.css 的 data-accent 单一来源。
  ['--os-accent','--os-accent-solid','--os-accent-hover','--os-accent-soft','--os-accent-bright'].forEach(k => d.style.removeProperty(k));
  d.dataset.accent = OSK.settings.accent || 'azure';
}
function osApplyTheme() {
  const t = osResolvedTheme();
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem('linas.theme', t); } catch (_) { /* ignore */ }
  const tokens = osAccentTokens();
  OSK.windows.forEach(w => { const ifr = w.el?.querySelector('iframe'); if (ifr?.contentWindow) ifr.contentWindow.postMessage({type:'linas-theme', theme:t, tokens}, '*'); });
}
function osApplySettings() {
  osApplyAccent(); osApplyTheme();
  const d = document.documentElement;
  d.dataset.glass = OSK.settings.glass;
  d.dataset.iconSize = OSK.settings.iconSize;
  d.dataset.dockSize = OSK.settings.dockSize;
  d.dataset.dockMagnify = OSK.settings.dockMagnify ? 'on' : 'off';
  d.dataset.dockAutoHide = OSK.settings.dockAutoHide ? 'on' : 'off';
  const wall = OS_WALLPAPERS.find(w => w.id === OSK.settings.wallpaper) || OS_WALLPAPERS[0];
  const el = $('#os-wallpaper'); if (el) el.style.backgroundImage = `url('${wall.url}')`;
  const wg = $('#os-widgets'); if (wg) wg.classList.toggle('hidden', !OSK.settings.widgets);
  document.querySelectorAll('[data-theme-choice]').forEach(b => b.classList.toggle('active', b.dataset.themeChoice === OSK.settings.theme));
  document.querySelectorAll('[data-wallpaper]').forEach(b => b.classList.toggle('active', b.dataset.wallpaper === OSK.settings.wallpaper));
  document.querySelectorAll('[data-accent-choice]').forEach(b => b.classList.toggle('active', b.dataset.accentChoice === OSK.settings.accent));
  document.querySelectorAll('[data-glass-choice]').forEach(b => b.classList.toggle('active', b.dataset.glassChoice === OSK.settings.glass));
  const dock = $('#os-dock');
  if (dock && (!OSK.settings.dockMagnify || OSK.mobile)) { dock.classList.remove('magnifying'); osDockReset(dock); }
  if (dock) requestAnimationFrame(() => osDockHighlightTo(dock, dock.querySelector('.os-dock-app.active')));
}
function osRefreshAppearanceHosts() {
  if (OSK.panel === 'control') osRenderControl();
  if (document.querySelector('#os-native-settings')) window.osRefreshNative?.('settings');
}
function osSetTheme(choice) { OSK.settings.theme = choice; osSaveSettings(); osApplySettings(); osRefreshAppearanceHosts(); osToast('主题已保存', 'ok'); }
function osSetWallpaper(id) { OSK.settings.wallpaper = id; osSaveSettings(); osApplySettings(); osRefreshAppearanceHosts(); osToast('壁纸已更新', 'ok'); }
function osSetAccent(id) { if (!OS_ACCENTS[id]) return; OSK.settings.accent = id; osSaveSettings(); osApplySettings(); osRefreshAppearanceHosts(); osToast('强调色已更新', 'ok'); }
function osSetGlass(id) { if (!['liquid','clear','dense'].includes(id)) return; OSK.settings.glass = id; osSaveSettings(); osApplySettings(); osRefreshAppearanceHosts(); osToast('玻璃材质已更新', 'ok'); }
function osSetIconSize(id) { if (!['sm','md','lg'].includes(id)) return; OSK.settings.iconSize = id; osSaveSettings(); osApplySettings(); osRefreshAppearanceHosts(); }
function osSetDockSize(id) { if (!['sm','md','lg'].includes(id)) return; OSK.settings.dockSize = id; osSaveSettings(); osApplySettings(); osRefreshAppearanceHosts(); }
function osSetDockMagnify(on) { OSK.settings.dockMagnify = !!on; osSaveSettings(); osApplySettings(); osRefreshAppearanceHosts(); osToast(on ? 'Dock 悬停放大已开启' : 'Dock 悬停放大已关闭', 'ok'); }
function osSetDockAutoHide(on) { OSK.settings.dockAutoHide = !!on; osSaveSettings(); osApplySettings(); osRefreshAppearanceHosts(); osToast(on ? 'Dock 自动隐藏已开启' : 'Dock 自动隐藏已关闭', 'ok'); }
function osSetWidgets(on) { OSK.settings.widgets = !!on; osSaveSettings(); osApplySettings(); if (OSK.settings.widgets) osLoadWidgets(); osRefreshAppearanceHosts(); osToast(on ? '桌面小组件已显示' : '桌面小组件已隐藏', 'ok'); }
function osSetDnd(on) { OSK.settings.dnd = !!on; osSaveSettings(); osRenderControl(); osToast(on ? '勿扰模式已开启' : '勿扰模式已关闭', 'ok'); }

/* ---------- Shell render ---------- */
function renderDesktopShell() {
  if (window._osTimers) window._osTimers.forEach(clearInterval);
  window._osTimers = [];
  OSK.windows = []; OSK.active = null; OSK.z = 30; OSK.panel = null; OSK.menu = null; OSK.locked = false; OSK.lastInput = Date.now(); OSK.lastNet = null; OSK._netBootTimer = null;
  document.body.classList.add('desktop-host');
  document.body.classList.remove('app-mode');
  osLoadSettings();
  try { OSK.seenAlerts = JSON.parse(localStorage.getItem('linas.os.seen.' + (ME?.user?.id || 'local')) || '[]') || []; } catch (_) { OSK.seenAlerts = []; }
  $('#app').innerHTML = `
  <div class="os-root" id="os-root">
    <div class="os-wallpaper" id="os-wallpaper" aria-hidden="true"></div>
    <div class="os-maint-banner hidden" id="maint-banner" role="status" aria-live="polite"></div>
    <div class="os-workspace" id="os-workspace" aria-label="LINAS 桌面">
      <section class="os-icons" id="os-icons" aria-label="桌面图标"></section>
      <section class="os-welcome hidden" id="os-welcome" aria-label="欢迎与初始化清单"></section>
      <section class="os-widgets" id="os-widgets" aria-label="桌面小组件"></section>
      <div class="os-windows" id="os-windows"></div>
    </div>
    <header class="os-menubar" id="os-menubar" aria-label="桌面状态栏">
      <div class="os-status">
        <span class="os-net-state" id="os-net-state" title="实时连接状态"><span class="os-net-dot"></span><span>在线</span></span>
        <button class="os-icon-btn" id="os-task-btn" aria-label="任务中心" title="任务中心" onclick="osOpen('taskcenter')">${osIcon('i-clock')}<span class="os-badge hidden" id="os-task-badge"></span></button>
        <button class="os-icon-btn" id="os-alert-btn" aria-label="通知中心" title="通知中心" onclick="osTogglePanel('notify')">${osIcon('i-bell')}<span class="os-badge hidden" id="os-alert-badge"></span></button>
        <button class="os-icon-btn" id="os-update-btn" aria-label="系统更新" title="系统更新" onclick="osOpen('ops')">${osIcon('i-refresh')}<span class="os-badge hidden" id="os-update-badge"></span></button>
        <button class="os-icon-btn" id="os-cc-btn" aria-label="控制中心" title="控制中心" onclick="osTogglePanel('control')">${osIcon('i-sliders')}</button>
        <button class="os-clock-btn" id="os-clock" onclick="osTogglePanel('control')" aria-label="日期时间"></button>
        <button class="os-user-btn" id="os-user-btn" aria-label="用户菜单" title="用户菜单" onclick="osTogglePanel('user')">${esc(osInitials())}</button>
      </div>
    </header>
    <footer class="os-dock" id="os-dock" aria-label="Dock"></footer>
    <div class="os-launcher hidden" id="os-launcher" role="dialog" aria-modal="true" aria-label="启动器">
      <div class="os-launcher-inner">
        <div class="os-launcher-search">${osIcon('i-search')}<input id="os-launcher-search" type="search" placeholder="搜索应用、设置与文件" autocomplete="off" aria-label="启动器搜索"><button class="os-launcher-clear hidden" id="os-launcher-clear" type="button" aria-label="清除搜索" title="清除搜索">${osIcon('i-close')}</button></div>
        <div class="os-launcher-body" id="os-launcher-body"></div>
      </div>
    </div>
    <aside class="os-panel hidden" id="os-panel" role="dialog" aria-modal="false"></aside>
    <div class="os-menu hidden" id="os-menu" role="menu"></div>
    <div class="os-snap-preview hidden" id="os-snap-preview" aria-hidden="true"></div>
    <div class="os-switcher hidden" id="os-switcher" role="dialog" aria-label="窗口切换器"></div>
    <div class="os-modal-backdrop hidden" id="os-modal" role="dialog" aria-modal="true"><div class="os-modal" id="os-modal-card"></div></div>
    <div class="os-lock hidden" id="os-lock" role="dialog" aria-modal="true" aria-label="锁屏">
      <div class="os-lock-clock" id="os-lock-clock"></div>
      <div class="os-lock-card">
        <div class="os-avatar">${esc(osInitials())}</div>
        <h2>${esc(ME?.user?.display_name || ME?.user?.username || 'LINAS')}</h2>
        <p>${esc(osRoleText())} · 桌面已锁定</p>
        <input id="os-lock-pass" type="password" autocomplete="current-password" placeholder="密码" aria-label="密码">
        <div class="os-lock-actions"><button class="os-btn" onclick="osSwitchAccount()">切换账户</button><button class="os-btn primary" onclick="osUnlock()">解锁</button></div>
      </div>
    </div>
  </div>`;
  OSK.root = $('#os-root');
  osRenderIcons(); osRenderDock(); osApplySettings(); osUpdateClock();
  $('#os-cc-btn').onclick = e => { e.stopPropagation(); osTogglePanel('control'); };
  $('#os-alert-btn').onclick = e => { e.stopPropagation(); osTogglePanel('notify'); };
  $('#os-user-btn').onclick = e => { e.stopPropagation(); osTogglePanel('user'); };
  const syncLauncherClear = () => { const c = $('#os-launcher-clear'); if (c) c.classList.toggle('hidden', !($('#os-launcher-search')?.value || '')); };
  $('#os-launcher-search').addEventListener('input', () => { syncLauncherClear(); osRenderLauncher(); });
  $('#os-launcher-clear').addEventListener('click', () => { const i = $('#os-launcher-search'); if (i) { i.value = ''; i.focus(); } syncLauncherClear(); osRenderLauncher(); });
  $('#os-launcher').addEventListener('mousedown', e => { if (e.target.id === 'os-launcher') osCloseLauncher(); });
  $('#os-panel').addEventListener('click', e => e.stopPropagation());
  $('#os-lock-pass').addEventListener('keydown', e => { if (e.key === 'Enter') osUnlock(); });
  $('#os-workspace').addEventListener('contextmenu', osDesktopContext);
  $('#os-lock').addEventListener('contextmenu', e => e.preventDefault());
  $('#os-modal').addEventListener('mousedown', e => { if (e.target.id === 'os-modal') osCloseModal(); });

  OSK.timers.push(setInterval(osUpdateClock, 1000), setInterval(osHealthTick, 15000), setInterval(osPollAlerts, 30000), setInterval(osWidgetTick, 30000), setInterval(osIdleTick, 5000), setInterval(() => { if (typeof maintBannerTick === 'function') maintBannerTick(); }, 30000));
  window._osTimers = OSK.timers;
  osHealthTick(); osLoadWidgets(); osPollAlerts();
  osRestoreSession();
}
window.renderDesktopShell = renderDesktopShell;

function osRestoreSession() {
  let saved = null;
  try { saved = JSON.parse(sessionStorage.getItem('linas.os.open.' + (ME?.user?.id || 'local')) || 'null'); } catch (_) { saved = null; }
  const requested = saved?.open || [];
  let ids = requested.filter(id => osAllowed(osApp(id)));
  if (requested.length && ids.length < requested.length) osToast('已跳过不可访问或已卸载的应用窗口', 'err');
  // Explicit deep-link wins on a cold open.
  let hashApp = (location.hash || '').replace(/^#\/?/, '').split('/')[0];
  if (hashApp === 'media') { hashApp = 'videos'; history.replaceState(null, '', '#/videos'); }
  if (!OSK.windows.length && osAllowed(osApp(hashApp))) ids = [hashApp];
  if (!OSK.windows.length && OSK.mobile && ids.length > 1) ids = ids.slice(-1);
  ids.forEach(id => osOpen(id, {silent:true, restore:true}));
  if (saved?.active && OSK.windows.some(w => w.id === saved.active)) osFocus(saved.active);
  else if (OSK.windows.length) osFocus(OSK.windows[OSK.windows.length - 1].id);
  osRenderDock();
}

/* ---------- Icons, dock, widgets ---------- */
function osRenderIcons() {
  const host = $('#os-icons'); if (!host) return;
  const shortcuts = osActiveShortcuts();
  host.innerHTML = shortcuts.length ? shortcuts.map(sc => `<button class="os-desktop-icon${sc.special ? ' is-special' : ''}" data-shortcut="${esc(sc.key)}" onclick="osIconClick(event,${js(sc.key)})" ondblclick="osOpenShortcut(${js(sc.key)})" onkeydown="if(event.key==='Enter')osOpenShortcut(${js(sc.key)})" oncontextmenu="osIconMenu(event,${js(sc.key)})" aria-label="${esc(sc.name)}" title="${esc(sc.name)}">${osTile(sc,{icon:sc.icon,kind:sc.kind,tile:sc.tile,})}<span class="label">${esc(sc.name)}</span></button>`).join('')
    : `<div class="os-icons-empty">${osIcon('i-layout')}<b>桌面快捷方式</b><p>暂无桌面快捷方式</p><button class="os-btn sm tonal" onclick="osOpenShortcutPicker()">${osIcon('i-plus')}添加快捷方式</button></div>`;
}
window.osIconClick = (event, key) => {
  document.querySelectorAll('.os-desktop-icon.selected').forEach(el => el.classList.remove('selected'));
  event.currentTarget.classList.add('selected');
  if (OSK.mobile) osOpenShortcut(key);
};
window.osOpenShortcut = key => {
  const sc = osShortcutCatalog().find(s => s.key === key);
  if (!osAllowedShortcut(sc)) { osToast('该快捷方式当前不可用或没有权限', 'err'); return; }
  osOpen(sc.appId, {message:sc.message});
};
window.osIconMenu = (event, key) => {
  event.preventDefault(); event.stopPropagation();
  const sc = osShortcutCatalog().find(s => s.key === key); if (!sc) return;
  const app = osApp(sc.appId); const pinned = app && OSK.pinned.includes(app.id);
  const items = [{label:'打开', icon:sc.icon, action:()=>osOpenShortcut(key)}];
  if (app) items.push({label:pinned ? '从 Dock 移除' : '固定到 Dock', icon:'i-bookmark', action:()=>osPinApp(app.id, !pinned)});
  items.push({sep:true}, {label:'从桌面移除', icon:'i-trash', danger:true, action:()=>osRemoveShortcut(key)});
  osMenuAt(event, items);
};
window.osRemoveShortcut = key => {
  OSK.settings.shortcuts = (OSK.settings.shortcuts || []).filter(k => k !== key);
  osSaveSettings(); osRenderIcons(); if (!$('#os-launcher')?.classList.contains('hidden')) osRenderLauncher(); if (document.querySelector('#os-native-settings')) window.osRefreshNative?.('settings');
  osToast('已从桌面移除快捷方式', 'ok');
};
window.osAddShortcut = key => {
  const sc = osShortcutCatalog().find(s => s.key === key); if (!osAllowedShortcut(sc)) return;
  if (!Array.isArray(OSK.settings.shortcuts)) OSK.settings.shortcuts = [];
  if (!OSK.settings.shortcuts.includes(key)) OSK.settings.shortcuts.push(key);
  osSaveSettings(); osRenderIcons(); osCloseModal(); if (!$('#os-launcher')?.classList.contains('hidden')) osRenderLauncher(); if (document.querySelector('#os-native-settings')) window.osRefreshNative?.('settings');
  osToast(`已添加“${sc.name}”到桌面`, 'ok');
};
window.osResetShortcuts = () => {
  const available = new Set(osShortcutCatalog().filter(osAllowedShortcut).map(s => s.key));
  OSK.settings.shortcuts = OS_DEFAULT_SHORTCUTS.filter(k => available.has(k));
  osSaveSettings(); osRenderIcons(); if (document.querySelector('#os-native-settings')) window.osRefreshNative?.('settings');
  osToast('已恢复默认桌面快捷方式', 'ok');
};
window.osOpenShortcutPicker = () => {
  const active = new Set(OSK.settings.shortcuts || []);
  const available = osShortcutCatalog().filter(sc => osAllowedShortcut(sc) && !active.has(sc.key));
  const html = available.length ? `<p>当前账户可用入口</p><div class="os-picker-grid">${available.map(sc => `<button class="os-picker-item" onclick="osAddShortcut(${js(sc.key)})">${osTile(sc,{icon:sc.icon,kind:sc.kind,tile:sc.tile,})}<span><b>${esc(sc.name)}</b><small>${esc(sc.special ? '系统快捷方式' : (osApp(sc.appId)?.group || '应用'))}</small></span>${osIcon('i-plus')}</button>`).join('')}</div><div class="form-actions"><button class="os-btn" onclick="osCloseModal()">完成</button></div>`
    : `<p>没有可添加的快捷方式。</p><div class="form-actions"><button class="os-btn" onclick="osCloseModal()">关闭</button></div>`;
  osModal('添加桌面快捷方式', html);
};
function osRenderDock() {
  const host = $('#os-dock'); if (!host) return;
  const allowedIds = new Set(OS_APPS.filter(osAllowed).map(a => a.id));
  let ids = OSK.pinned.filter(id => allowedIds.has(id));
  OSK.windows.forEach(w => { if (!ids.includes(w.id) && allowedIds.has(w.id)) ids.push(w.id); });
  ids = ids.slice(0, 16);
  const pinnedHtml = ids.map(id => {
    const app = osApp(id); if (!app) return '';
    const win = OSK.windows.find(w => w.id === id);
    const running = !!win; const active = running && OSK.active === id && !win.minimized;
    return `<button class="os-dock-app os-dock-pin${running ? ' running' : ''}${active ? ' active' : ''}" data-app="${id}" onclick="osDockClick(${js(id)})" oncontextmenu="osDockMenu(event,${js(id)})" aria-label="${esc(app.name)}"><span class="os-dock-tip">${esc(app.name)}</span>${osTile(app)}</button>`;
  }).join('');
  host.innerHTML = `<span class="os-dock-highlight" aria-hidden="true"></span>` + pinnedHtml + `<span class="os-dock-sep" aria-hidden="true"></span>
    <button class="os-dock-app os-dock-util" onclick="osOpenLauncher()" aria-label="启动器" title="启动器"><span class="os-dock-tip">启动器</span>${osTile({icon:'i-grid'},{kind:'default'})}</button>
    <button class="os-dock-app os-dock-util" onclick="osShowDesktop()" aria-label="显示桌面" title="显示桌面"><span class="os-dock-tip">显示桌面</span>${osTile({icon:'i-layout'},{kind:'settings'})}</button>`;
  osBindDockMagnify(host);
  requestAnimationFrame(() => osDockHighlightTo(host, host.querySelector('.os-dock-app.active')));
}
function osDockHighlightTo(host, target) {
  const hl = host?.querySelector('.os-dock-highlight'); if (!hl) return;
  const r = target?.getBoundingClientRect(), hr = host.getBoundingClientRect();
  if (!r || !r.width || !hr.width) { hl.style.opacity = '0'; return; }
  hl.style.width = `${r.width}px`;
  hl.style.transform = `translateX(${Math.round(r.left - hr.left)}px)`;
  hl.style.opacity = '1';
}
function osBindDockMagnify(host) {
  host.onpointermove = e => {
    const hovered = e.target.closest?.('.os-dock-app');
    if (hovered) osDockHighlightTo(host, hovered);
    if (OSK.mobile || !OSK.settings.dockMagnify) return;
    host.classList.add('magnifying');
    const items = [...host.querySelectorAll('.os-dock-app')];
    items.forEach(btn => {
      const tile = btn.querySelector('.os-app-tile'); if (!tile) return;
      const r = btn.getBoundingClientRect();
      const d = Math.abs(e.clientX - (r.left + r.width / 2));
      const t = Math.exp(-(d * d) / (2 * 62 * 62));
      tile.style.transform = `translateY(${(-9 * t).toFixed(2)}px) scale(${(1 + 0.30 * t).toFixed(3)})`;
      btn.style.setProperty('--mag', t.toFixed(3));
    });
  };
  host.onpointerleave = () => {
    if (!OSK.mobile && OSK.settings.dockMagnify) { host.classList.remove('magnifying'); osDockReset(host); }
    osDockHighlightTo(host, host.querySelector('.os-dock-app.active'));
  };
}
function osDockReset(host) {
  host.querySelectorAll('.os-dock-app').forEach(btn => {
    btn.style.removeProperty('--mag');
    const tile = btn.querySelector('.os-app-tile'); if (tile) tile.style.transform = '';
  });
}
function osBounceDock(id) {
  if (OSK.mobile || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  const btn = document.querySelector(`#os-dock .os-dock-app[data-app="${CSS.escape(id)}"]`); if (!btn) return;
  btn.classList.remove('launching'); void btn.offsetWidth; btn.classList.add('launching');
  setTimeout(() => btn.classList.remove('launching'), 500);
}
window.osDockClick = id => {
  closeMenus(); closePanels(); osCloseLauncher();
  const win = OSK.windows.find(w => w.id === id);
  if (!win) { osOpen(id); return; }
  if (win.minimized) osRestoreWindow(id);
  osFocus(id);
};
window.osDockMenu = (event, id) => {
  event.preventDefault(); event.stopPropagation();
  const app = osApp(id); if (!app) return;
  const win = OSK.windows.find(w => w.id === id); const pinned = OSK.pinned.includes(id);
  const items = [{label:'打开', icon:app.icon, action:()=>osOpen(id)}];
  if (win) items.push({label:'关闭窗口', icon:'i-x-circle', action:()=>osCloseWindow(id), danger:true});
  items.push({sep:true}, {label:pinned ? '从 Dock 移除' : '固定到 Dock', icon:'i-bookmark', action:()=>osPinApp(id, !pinned)});
  osMenuAt(event, items);
};
function osPinApp(id, pin) {
  const app = osApp(id); if (!app || !osAllowed(app)) return;
  if (pin) {
    if (!OSK.pinned.includes(id)) {
      if (OSK.pinned.length >= 16) { osToast('Dock 固定数量已达上限 16', 'err'); return; }
      OSK.pinned.push(id);
    }
  } else OSK.pinned = OSK.pinned.filter(x => x !== id);
  osSaveSettings(); osRenderDock(); osRenderIcons();
  if (!$('#os-launcher')?.classList.contains('hidden')) osRenderLauncher();
  if (document.querySelector('#os-native-settings')) window.osRefreshNative?.('settings');
  osToast(pin ? '已固定到 Dock' : '已从 Dock 移除', 'ok');
}
window.osShowDesktop = () => { closeMenus(); closePanels(); osCloseLauncher(); OSK.windows.forEach(w => { w.minimized = true; w.el?.classList.add('minimized'); }); osFocus(null); osRenderDock(); osSaveSession(); };

let _widgetData = null;
async function osWidgetTick() { await osLoadWidgets(); await osPollAlerts(); }
function osSpark(values, w=132, h=34) {
  if (!Array.isArray(values) || values.length < 2) return null;
  const max = Math.max(...values, 1);
  const pts = values.map((v, i) => [(i / (values.length - 1)) * w, h - 3 - (v / max) * (h - 8)]);
  const line = pts.map((p, i) => `${i ? 'L' : 'M'}${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join(' ');
  return {line, area:`M0 ${h} ${pts.map(p => `L${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join(' ')} L${w} ${h} Z`};
}
async function osLoadWidgets() {
  const host = $('#os-widgets'); if (!host || host.classList.contains('hidden')) return;
  const result = {overview:null, net:null, backup:null, pools:null};
  const jobs = [];
  jobs.push(api('/dashboard/overview').then(r => { result.overview = r; }).catch(e => { result.overviewError = e.message; }));
  if (osCan(['network.manage'])) jobs.push(api('/network/overview').then(r => { result.net = r; }).catch(() => {}));
  if (osCan(['backup.manage'])) jobs.push(api('/backup/jobs').then(r => { result.backup = r.items || []; }).catch(() => {}));
  if (osCan(['storage.manage'])) jobs.push(api('/storage/overview').then(r => { result.pools = r.pools || []; }).catch(() => {}));
  await Promise.all(jobs);
  _widgetData = result;
  if (result.net && !OSK._netBootTimer) { OSK._netBootTimer = setTimeout(() => osLoadWidgets(), 1400); }
  const html = [];
  if (result.overview) {
    const met = result.overview.metrics || {}; const c = result.overview.counts || {};
    const diskPct = met.disk_total ? Math.min(100, met.disk_used / met.disk_total * 100) : 0;
    const memPct = met.mem_total ? Math.min(100, met.mem_used / met.mem_total * 100) : 0;
    const cpu = Number(met.cpu_pct || 0);
    html.push(`<article class="os-widget os-widget--storage">
      <div class="os-widget-head"><span class="left"><span class="os-widget-ico">${osIcon('i-hard-drive')}</span><span><b>存储容量</b><small>系统盘</small></span></span><button class="os-widget-link" onclick="osOpen('storage')">管理 ${osIcon('i-chevron-right')}</button></div>
      <div class="os-storage-body">
        <div class="os-ring" style="--pct:${diskPct.toFixed(1)}"><div class="os-ring-inner"><b>${Math.round(diskPct)}</b><small>%</small></div></div>
        <div class="os-storage-meta"><span>已使用</span><b>${fmtBytes(met.disk_used)}</b><span>共 ${fmtBytes(met.disk_total)}</span></div>
      </div>
      ${result.pools && result.pools.length === 0 ? `<div class="os-widget-foot os-widget-foot--action"><span>${osIcon('i-info')}尚未创建存储池</span><button class="os-widget-link" onclick="osOpen('storage')">立即创建</button></div>` : `<div class="os-widget-foot"><span>${osIcon('i-layers')}${result.pools ? result.pools.length + ' 个存储池' : '存储状态正常'}</span><span class="os-trend">${diskPct > 0 ? '实时' : '待配置'}</span></div>`}
    </article>`);
    html.push(`<article class="os-widget os-widget--health">
      <div class="os-widget-head"><span class="left"><span class="os-widget-ico">${osIcon('i-activity')}</span><span><b>系统健康</b><small>实时采样</small></span></span><button class="os-widget-link" onclick="osOpen('dashboard')">详情 ${osIcon('i-chevron-right')}</button></div>
      <div class="os-health-grid">
        <div class="os-metric"><div class="os-metric-top"><span>CPU</span><b>${cpu.toFixed(1)}%</b></div><div class="os-widget-bar"><i style="width:${Math.min(100,cpu).toFixed(1)}%"></i></div></div>
        <div class="os-metric"><div class="os-metric-top"><span>内存</span><b>${memPct.toFixed(1)}%</b></div><div class="os-widget-bar"><i class="is-alt" style="width:${memPct.toFixed(1)}%"></i></div></div>
      </div>
      <div class="os-widget-foot"><span>${osIcon('i-clock')}运行 ${fmtUptime(met.uptime_secs)}</span><span class="${(c.alerts_active || 0) > 0 ? 'is-warn' : ''}">${osIcon('i-bell')}${c.alerts_active ?? 0} 条活动告警</span></div>
    </article>`);
  } else {
    html.push(`<article class="os-widget os-widget--error"><div class="os-widget-head"><span class="left"><span class="os-widget-ico">${osIcon('i-activity')}</span><span><b>系统健康</b><small>监控</small></span></span></div><div class="os-widget-sub">${esc(result.overviewError || '监控数据暂不可用')}</div></article>`);
  }
  if (result.net) {
    const up = (result.net.interfaces || []).filter(i => i.carrier && i.name !== 'lo');
    let rx = 0, tx = 0; (result.net.interfaces || []).forEach(i => { rx += Number(i.rx_bytes || 0); tx += Number(i.tx_bytes || 0); });
    let rxRate = null, txRate = null;
    if (OSK.lastNet) {
      const dt = (Date.now() - OSK.lastNet.at) / 1000;
      if (dt > 0) {
        rxRate = Math.max(0, (rx - OSK.lastNet.rx) / dt);
        txRate = Math.max(0, (tx - OSK.lastNet.tx) / dt);
      }
    }
    OSK.lastNet = {at:Date.now(), rx, tx};
    if (rxRate !== null) OSK.netHistory = [...(OSK.netHistory || []), {rx:rxRate, tx:txRate}].slice(-18);
    const hist = OSK.netHistory || [];
    const rxSpark = osSpark(hist.map(x => x.rx)); const txSpark = osSpark(hist.map(x => x.tx));
    html.push(`<article class="os-widget os-widget--net">
      <div class="os-widget-head"><span class="left"><span class="os-widget-ico">${osIcon('i-globe')}</span><span><b>网络</b><small>${up.length} 个接口在线</small></span></span><button class="os-widget-link" onclick="osOpen('network')">设置 ${osIcon('i-chevron-right')}</button></div>
      <div class="os-widget-host" title="${esc(result.net.hostname || 'LINAS')}">${esc(result.net.hostname || 'LINAS')}</div>
      <div class="os-net-rates">
        <div class="os-net-rate"><span>${osIcon('i-arrow-down')}RX</span><b>${rxRate !== null ? fmtBytes(rxRate) + '/s' : '采样中'}</b></div>
        <div class="os-net-rate tx"><span>${osIcon('i-arrow-up')}TX</span><b>${txRate !== null ? fmtBytes(txRate) + '/s' : '采样中'}</b></div>
      </div>
      ${rxSpark && txSpark ? `<div class="os-net-chart" aria-hidden="true"><svg viewBox="0 0 132 34" preserveAspectRatio="none"><path class="spark-rx-area" d="${rxSpark.area}"/><path class="spark-rx" d="${rxSpark.line}"/><path class="spark-tx" d="${txSpark.line}"/></svg></div>` : ''}
      <div class="os-widget-foot"><span>${osIcon('i-wifi')}${up.length} 个已连接接口</span><span class="os-truncate">DNS ${esc((result.net.dns || []).join(', ') || '自动')}</span></div>
    </article>`);
  } else {
    html.push(`<article class="os-widget os-widget--net"><div class="os-widget-head"><span class="left"><span class="os-widget-ico">${osIcon('i-globe')}</span><span><b>网络</b><small>管理连接</small></span></span><button class="os-widget-link" onclick="osOpen('help')">帮助 ${osIcon('i-chevron-right')}</button></div><div class="os-widget-host">连接正常</div><div class="os-widget-sub">${esc(location.host)}</div></article>`);
  }
  if (Array.isArray(result.backup)) {
    const latest = result.backup.slice().sort((a,b) => String(b.last_run_at || '').localeCompare(String(a.last_run_at || '')))[0];
    const okState = latest && ['success','succeeded','ok'].includes(String(latest.last_status || '').toLowerCase());
    html.push(`<article class="os-widget os-widget--backup">
      <div class="os-widget-head"><span class="left"><span class="os-widget-ico">${osIcon('i-archive')}</span><span><b>最近备份</b><small>${result.backup.length} 个任务</small></span></span><button class="os-widget-link" onclick="osOpen('backup')">任务 ${osIcon('i-chevron-right')}</button></div>
      ${latest ? `<div class="os-backup-main"><span class="os-backup-dot ${okState ? 'ok' : ''}"></span><div class="os-backup-info"><b>${esc(latest.name)}</b><span>${latest.last_run_at ? fmtDate(latest.last_run_at) : '尚未运行'} · ${latest.last_status ? esc(latest.last_status) : '等待首次执行'}</span></div></div>` : `<div class="os-widget-empty"><span>尚无备份任务。</span><button class="os-btn sm tonal" onclick="osOpen('backup')">创建备份</button></div>`}
    </article>`);
  } else if (!osCan(['backup.manage'])) {
    html.push(`<article class="os-widget os-widget--backup"><div class="os-widget-head"><span class="left"><span class="os-widget-ico">${osIcon('i-archive')}</span><span><b>最近备份</b><small>权限</small></span></span></div><div class="os-widget-sub">当前账户没有备份管理权限</div></article>`);
  }
  host.innerHTML = html.join('');
  const collapsed = new Set(Array.isArray(OSK.settings.widgetsCollapsed) ? OSK.settings.widgetsCollapsed : []);
  const keys = [];
  host.querySelectorAll('.os-widget').forEach(el => {
    const key = ['storage','health','net','backup','error'].find(k => el.classList.contains('os-widget--' + k)) || 'widget';
    if (!keys.includes(key)) keys.push(key);
    el.dataset.widget = key;
    const head = el.querySelector('.os-widget-head'); if (!head) return;
    if (!head.querySelector('.os-widget-toggle')) {
      const toggle = document.createElement('button');
      toggle.className = 'os-widget-toggle'; toggle.type = 'button';
      toggle.setAttribute('aria-label', '收起或展开小组件'); toggle.title = '收起 / 展开';
      toggle.innerHTML = osIcon('i-chevron-up');
      toggle.onclick = () => window.osToggleWidget(key);
      head.appendChild(toggle);
    }
    const off = collapsed.has(key);
    el.classList.toggle('collapsed', off);
    el.querySelector('.os-widget-toggle')?.setAttribute('aria-expanded', String(!off));
  });
  const allCollapsed = keys.length > 0 && keys.every(k => collapsed.has(k));
  const bar = document.createElement('div'); bar.className = 'os-widgets-bar';
  bar.innerHTML = `<span>桌面小组件</span><button type="button" class="os-widget-all" onclick="osToggleAllWidgets(${allCollapsed ? 'false' : 'true'})">${osIcon(allCollapsed ? 'i-chevron-down' : 'i-chevron-up')}<span>${allCollapsed ? '全部展开' : '全部收起'}</span></button>`;
  host.prepend(bar);
  osRenderWelcome();
}
window.osLoadWidgets = osLoadWidgets;
window.osToggleWidget = key => {
  const cur = new Set(Array.isArray(OSK.settings.widgetsCollapsed) ? OSK.settings.widgetsCollapsed : []);
  if (cur.has(key)) cur.delete(key); else cur.add(key);
  OSK.settings.widgetsCollapsed = [...cur]; osSaveSettings(); osApplyWidgetCollapse();
};
window.osToggleAllWidgets = collapse => {
  OSK.settings.widgetsCollapsed = collapse ? [...document.querySelectorAll('#os-widgets .os-widget')].map(el => el.dataset.widget).filter(Boolean) : [];
  osSaveSettings(); osApplyWidgetCollapse();
};
function osApplyWidgetCollapse() {
  const collapsed = new Set(OSK.settings.widgetsCollapsed || []);
  document.querySelectorAll('#os-widgets .os-widget').forEach(el => {
    const off = collapsed.has(el.dataset.widget);
    el.classList.toggle('collapsed', off);
    el.querySelector('.os-widget-toggle')?.setAttribute('aria-expanded', String(!off));
  });
  const widgets = [...document.querySelectorAll('#os-widgets .os-widget')].filter(el => el.dataset.widget);
  const all = widgets.length > 0 && widgets.every(el => collapsed.has(el.dataset.widget));
  const btn = document.querySelector('#os-widgets .os-widget-all');
  if (btn) { btn.innerHTML = osIcon(all ? 'i-chevron-down' : 'i-chevron-up') + `<span>${all ? '全部展开' : '全部收起'}</span>`; btn.onclick = () => window.osToggleAllWidgets(!all); }
}
function osRenderWelcome() {
  const host = $('#os-welcome'); if (!host) return;
  const d = _widgetData;
  const hide = !d || OSK.windows.length > 0 || OSK.mobile || OSK.settings.welcomeDismissed || !d.overview;
  if (hide) { host.classList.add('hidden'); return; }
  const c = d.overview.counts || {};
  const checks = [];
  if (osCan(['storage.manage','storage.operate'])) checks.push({done:(c.datasets || 0) > 0, label:'存储池与首个数据集', hint:(c.datasets || 0) > 0 ? `已有 ${c.datasets} 个数据集` : '尚未创建存储池', action:'storage', btn:'存储管理'});
  if (osCan(['shares.manage'])) checks.push({done:(c.shares_enabled || 0) > 0, label:'文件共享服务', hint:(c.shares_enabled || 0) > 0 ? `已有 ${c.shares_enabled} 个启用共享` : '尚未启用共享服务', action:'shares', btn:'共享服务'});
  if (osCan(['backup.manage'])) checks.push({done:Array.isArray(d.backup) && d.backup.length > 0, label:'首份备份任务', hint:(Array.isArray(d.backup) && d.backup.length) ? `已有 ${d.backup.length} 个备份任务` : '尚未配置备份', action:'backup', btn:'备份与恢复'});
  if (!checks.some(x => !x.done)) { host.classList.add('hidden'); return; }
  const items = checks.map(x => `<div class="os-welcome-item${x.done ? ' done' : ''}"><span class="os-check">${osIcon(x.done ? 'i-check' : 'i-clock')}</span><div><b>${esc(x.label)}</b><span>${esc(x.hint)}</span></div>${x.done ? '' : `<button class="os-btn" onclick="osOpen('${x.action}')">${esc(x.btn)}</button>`}</div>`).join('');
  host.innerHTML = `<div class="os-widget-head"><span class="left">${osIcon('i-layers')}初始配置</span><button class="os-btn icon" aria-label="关闭欢迎卡" title="关闭欢迎卡" onclick="osDismissWelcome()">${osIcon('i-close')}</button></div>
    <div class="os-widget-value">欢迎，${esc(ME?.user?.display_name || ME?.user?.username || '用户')}</div>
    <div class="os-widget-sub" style="margin-bottom:10px">初始配置状态</div>
    ${items}<div class="os-welcome-actions"><button class="os-btn" onclick="osOpen('help')">查看快捷键</button><button class="os-btn" onclick="osOpen('dashboard')">打开仪表盘</button></div>`;
  host.classList.remove('hidden');
}
window.osDismissWelcome = () => { OSK.settings.welcomeDismissed = true; osSaveSettings(); osRenderWelcome(); };
function osUpdateClock() {
  const now = new Date();
  const c = $('#os-clock');
  if (c) c.textContent = now.toLocaleString('zh-CN', {month:'2-digit', day:'2-digit', weekday:'short', hour:'2-digit', minute:'2-digit', hour12:false});
  const lc = $('#os-lock-clock');
  if (lc) lc.textContent = now.toLocaleString('zh-CN', {month:'long', day:'numeric', weekday:'long', hour:'2-digit', minute:'2-digit', hour12:false});
  const el = $('#desktop-clock'); if (el) el.textContent = c?.textContent || '';
}
window.desktopUpdateClock = osUpdateClock;

/* ---------- App windows ---------- */
function osWorkArea() {
  const root = OSK.root; const W = root ? root.clientWidth : window.innerWidth;
  const H = root ? root.clientHeight : window.innerHeight;
  const bar = 46, dock = 76;
  return {x:0, y:0, w:W, h:Math.max(320, H - bar - dock)};
}
function osInitialGeom(app, index=0) {
  const wa = osWorkArea(); const w = Math.min(app.w || 980, Math.max(360, wa.w - 32)); const h = Math.min(app.h || 680, Math.max(480, wa.h - 24));
  const layout = OSK.layout[app.id];
  if (layout && !OSK.mobile) return {...layout, w:Math.min(layout.w || w, wa.w), h:Math.min(layout.h || h, wa.h)};
  const off = (index % 6) * 18;
  return {x:Math.max(8, Math.round((wa.w - w) / 2 + off - 40)), y:Math.max(8, Math.round((wa.h - h) / 2 + off - 20)), w, h};
}
function osOpen(id, opts={}) {
  if (id === 'media') id = 'videos';
  const app = osApp(id);
  if (!app) return;
  closeMenus(); closePanels(); osCloseLauncher();
  if (!osAllowed(app)) { osToast('当前账户无权访问该应用', 'err'); return; }
  if (OSK.mobile && !opts.restore) OSK.windows.forEach(w => { if (w.id !== id) { w.minimized = true; w.el?.classList.add('minimized'); } });
  let win = OSK.windows.find(w => w.id === id);
  if (win) { if (win.minimized) osRestoreWindow(id); osFocus(id); if (opts.message) osSendToApp(id, opts.message); return; }
  const geom = osInitialGeom(app, OSK.windows.length);
  const el = document.createElement('div');
  el.className = 'os-window'; el.dataset.app = id; el.tabIndex = 0; el.setAttribute('role','dialog'); el.setAttribute('aria-label', app.name);
  el.innerHTML = `<div class="os-win-bar">
      <div class="os-win-title">${osIcon(app.icon)}<span>${esc(app.name)}</span></div>
      <div class="os-win-meta"></div>
      <div class="os-win-controls" role="group" aria-label="窗口控制">
        <button class="os-win-action min" title="隐藏到 Dock" aria-label="隐藏窗口到 Dock" onclick="osMinimizeWindow(${js(id)})">${osIcon('i-minus')}</button>
        <button class="os-win-action max" title="放大窗口" aria-label="放大窗口" onclick="osToggleMax(${js(id)})">${osIcon('i-square')}</button>
        <button class="os-win-action close" title="关闭窗口" aria-label="关闭窗口" onclick="osCloseWindow(${js(id)})">${osIcon('i-close')}</button>
      </div>
    </div>
    <div class="os-win-body">${app.native ? `<div class="os-win-native${id === 'settings' ? ' os-settings-native' : ''}" id="os-native-${id}">${osRenderNative(id)}</div>` : `<div class="os-win-loading">正在打开 ${esc(app.name)}…</div><iframe title="${esc(app.name)}" src="${OS_APP_ENTRIES[id] || `/desktop?app=${encodeURIComponent(id)}#/${encodeURIComponent(id)}`}" allow="clipboard-read; clipboard-write; fullscreen"></iframe>`}</div>
    ${['n','s','e','w','ne','nw','se','sw'].map(d => `<div class="os-rh ${d}" data-edge="${d}"></div>`).join('')}`;
  $('#os-windows').appendChild(el);
  win = {id, app, el, geom, restoreGeom:null, minimized:false, max:false, snapped:null, iframeReady:false};
  OSK.windows.push(win); osRenderWelcome();
  osApplyGeom(win, geom);
  el.addEventListener('mousedown', () => osFocus(id));
  el.addEventListener('pointerdown', () => osFocus(id), {passive:true});
  el.querySelector('.os-win-bar').addEventListener('pointerdown', e => osStartDrag(e, win));
  el.querySelector('.os-win-bar').addEventListener('dblclick', e => { if (!OSK.mobile && !e.target.closest('.os-win-action')) osToggleMax(id); });
  el.querySelectorAll('.os-rh').forEach(h => h.addEventListener('pointerdown', e => osStartResize(e, win, h.dataset.edge)));
  const iframe = el.querySelector('iframe');
  if (iframe) iframe.addEventListener('load', () => {
    win.iframeReady = true; el.querySelector('.os-win-loading')?.classList.add('hidden');
    if (iframe.contentWindow) iframe.contentWindow.postMessage({type:'linas-theme', theme:osResolvedTheme(), tokens:osAccentTokens()}, '*');
  });
  if (!OSK.mobile) requestAnimationFrame(() => {
    const dockBtn = document.querySelector(`#os-dock .os-dock-app[data-app="${CSS.escape(id)}"]`);
    if (dockBtn) { const dr = dockBtn.getBoundingClientRect(), wr = el.getBoundingClientRect(); el.style.transformOrigin = `${Math.round(dr.left + dr.width / 2 - wr.left)}px ${Math.round(dr.top + dr.height / 2 - wr.top)}px`; }
  });
  OSK.settings.recent = [id, ...(OSK.settings.recent || []).filter(x => x !== id)].slice(0, 8);
  if (!opts.restore) osSaveSettings();
  osFocus(id, !opts.restore); osLoadWidgets(); osSaveSession();
  if (opts.message && iframe) osSendToApp(id, opts.message);
  if (!opts.restore) osBounceDock(id);
  if (id === 'settings') osLoadSettingsAux();
}
window.osOpen = osOpen;
function osApplyGeom(win, g, animate=false) {
  win.geom = {...g};
  const el = win.el; if (!el) return;
  if (animate && !OSK.mobile && !matchMedia('(prefers-reduced-motion: reduce)').matches) {
    el.classList.remove('os-geom-anim'); void el.offsetWidth; el.classList.add('os-geom-anim');
    clearTimeout(win._geomTimer); win._geomTimer = setTimeout(() => el.classList.remove('os-geom-anim'), 300);
  } else if (!animate) el.classList.remove('os-geom-anim');
  el.style.left = `${Math.round(g.x)}px`; el.style.top = `${Math.round(g.y)}px`; el.style.width = `${Math.round(g.w)}px`; el.style.height = `${Math.round(g.h)}px`;
  el.classList.toggle('maximized', !!win.max); el.classList.toggle('snapped', !!win.snapped);
  const btn = el.querySelector('.os-win-action.max'); if (btn) {
    btn.title = win.max ? '还原窗口' : '放大窗口';
    btn.setAttribute('aria-label', win.max ? '还原窗口' : '放大窗口');
    btn.querySelector('use')?.setAttribute('href', win.max ? '/icons.svg#i-restore' : '/icons.svg#i-square');
  }
}
function osFocus(id, moveFocus=false) {
  if (!id) { OSK.active = null; document.querySelectorAll('.os-window.active').forEach(el => el.classList.remove('active')); osRenderDock(); return; }
  const win = OSK.windows.find(w => w.id === id); if (!win) return;
  OSK.active = id;
  if (win.minimized) osRestoreWindow(id);
  else { if (win._minTimer) { clearTimeout(win._minTimer); win._minTimer = null; } win.minimized = false; win.el?.classList.remove('minimized','minimizing'); }
  OSK.z += 1; win.el.style.zIndex = String(OSK.z);
  OSK.windows.forEach(w => w.el?.classList.toggle('active', w.id === id));
  win.el?.setAttribute('aria-hidden','false');
  const other = OSK.windows.find(w => w.id !== id && !w.minimized); if (other) other.el?.setAttribute('aria-hidden','true');
  const ca = $('#os-current-app'); if (ca) ca.textContent = win.app.name;
  if (moveFocus && win.el) requestAnimationFrame(() => {
    if (OSK.active !== id) return;
    if (win.el.contains(document.activeElement)) return;
    const target = win.el.querySelector('iframe') || win.el.querySelector('.os-win-native button, .os-win-native input, .os-win-native select, .os-win-native a[href]') || win.el;
    try { target.focus({preventScroll:true}); } catch (_) { target.focus(); }
  });
  osRenderDock(); osSaveSession(); osLoadWidgets();
}
window.osFocus = osFocus;
function osSendToApp(id, msg) {
  const win = OSK.windows.find(w => w.id === id); if (!win) return;
  const ifr = win.el?.querySelector('iframe');
  const send = () => { if (ifr?.contentWindow) ifr.contentWindow.postMessage(msg, location.origin); };
  if (win.iframeReady) send(); else if (ifr) ifr.addEventListener('load', () => setTimeout(send, 80), {once:true});
}
function osMinimizeWindow(id) {
  const w = OSK.windows.find(x => x.id === id); if (!w || w.minimized) return;
  w.minimized = true;
  if (!OSK.mobile && w.el && !matchMedia('(prefers-reduced-motion: reduce)').matches) {
    if (w._minTimer) clearTimeout(w._minTimer);
    w.el.classList.add('minimizing');
    w._minTimer = setTimeout(() => {
      if (!w.minimized) return;
      w.el?.classList.remove('minimizing'); w.el?.classList.add('minimized'); w._minTimer = null;
    }, 170);
  } else w.el?.classList.add('minimized');
  osFocusNext(id); osRenderDock(); osSaveSession();
}
window.osMinimizeWindow = osMinimizeWindow;
function osRestoreWindow(id) {
  const w = OSK.windows.find(x => x.id === id); if (!w) return;
  if (w._minTimer) { clearTimeout(w._minTimer); w._minTimer = null; }
  const wasMin = w.minimized;
  w.minimized = false; w.el?.classList.remove('minimized','minimizing');
  if (wasMin && w.el && !OSK.mobile && !matchMedia('(prefers-reduced-motion: reduce)').matches) {
    w.el.classList.remove('restoring'); void w.el.offsetWidth; w.el.classList.add('restoring');
    setTimeout(() => w.el?.classList.remove('restoring'), 240);
  }
}
function osCloseWindow(id) {
  const i = OSK.windows.findIndex(w => w.id === id); if (i < 0) return;
  const [win] = OSK.windows.splice(i, 1);
  if (win._minTimer) { clearTimeout(win._minTimer); win._minTimer = null; }
  const el = win.el;
  const finish = () => el?.remove();
  if (el && !OSK.mobile && !matchMedia('(prefers-reduced-motion: reduce)').matches) {
    el.classList.remove('minimized','minimizing'); el.classList.add('closing'); el.style.pointerEvents = 'none';
    setTimeout(finish, 150);
  } else finish();
  if (OSK.active === id) osFocusNext(id); else osFocus(OSK.active);
  osRenderDock(); osSaveSession(); osLoadWidgets(); osRenderWelcome();
}
window.osCloseWindow = osCloseWindow;
window.desktopCloseWindow = () => { if (OSK.active) osCloseWindow(OSK.active); };
function osFocusNext(prevId) {
  const visible = OSK.windows.filter(w => !w.minimized && w.id !== prevId).sort((a,b) => Number(b.el.style.zIndex || 0) - Number(a.el.style.zIndex || 0));
  if (visible.length) osFocus(visible[0].id); else osFocus(null);
}
window.desktopMinimize = flag => { if (OSK.active) flag === false ? osRestoreWindow(OSK.active) : osMinimizeWindow(OSK.active); };
window.osToggleMax = id => {
  const w = OSK.windows.find(x => x.id === id); if (!w || OSK.mobile) return;
  if (w.max) { w.max = false; osApplyGeom(w, w.restoreGeom || osInitialGeom(w.app), true); }
  else { w.restoreGeom = {...w.geom}; w.max = true; w.snapped = null; const wa = osWorkArea(); osApplyGeom(w, {x:0,y:0,w:wa.w,h:wa.h}, true); }
  OSK.layout[id] = {...w.geom, max:w.max, snapped:w.snapped}; osSaveSettings(); osFocus(id);
};
function osSnapWindow(w, side) {
  if (OSK.mobile) return;
  if (!w.snapped && !w.max) w.restoreGeom = {...w.geom};
  const wa = osWorkArea(); const half = Math.floor(wa.w / 2);
  w.max = false; w.snapped = side;
  osApplyGeom(w, {x:side === 'left' ? 0 : wa.w - half, y:0, w:half, h:wa.h}, true);
  OSK.layout[w.id] = {...w.geom, snapped:side, restore: w.restoreGeom};
  osSaveSettings(); osFocus(w.id);
}
function osPreviewSnap(side) {
  const p = $('#os-snap-preview'); if (!p) return;
  if (!side || OSK.mobile) { p.classList.add('hidden'); return; }
  const wa = osWorkArea(); const half = Math.floor(wa.w / 2);
  p.style.left = `${side === 'left' ? 0 : wa.w - half}px`; p.style.top = '0px'; p.style.width = `${half}px`; p.style.height = `${wa.h}px`;
  p.classList.remove('hidden');
}
function osStartDrag(e, win) {
  if (e.button !== 0 || OSK.mobile || e.target.closest('.os-win-action')) return;
  closeMenus(); closePanels(); osFocus(win.id); osCloseLauncher();
  const sx = e.clientX, sy = e.clientY;
  const wasMax = !!win.max, wasSnapped = !!win.snapped;
  const wa = osWorkArea();
  let orig = {...win.geom}; let started = false; let side = null;
  document.body.classList.add('os-dragging');
  const begin = () => {
    started = true;
    if (wasMax) {
      const r = win.restoreGeom || osInitialGeom(win.app);
      const ratio = Math.min(.9, Math.max(.1, sx / Math.max(1, wa.w)));
      orig = {...r, x:sx - r.w * ratio, y:Math.max(0, sy - 21)};
      win.max = false; win.snapped = null; osApplyGeom(win, orig);
    } else if (wasSnapped) {
      const r = win.restoreGeom || osInitialGeom(win.app);
      const ratio = Math.min(.9, Math.max(.1, (sx - win.geom.x) / Math.max(1, win.geom.w)));
      orig = {...r, x:sx - r.w * ratio, y:Math.max(0, sy - 21)};
      win.max = false; win.snapped = null; osApplyGeom(win, orig);
    }
  };
  const move = ev => {
    if (!started) {
      if (Math.abs(ev.clientX - sx) + Math.abs(ev.clientY - sy) <= 3) return;
      begin();
    }
    const nx = orig.x + (ev.clientX - sx), ny = orig.y + (ev.clientY - sy);
    const g = {...orig, x:Math.min(Math.max(-orig.w + 120, nx), wa.w - 120), y:Math.min(Math.max(0, ny), Math.max(0, wa.h - 80))};
    osApplyGeom(win, g);
    side = ev.clientX < 24 ? 'left' : ev.clientX > wa.w - 24 ? 'right' : null;
    osPreviewSnap(side);
  };
  const up = () => {
    window.removeEventListener('pointermove', move); window.removeEventListener('pointerup', up); window.removeEventListener('pointercancel', up);
    document.body.classList.remove('os-dragging'); osPreviewSnap(null);
    if (!started) return;
    if (side) osSnapWindow(win, side);
    else { win.max = false; win.snapped = null; OSK.layout[win.id] = {...win.geom}; osSaveSettings(); }
  };
  window.addEventListener('pointermove', move); window.addEventListener('pointerup', up); window.addEventListener('pointercancel', up);
}
function osStartResize(e, win, edge) {
  if (e.button !== 0 || OSK.mobile || win.max) return;
  e.preventDefault(); e.stopPropagation(); osFocus(win.id); closeMenus(); closePanels();
  const start = {...win.geom}; const sx = e.clientX, sy = e.clientY; const wa = osWorkArea(); const MINW = 360, MINH = 480;
  if (win.snapped) { win.restoreGeom = win.restoreGeom || {...win.geom}; win.snapped = null; win.el.classList.remove('snapped'); }
  document.body.classList.add('os-resizing');
  const move = ev => {
    const dx = ev.clientX - sx, dy = ev.clientY - sy; const g = {...start};
    if (edge.includes('e')) g.w = Math.min(wa.w - start.x, Math.max(MINW, start.w + dx));
    if (edge.includes('s')) g.h = Math.min(wa.h - start.y, Math.max(MINH, start.h + dy));
    if (edge.includes('w')) { const maxDx = start.w - MINW; const use = Math.min(maxDx, Math.max(-start.x, dx)); g.x = start.x + use; g.w = start.w - use; }
    if (edge.includes('n')) { const maxDy = start.h - MINH; const use = Math.min(maxDy, Math.max(-start.y, dy)); g.y = start.y + use; g.h = start.h - use; }
    osApplyGeom(win, g);
  };
  const up = () => {
    window.removeEventListener('pointermove', move); window.removeEventListener('pointerup', up); window.removeEventListener('pointercancel', up);
    document.body.classList.remove('os-resizing');
    win.max = false; win.snapped = null; OSK.layout[win.id] = {...win.geom}; osSaveSettings();
  };
  window.addEventListener('pointermove', move); window.addEventListener('pointerup', up); window.addEventListener('pointercancel', up);
}
async function osResetDesktopLayout() {
  if (!await uiConfirm('重置桌面布局？将关闭全部窗口、恢复默认快捷方式、Dock 与小组件，不影响用户数据。')) return;
  [...OSK.windows].forEach(w => osCloseWindow(w.id));
  OSK.pinned = OS_APPS.filter(a => a.pinned && osAllowed(a)).map(a => a.id);
  const available = new Set(osShortcutCatalog().filter(osAllowedShortcut).map(s => s.key));
  OSK.settings.shortcuts = OS_DEFAULT_SHORTCUTS.filter(k => available.has(k));
  OSK.settings.widgets = true;
  OSK.layout = {}; osSaveSettings(); osRenderDock(); osRenderIcons(); osApplySettings(); osLoadWidgets();
  if (document.querySelector('#os-native-settings')) window.osRefreshNative?.('settings');
  osToast('桌面布局已重置', 'ok');
}

/* ---------- Menus, context, modal ---------- */
function closeMenus() { const m = $('#os-menu'); if (m) { m.classList.add('hidden'); m.innerHTML = ''; } OSK.menu = null; document.querySelectorAll('.os-menu-trigger-open').forEach(el => el.classList.remove('os-menu-trigger-open')); }
function osMenuAt(anchor, items) {
  const m = $('#os-menu'); if (!m) return;
  if (OSK.menu && OSK.menu.anchor === anchor) { closeMenus(); return; }
  closeMenus();
  m.innerHTML = items.map(it => it.sep ? '<div class="os-menu-sep"></div>' : `<button class="os-menu-item${it.danger ? ' danger' : ''}" role="menuitem" ${it.disabled ? 'disabled' : ''} data-idx="${items.indexOf(it)}">${it.icon ? osIcon(it.icon) : ''}<span>${esc(it.label)}</span>${it.shortcut ? `<span class="shortcut">${esc(it.shortcut)}</span>` : ''}</button>`).join('');
  m.classList.remove('hidden');
  m.querySelectorAll('.os-menu-item').forEach(btn => btn.addEventListener('click', ev => { ev.stopPropagation(); const it = items[Number(btn.dataset.idx)]; closeMenus(); it?.action?.(); }));
  const r = anchor.getBoundingClientRect ? anchor.getBoundingClientRect() : {left:anchor.clientX, top:anchor.clientY, right:anchor.clientX, bottom:anchor.clientY};
  const mw = m.offsetWidth, mh = m.offsetHeight;
  let left = Math.min(window.innerWidth - mw - 8, Math.max(8, r.left));
  let top = r.bottom + 6; if (top + mh > window.innerHeight - 8) top = Math.max(8, r.top - mh - 6);
  if (anchor.clientX !== undefined) { left = Math.min(window.innerWidth - mw - 8, Math.max(8, anchor.clientX)); top = Math.min(window.innerHeight - mh - 8, Math.max(8, anchor.clientY)); }
  m.style.left = `${left}px`; m.style.top = `${top}px`; OSK.menu = {anchor};
}
function osAppMenu(anchor) {
  const w = OSK.windows.find(x => x.id === OSK.active);
  const items = w ? [
    {label:'刷新当前应用', icon:'i-refresh', action:()=>{ const ifr = w.el.querySelector('iframe'); if (ifr) { try { ifr.contentWindow.location.reload(); } catch(_) { ifr.src = ifr.src; } } else { const nat = $(`#os-native-${w.id}`); if (nat) nat.innerHTML = osRenderNative(w.id); } }},
    {label:'隐藏到 Dock', icon:'i-minimize', action:()=>osMinimizeWindow(w.id)},
    {label:'最大化 / 还原', icon:'i-maximize', shortcut:'双击标题栏', action:()=>osToggleMax(w.id)},
    {label:'左半屏', icon:'i-arrow-left', action:()=>osSnapWindow(w,'left')},
    {label:'右半屏', icon:'i-arrow-right', action:()=>osSnapWindow(w,'right')},
    {sep:true},
    {label:'关闭窗口', icon:'i-x-circle', danger:true, action:()=>osCloseWindow(w.id)}
  ] : [{label:'打开启动器', icon:'i-grid', action:osOpenLauncher}, {label:'重置桌面布局', icon:'i-refresh', action:osResetDesktopLayout}];
  osMenuAt(anchor, items);
}
function osDesktopContext(e) {
  if (e.target.closest('.os-window,.os-dock,.os-menubar,.os-panel,.os-launcher,.os-desktop-icon,.os-widgets')) return;
  e.preventDefault();
  const next = OS_WALLPAPERS[((OS_WALLPAPERS.findIndex(w => w.id === OSK.settings.wallpaper) + 1) % OS_WALLPAPERS.length + OS_WALLPAPERS.length) % OS_WALLPAPERS.length];
  osMenuAt(e, [
    {label:'添加桌面快捷方式…', icon:'i-plus', action:osOpenShortcutPicker},
    {label:'恢复默认快捷方式', icon:'i-refresh', action:osResetShortcuts},
    {sep:true},
    {label:`切换壁纸：${next.name}`, icon:'i-image', action:()=>osSetWallpaper(next.id)},
    {label:OSK.settings.widgets ? '隐藏小组件' : '显示小组件', icon:'i-layout', action:()=>osSetWidgets(!OSK.settings.widgets)},
    {label:'重置桌面布局', icon:'i-refresh', action:osResetDesktopLayout},
    {sep:true},
    {label:'打开系统设置', icon:'i-settings', action:()=>osOpenSettingsPane('appearance')},
    {label:'打开控制中心', icon:'i-sliders', action:()=>osTogglePanel('control')},
    {label:'打开帮助', icon:'i-help-circle', action:()=>osOpen('help')}
  ]);
}
/* 桌面端弹窗比例：sm 380 / md 480 / lg 680 / xl 860，按内容自动归类，可用 opts.size 覆盖 */
function osModalSize(html, opts) {
  if (opts && ['sm','md','lg','xl'].includes(opts.size)) return opts.size;
  const h = String(html || '');
  const explicit = (h.match(/data-modal-size="(sm|md|lg|xl)"/) || [])[1];
  if (explicit) return explicit;
  if (/os-picker-grid|<table\b/.test(h) || /<pre\b|<textarea\b/.test(h)) return 'lg';
  if ((h.match(/<label\b/g) || []).length >= 4) return 'lg';
  if (h.length < 280 && !/<input\b|<select\b/.test(h)) return 'sm';
  return 'md';
}
function osModal(title, html, opts) {
  const b = $('#os-modal'), c = $('#os-modal-card'); if (!b || !c) return;
  if (b.classList.contains('hidden')) OSK._modalPrev = document.activeElement;
  c.className = 'os-modal os-modal--' + osModalSize(html, opts);
  c.innerHTML = `<div class="modal-head"><h3>${esc(title)}</h3><button class="icon-btn" type="button" aria-label="关闭" title="关闭" onclick="osCloseModal()"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#i-close"></use></svg></button></div>${html}`; b.classList.remove('hidden');
  // 打开弹窗时把焦点交给第一个输入框；没有输入框时交给主操作按钮，而不是标题栏的关闭按钮
  const first = c.querySelector('input:not([type="hidden"]):not([type="checkbox"]):not([type="radio"]),select,textarea') || c.querySelector('.form-actions .primary,.form-actions .danger,.modal-foot .primary,.modal-foot .danger');
  if (!first) c.setAttribute('tabindex','-1');
  setTimeout(() => { try { (first || c).focus({preventScroll:true}); } catch (_) { (first || c).focus(); } }, 30);
}
function osCloseModal() {
  const b = $('#os-modal'); if (!b || b.classList.contains('hidden')) return;
  b.classList.add('hidden'); const c = $('#os-modal-card'); if (c) c.innerHTML='';
  const prev = OSK._modalPrev; OSK._modalPrev = null;
  if (prev && document.contains(prev)) { try { prev.focus(); } catch (_) {} }
}
window.osCloseModal = osCloseModal;

/* ---------- Launcher + global search ---------- */
function osOpenLauncher() { closeMenus(); closePanels(); const l = $('#os-launcher'); if (!l) return; if (l.classList.contains('hidden')) OSK._launcherPrev = document.activeElement; l.classList.remove('hidden'); const inp = $('#os-launcher-search'); if (inp) { inp.value = ''; setTimeout(() => inp.focus(), 30); } $('#os-launcher-clear')?.classList.add('hidden'); osRenderLauncher(); }
function osCloseLauncher() { const l = $('#os-launcher'); if (!l || l.classList.contains('hidden')) return; l.classList.add('hidden'); const prev = OSK._launcherPrev; OSK._launcherPrev = null; if (prev && document.contains(prev)) { try { prev.focus(); } catch (_) {} } }
window.osOpenLauncher = osOpenLauncher; window.osCloseLauncher = osCloseLauncher;
window.desktopToggleLauncher = open => open === false ? osCloseLauncher() : osOpenLauncher();
let _fileSearchSeq = 0;
function osRenderLauncher() {
  const body = $('#os-launcher-body'); if (!body) return;
  const q = ($('#os-launcher-search')?.value || '').trim(); const ql = q.toLowerCase();
  const apps = osAllowedApps();
  const matchApp = a => !q || [a.name, a.keywords, a.group].join(' ').toLowerCase().includes(ql);
  const matchedApps = apps.filter(matchApp);
  const actions = OS_ACTIONS.filter(a => osCan(a.caps) && (!q || (a.name + ' ' + a.id).toLowerCase().includes(ql)));
  let html = '';
  if (!q) {
    const recent = (OSK.settings.recent || []).map(id => osApp(id)).filter(a => a && osAllowed(a));
    if (recent.length) html += `<div class="os-launcher-section"><div class="os-launcher-title"><span>最近使用</span></div><div class="os-launcher-grid">${recent.slice(0,6).map(a => osLauncherTile(a)).join('')}</div></div>`;
    ['文件与存储','影音娱乐','备份与保护','应用与虚拟机','网络与远程','安全与监控','系统管理'].forEach(group => {
      const list = apps.filter(a => a.group === group);
      if (list.length) html += `<div class="os-launcher-section"><div class="os-launcher-title"><span>${esc(group)}</span><span>${list.length} 个应用</span></div><div class="os-launcher-grid">${list.map(a => osLauncherTile(a)).join('')}</div></div>`;
    });
  } else {
    html += `<div class="os-launcher-section" id="os-launcher-apps"><div class="os-launcher-title"><span>应用与操作</span><span>${matchedApps.length + actions.length} 项</span></div>`;
    if (matchedApps.length) html += `<div class="os-launcher-grid">${matchedApps.map(a => osLauncherTile(a)).join('')}</div>`;
    if (actions.length) html += actions.map(a => `<button class="os-search-result" onclick="osRunLauncherAction(${js(a.id)})">${osIcon(a.icon)}<span>${esc(a.name)}</span><span class="result-meta">操作</span></button>`).join('');
    if (!matchedApps.length && !actions.length) html += `<div class="os-launcher-empty">未找到匹配项，可清除筛选或搜索文件</div>`;
    html += '</div>';
    if (q.length >= 2 && osCan(['files.use'])) html += `<div class="os-launcher-section" id="os-launcher-files"><div class="os-launcher-title"><span>文件</span><span id="os-file-search-state">正在搜索…</span></div><div id="os-file-results"><div class="os-launcher-empty">正在搜索可访问的文件…</div></div></div>`;
  }
  body.innerHTML = html;
  if (q.length >= 2 && osCan(['files.use'])) osSearchFiles(q);
}
function osLauncherTile(a) {
  const pinned = OSK.pinned.includes(a.id);
  return `<div class="os-launcher-app" role="button" tabindex="0" onclick="osOpen(${js(a.id)})" onkeydown="if(event.key==='Enter'||event.key===' ')osOpen(${js(a.id)})" oncontextmenu="osLauncherMenu(event,${js(a.id)})" aria-label="打开 ${esc(a.name)}">${osTile(a)}<span class="name">${esc(a.name)}</span><button class="os-launcher-pin${pinned ? ' pinned' : ''}" title="${pinned ? '从 Dock 移除' : '固定到 Dock'}" aria-label="${pinned ? '从 Dock 移除' : '固定到 Dock'}" onclick="event.stopPropagation();osPinApp(${js(a.id)},${!pinned})">${osIcon('i-bookmark')}</button></div>`;
}
window.osLauncherMenu = (event, id) => {
  event.preventDefault(); event.stopPropagation();
  const app = osApp(id); if (!app) return;
  const pinned = OSK.pinned.includes(id);
  const catalog = osShortcutCatalog();
  const sc = catalog.find(s => s.key === id) || catalog.find(s => s.appId === id);
  const onDesktop = sc && (OSK.settings.shortcuts || []).includes(sc.key);
  const items = [
    {label:'打开', icon:app.icon, action:()=>osOpen(id)},
    {label:pinned ? '从 Dock 移除' : '固定到 Dock', icon:'i-bookmark', action:()=>osPinApp(id, !pinned)}
  ];
  if (sc) items.push({label:onDesktop ? '从桌面移除' : '添加到桌面', icon:onDesktop ? 'i-trash' : 'i-plus', action:()=>onDesktop ? osRemoveShortcut(sc.key) : osAddShortcut(sc.key)});
  osMenuAt(event, items);
};
window.osRunLauncherAction = id => { const a = OS_ACTIONS.find(x => x.id === id); if (!a || !osCan(a.caps)) return; osCloseLauncher(); a.run(); };
async function osSearchFiles(q) {
  const seq = ++_fileSearchSeq;
  const results = $('#os-file-results'), state = $('#os-file-search-state');
  if (!results) return;
  try {
    const ds = await api('/files/datasets'); const datasets = (ds.items || []).slice(0, 10);
    if (seq !== _fileSearchSeq) return;
    const found = [];
    const batches = await Promise.allSettled(datasets.map(d => api(`/files/search?dataset_id=${encodeURIComponent(d.id)}&q=${encodeURIComponent(q)}`).then(r => (r.items || []).map(it => ({...it, dataset_id:d.id, dataset_name:d.name})))));
    batches.forEach(r => { if (r.status === 'fulfilled') found.push(...r.value); });
    if (seq !== _fileSearchSeq) return;
    const limited = found.slice(0, 20);
    if (state) state.textContent = limited.length ? `${limited.length} 个结果` : '无匹配文件';
    results.innerHTML = limited.length ? limited.map(f => `<button class="os-search-result" onclick="osOpenFileResult(${js({dataset_id:f.dataset_id, path:f.path, name:f.name})})">${osIcon(f.kind === 'directory' ? 'i-folder' : 'i-file-text')}<div style="min-width:0"><div>${esc(f.name)}</div><div class="result-path">${esc(f.dataset_name)} / ${esc(f.path)}</div></div><span class="result-meta">${f.kind === 'directory' ? '文件夹' : fmtBytes(f.size)}</span></button>`).join('') : '<div class="os-launcher-empty">未找到匹配文件，可尝试其他关键词</div>';
  } catch (e) {
    if (seq !== _fileSearchSeq) return;
    if (state) state.textContent = '索引不可用';
    results.innerHTML = '<div class="os-launcher-empty">文件搜索暂不可用，可浏览文件管理器</div>';
  }
}
window.osOpenFileResult = f => {
  osCloseLauncher();
  osOpen('files', {message:{type:'linas-open-file', ...f}});
};

/* ---------- Panels ---------- */
function closePanels() { OSK.panel = null; const p = $('#os-panel'); if (p) { p.classList.add('hidden'); p.innerHTML = ''; } }
function osTogglePanel(kind) {
  closeMenus(); osCloseLauncher();
  const p = $('#os-panel'); if (!p) return;
  if (OSK.panel === kind) { closePanels(); return; }
  OSK.panel = kind; p.classList.remove('hidden');
  if (kind === 'control') { osRenderControl(); osLoadControlData(); }
  else if (kind === 'notify') { osRenderNotify(); osPollAlerts(true); }
  else if (kind === 'user') osRenderUserPanel();
}
window.osTogglePanel = osTogglePanel;
window.desktopTogglePanel = kind => kind ? osTogglePanel(kind) : closePanels();
window.osRenderControl = () => {
  const p = $('#os-panel'); if (!p || OSK.panel !== 'control') return;
  const d = OSK.controlData || {};
  const net = d.net;
  const upIfaces = net ? (net.interfaces || []).filter(i => i.carrier && i.name !== 'lo') : [];
  const version = d.update?.version || window._LINAS_SETUP?.version || '—';
  const wall = OS_WALLPAPERS.find(w => w.id === OSK.settings.wallpaper) || OS_WALLPAPERS[0];
  p.innerHTML = `<div class="os-panel-head"><h3>控制中心</h3><div class="os-panel-head-actions"><button class="os-btn sm tonal" onclick="osOpen('settings')">${osIcon('i-settings')}系统设置</button><button class="os-btn icon" aria-label="关闭" onclick="osTogglePanel()">${osIcon('i-close')}</button></div></div>
    <div class="os-panel-section"><div class="os-panel-label">外观模式</div>
      <div class="os-segmented" role="group" aria-label="主题">
        <button data-theme-choice="light" class="${OSK.settings.theme === 'light' ? 'active' : ''}" onclick="osSetTheme('light')">${osIcon('i-sun')}浅色</button>
        <button data-theme-choice="dark" class="${OSK.settings.theme === 'dark' ? 'active' : ''}" onclick="osSetTheme('dark')">${osIcon('i-moon')}深色</button>
        <button data-theme-choice="system" class="${OSK.settings.theme === 'system' ? 'active' : ''}" onclick="osSetTheme('system')">跟随系统</button>
      </div>
      <div class="os-panel-label" style="margin-top:12px">强调色</div>
      <div class="os-accent-row">${Object.entries(OS_ACCENTS).map(([key,a]) => `<button class="os-accent-swatch${OSK.settings.accent === key ? ' active' : ''}" data-accent-choice="${key}" style="--swatch:var(--accent-${key}-a);--swatch-soft:var(--accent-${key}-soft)" title="${a.name}" aria-label="强调色：${a.name}" onclick="osSetAccent('${key}')"><i></i><span>${a.name}</span></button>`).join('')}</div>
      <div class="os-panel-label" style="margin-top:12px">桌面壁纸 · ${esc(wall.name)}</div>
      <div class="os-wallpaper-grid">${OS_WALLPAPERS.map(w => `<button class="os-wallpaper-swatch${OSK.settings.wallpaper === w.id ? ' active' : ''}" data-wallpaper="${w.id}" style="background-image:url('${w.url}')" title="${esc(w.name)}" aria-label="壁纸：${esc(w.name)}" onclick="osSetWallpaper('${w.id}')">${OSK.settings.wallpaper === w.id ? `<i>${osIcon('i-check')}</i>` : ''}<span>${esc(w.name)}</span></button>`).join('')}</div>
    </div>
    <div class="os-panel-section"><div class="os-control-tiles">
      <button class="os-control-tile${OSK.settings.dnd ? ' active' : ''}" onclick="osSetDnd(${!OSK.settings.dnd})"><span class="tile-icon">${osIcon('i-bell-off')}</span><span><b>勿扰模式</b><span>${OSK.settings.dnd ? '已开启 · 普通通知静音' : '关闭'}</span></span></button>
      <button class="os-control-tile${OSK.settings.widgets ? ' active' : ''}" onclick="osSetWidgets(${!OSK.settings.widgets})"><span class="tile-icon">${osIcon('i-layout')}</span><span><b>桌面小组件</b><span>${OSK.settings.widgets ? '显示中' : '已隐藏'}</span></span></button>
      <button class="os-control-tile" onclick="osOpenSettingsPane('desktop')"><span class="tile-icon">${osIcon('i-grid')}</span><span><b>桌面快捷方式</b><span>${osActiveShortcuts().length} 个项目</span></span></button>
      <button class="os-control-tile" onclick="osOpenSettingsPane('appearance')"><span class="tile-icon">${osIcon('i-palette')}</span><span><b>玻璃与外观</b><span>${OSK.settings.glass === 'clear' ? '清透' : OSK.settings.glass === 'dense' ? '浓郁' : '液态玻璃'} · 更多</span></span></button>
    </div></div>
    <div class="os-panel-section"><div class="os-panel-label">网络</div>
      <div class="os-widget-row"><span>${net ? esc(net.hostname || 'LINAS') : '管理连接'}</span><b>${net ? `${upIfaces.length} 个接口在线` : '正常'}</b></div>
      <div class="os-widget-sub">${net ? esc((net.interfaces || []).filter(i => i.carrier && i.name !== 'lo').flatMap(i => (i.addresses || []).map(a => `${a.family} ${a.address}`)).slice(0, 3).join(' · ') || '未获取到地址') : esc(location.host)}</div>
      ${osCan(['network.manage']) ? `<div class="os-power-grid" style="margin-top:10px"><button class="os-btn" onclick="osTogglePanel();osOpen('network')">网络设置</button><button class="os-btn" onclick="osTogglePanel();osOpen('network',{message:{type:'linas-network-tab',index:1}})">防火墙</button></div>` : ''}
    </div>
    <div class="os-panel-section"><div class="os-panel-label">系统更新</div>
      <div class="os-widget-row"><span>当前版本 ${esc(version)}</span><b>${d.update?.update_channel?.configured ? '通道已配置' : '离线更新模式'}</b></div>
      <div class="os-widget-sub">${esc(d.update ? (d.update.update_channel?.note || (d.update.update_channel?.configured ? '签名更新通道已配置' : '未配置签名更新通道')) : '正检查更新状态…')}</div>
      <div class="os-power-grid" style="margin-top:10px"><button class="os-btn" onclick="osTogglePanel();osOpen('ops')">更新与维护</button><button class="os-btn" onclick="osTogglePanel();osOpen('logs')">系统运维</button></div>
    </div>
    <div class="os-panel-section"><div class="os-panel-label">会话与电源</div>
      <div class="os-control-tiles">
        <button class="os-control-tile" onclick="osLock()"><span class="tile-icon">${osIcon('i-lock')}</span><span><b>锁定屏幕</b><span>重新验证密码</span></span></button>
        <button class="os-control-tile" onclick="osSwitchAccount()"><span class="tile-icon">${osIcon('i-users')}</span><span><b>切换账户</b><span>回到登录页</span></span></button>
      </div>
      ${(osCan(['system.manage']) && osIsOwner()) ? `<div class="os-power-grid" style="margin-top:8px">
        <button class="os-btn" onclick="osPower('reboot')">${osIcon('i-refresh')}重启</button>
        <button class="os-btn danger" onclick="osPower('poweroff')">${osIcon('i-power')}关机</button>
      </div>` : '<div class="os-widget-sub" style="margin-top:8px">仅所有者可以执行电源操作。</div>'}
      <div class="os-power-grid" style="margin-top:8px"><button class="os-btn" onclick="osTogglePanel();openEmergencyPanel()">${osIcon('i-shield')}本地应急面板</button></div>
    </div>`;
};
async function osLoadControlData() {
  const d = {};
  if (osCan(['network.manage'])) { try { d.net = await api('/network/overview'); } catch (_) { /* panel keeps host summary */ } }
  try { d.update = await api('/updates/status'); } catch (_) { /* panel keeps other controls */ }
  OSK.controlData = d; osRenderControl();
}
window.osRenderNotify = () => {
  const p = $('#os-panel'); if (!p || OSK.panel !== 'notify') return;
  const tab = OSK.notifyTab || 'messages';
  const filter = OSK.msgFilter || (OSK.msgFilter = { unread: false, severity: '' });
  const msgs = OSK.msgs || [];
  const msgUnread = OSK.msgUnread || 0;
  const seen = new Set(OSK.seenAlerts || []);
  const active = OSK.alerts || [];
  const alertUnread = active.filter(a => !seen.has(a.id)).length;
  const head = `<div class="os-panel-head"><h3>通知中心${msgUnread + alertUnread ? ` · ${msgUnread + alertUnread} 条未读` : ''}</h3><div class="row-actions">${tab === 'messages' ? `<button class="os-btn" onclick="osMarkAllMsgsRead()">全部已读</button>` : `<button class="os-btn" onclick="osMarkAllAlertsRead()">全部已读</button>`}<button class="os-btn icon" aria-label="关闭" onclick="osTogglePanel()">${osIcon('i-close')}</button></div></div>`;
  const tabs = `<div style="display:flex;gap:6px;padding:8px 14px 0"><button class="os-btn${tab === 'messages' ? ' primary' : ''}" onclick="osNotifyTab('messages')">站内通知${msgUnread ? ` (${msgUnread})` : ''}</button><button class="os-btn${tab === 'alerts' ? ' primary' : ''}" onclick="osNotifyTab('alerts')">活动告警${active.length ? ` (${active.length})` : ''}</button></div>`;
  if (tab === 'alerts') {
    const groups = {};
    active.slice(0, 30).forEach(a => { const day = fmtDate(a.last_seen_at || a.created_at || '').slice(0, 10) || '较早'; (groups[day] = groups[day] || []).push(a); });
    let list = '';
    Object.keys(groups).sort().reverse().forEach(day => {
      list += `<div class="os-notif-date">${esc(day)}</div>` + groups[day].map(a => {
        const sev = a.severity === 'critical' ? 'critical' : a.severity === 'warning' ? 'warn' : '';
        const icon = a.severity === 'critical' ? 'i-alert-triangle' : a.severity === 'warning' ? 'i-alert-circle' : 'i-info';
        return `<div class="os-notif-item"><span class="os-notif-icon ${sev}">${osIcon(icon)}</span><div class="os-notif-body"><b>${esc(a.summary || '系统告警')}</b><p>${esc(a.resource_type || '')}${a.resource_id ? ' / ' + esc(a.resource_id) : ''} · ${esc(String(a.state || ''))} · 发生 ${a.occurrence_count || 1} 次 · ${fmtDate(a.last_seen_at || a.created_at)}</p><div class="os-notif-actions"><button class="os-btn" onclick="osOpenAlert('${esc(a.id)}')">查看对象</button>${a.state === 'active' ? `<button class="os-btn" onclick="osAckAlert('${esc(a.id)}')">确认</button>` : ''}${a.state !== 'resolved' ? `<button class="os-btn" onclick="osResolveAlert('${esc(a.id)}')">解决</button>` : ''}</div></div></div>`;
      }).join('');
    });
    p.innerHTML = head + tabs + (list || '<div class="os-empty">没有新的活动告警</div>');
    return;
  }
  const filters = `<div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;padding:8px 14px 0">
    <button class="os-btn${!filter.unread && !filter.severity ? ' primary' : ''}" onclick="osNotifySetFilter(false,'')">全部</button>
    <button class="os-btn${filter.unread ? ' primary' : ''}" onclick="osNotifySetFilter(true,'')">未读</button>
    <select aria-label="按级别筛选" onchange="osNotifySetFilter(${filter.unread ? 'true' : 'false'},this.value)" style="height:28px;border-radius:8px;padding:0 8px">
      <option value=""${!filter.severity ? ' selected' : ''}>全部级别</option>
      <option value="critical"${filter.severity === 'critical' ? ' selected' : ''}>严重</option>
      <option value="warning"${filter.severity === 'warning' ? ' selected' : ''}>警告</option>
      <option value="info"${filter.severity === 'info' ? ' selected' : ''}>信息</option>
    </select></div>`;
  const groups = {};
  msgs.forEach((m, i) => { const day = fmtDate(m.created_at || '').slice(0, 10) || '较早'; (groups[day] = groups[day] || []).push([m, i]); });
  let list = '';
  Object.keys(groups).sort().reverse().forEach(day => {
    list += `<div class="os-notif-date">${esc(day)}</div>` + groups[day].map(([m, i]) => {
      const sevCls = m.severity === 'critical' ? 'critical' : m.severity === 'warning' ? 'warn' : '';
      const icon = m.severity === 'critical' ? 'i-alert-triangle' : m.severity === 'warning' ? 'i-alert-circle' : 'i-info';
      const unread = m.state === 'unread';
      return `<div class="os-notif-item" style="cursor:pointer;${unread ? '' : 'opacity:.72'}" role="button" tabindex="0" onclick="osOpenMsgByIndex(${i})" onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();osOpenMsgByIndex(${i});}"><span class="os-notif-icon ${sevCls}">${osIcon(icon)}</span><div class="os-notif-body"><b>${unread ? '<span aria-label="未读" style="display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--danger);margin-right:6px"></span>' : ''}${esc(m.title || '通知')}</b><p>${esc(m.body || '')}</p><p>${m.severity === 'critical' ? '严重' : m.severity === 'warning' ? '警告' : '信息'} · ${esc(m.category || '')}${m.muted_by_maintenance ? ' · 维护窗口内已静音' : ''} · ${fmtDate(m.created_at)}</p><div class="os-notif-actions">${unread ? `<button class="os-btn" onclick="event.stopPropagation();osMarkMsgRead('${esc(m.id)}')">标为已读</button>` : ''}<button class="os-btn" onclick="event.stopPropagation();osOpenMsgByIndex(${i})">查看资源</button></div></div></div>`;
    }).join('');
  });
  p.innerHTML = head + tabs + filters + (list || '<div class="os-empty">没有符合条件的站内通知</div>');
};
window.osNotifyTab = t => { OSK.notifyTab = t === 'alerts' ? 'alerts' : 'messages'; osRenderNotify(); if (OSK.notifyTab === 'messages') osRefreshMessages(true); };
window.osNotifySetFilter = (unread, severity) => { OSK.msgFilter = { unread: !!unread, severity: severity || '' }; osRefreshMessages(true); };
window.osRefreshMessages = async (render) => {
  if (!ME) return;
  const f = OSK.msgFilter || { unread: false, severity: '' };
  const q = new URLSearchParams({ limit: '100' });
  if (f.unread) q.set('unread', '1');
  if (f.severity) q.set('severity', f.severity);
  try {
    const r = await api('/notifications/messages?' + q.toString());
    OSK.msgs = r.items || []; OSK.msgUnread = r.unread_count || 0;
    osUpdateNotifyBadge();
    if (render || OSK.panel === 'notify') osRenderNotify();
  } catch (_) { /* keep last state */ }
};
function osUpdateNotifyBadge() {
  const seen = new Set(OSK.seenAlerts || []);
  const alertUnread = osCan(['monitor.read']) ? (OSK.alerts || []).filter(a => !seen.has(a.id)).length : 0;
  const unread = (OSK.msgUnread || 0) + alertUnread;
  const badge = $('#os-alert-badge'); if (badge) { badge.textContent = String(unread); badge.classList.toggle('hidden', unread === 0); }
  const btn = $('#os-alert-btn'); if (btn) btn.title = unread ? `${unread} 条未读通知` : '通知中心';
}
window.osPollAlerts = async (forceRender) => {
  await window.osRefreshMessages(forceRender);
  if (osCan(['monitor.read'])) {
    try { const r = await api('/alerts?state=active'); OSK.alerts = r.items || []; } catch (_) { /* health indicator handles offline state */ }
  }
  osUpdateNotifyBadge();
  if (forceRender || OSK.panel === 'notify') osRenderNotify();
};
window.desktopPollNotifications = () => osPollAlerts(true);
window.osMarkAllMsgsRead = async () => {
  try { await api('/notifications/messages/read-all', { method: 'POST', body: {} }); osToast('全部站内通知已标为已读', 'ok'); await osRefreshMessages(true); osUpdateNotifyBadge(); } catch (e) { osToast(e.message || '操作失败', 'err'); }
};
window.osMarkMsgRead = async id => {
  try { await api('/notifications/messages/' + encodeURIComponent(id) + '/read', { method: 'POST', body: {} }); await osRefreshMessages(true); osUpdateNotifyBadge(); } catch (e) { osToast(e.message || '操作失败', 'err'); }
};
window.osOpenMsgByIndex = async i => {
  const m = (OSK.msgs || [])[i]; if (!m) return;
  try { if (m.state === 'unread') await api('/notifications/messages/' + encodeURIComponent(m.id) + '/read', { method: 'POST', body: {} }); } catch (_) { /* jump still allowed */ }
  const map = { dataset: 'storage', share: 'storage', shares: 'shares', backup_run: 'backup', backup: 'backup', config_restore_job: 'backup', replication_job: 'replication', update: 'ops', archive_job: 'ops', gpu: 'ops', notification: 'ops', maintenance_window: 'ops', security_event: 'security', user: 'users', alert: 'alerts' };
  const app = map[m.resource_type] || '';
  await osRefreshMessages(false);
  if (app && osAllowed(osApp(app))) {
    if (app === 'alerts' && m.resource_id) { osOpenAlert(m.resource_id); }
    else { osTogglePanel(); osOpen(app, { message: { type: 'linas-open-resource', resource_type: m.resource_type, resource_id: m.resource_id } }); }
  } else if (!app || !osAllowed(osApp(app))) { osToast('已标记为已读（当前账户无权打开关联页面）', 'ok'); }
};
window.osMarkAllAlertsRead = () => { OSK.seenAlerts = (OSK.alerts || []).map(a => a.id).slice(0, 200); try { localStorage.setItem('linas.os.seen.' + (ME?.user?.id || 'local'), JSON.stringify(OSK.seenAlerts)); } catch (_) {} osRenderNotify(); osUpdateNotifyBadge(); };
window.osOpenAlert = id => { osTogglePanel(); osOpen('alerts', {message:{type:'linas-open-alert', id}}); };
window.osAckAlert = async id => { try { await api('/alerts/' + encodeURIComponent(id) + '/ack', {method:'POST'}); osToast('告警已确认', 'ok'); await osPollAlerts(true); osLoadWidgets(); } catch (e) { osToast(e.message, 'err'); } };
window.osResolveAlert = async id => { try { await api('/alerts/' + encodeURIComponent(id) + '/resolve', {method:'POST'}); osToast('告警已解决', 'ok'); await osPollAlerts(true); osLoadWidgets(); } catch (e) { osToast(e.message, 'err'); } };
window.osRenderUserPanel = () => {
  const p = $('#os-panel'); if (!p || OSK.panel !== 'user') return;
  p.innerHTML = `<div class="os-panel-head"><h3>账户</h3><button class="os-btn icon" aria-label="关闭" onclick="osTogglePanel()">${osIcon('i-close')}</button></div>
    <div class="os-session-row"><div class="os-avatar">${esc(osInitials())}</div><div><div class="os-account-name">${esc(ME?.user?.display_name || ME?.user?.username || '')}</div><div class="os-account-role">${esc(ME?.user?.username || '')} · ${esc(osRoleText())}</div></div></div>
    <div class="os-panel-section"><div class="os-power-grid">
      <button class="os-btn" onclick="osTogglePanel();osOpen('account')">${osIcon('i-user')}个人账户</button>
      <button class="os-btn" onclick="osTogglePanel();osShowChangePassword()">${osIcon('i-key')}修改密码</button>
      <button class="os-btn" onclick="osTogglePanel();osOpen('help')">${osIcon('i-help-circle')}帮助</button>
      <button class="os-btn" onclick="osLock()">${osIcon('i-lock')}锁定屏幕</button>
      <button class="os-btn" onclick="osTogglePanel();osOpen('settings')">${osIcon('i-settings')}系统设置</button>
    </div></div>
    <div class="os-panel-section"><button class="os-btn" style="width:100%" onclick="osSwitchAccount()">${osIcon('i-users')}切换账户</button><button class="os-btn danger" style="width:100%;margin-top:8px" onclick="osLogout()">${osIcon('i-log-out')}退出登录</button></div>
    <div class="os-panel-section"><div class="os-panel-label">关于 LINAS</div><div class="os-widget-sub">桌面操作系统体验 · 版本 ${esc(window._LINAS_SETUP?.version || '0.1.0')}<br>${esc(window._LINAS_SETUP?.hostname || location.hostname)} · ${esc(location.origin)}</div></div>`;
};

/* ---------- System Settings native app ---------- */
function osOpenSettingsPane(pane) {
  if (pane) OSK.settingsPane = pane;
  closePanels(); osOpen('settings'); window.osRefreshNative?.('settings'); osLoadSettingsAux();
}
window.osOpenSettingsPane = osOpenSettingsPane;
async function osLoadSettingsAux(force=false) {
  if (OSK._settingsAuxLoading && !force) return;
  if (!force && OSK.settingsAux?.loadedAt && Date.now() - OSK.settingsAux.loadedAt < 15000) return;
  OSK._settingsAuxLoading = true;
  const aux = {...(OSK.settingsAux || {})};
  const jobs = [];
  if (osCan(['network.manage'])) jobs.push(api('/network/overview').then(r => { aux.net = r; aux.netError = null; }).catch(e => { aux.netError = e.message; }));
  jobs.push(api('/updates/status').then(r => { aux.update = r; aux.updateError = null; }).catch(e => { aux.updateError = e.message; }));
  if (osCan(['storage.manage','storage.operate'])) jobs.push(api('/storage/overview').then(r => { aux.storage = r; aux.storageError = null; }).catch(e => { aux.storageError = e.message; }));
  if (osCan(['shares.manage'])) {
    jobs.push(api('/shares').then(r => { aux.shares = r.items || []; aux.sharesError = null; }).catch(e => { aux.sharesError = e.message; }));
    jobs.push(api('/shares/protocol/status').then(r => { aux.protocols = r.services || []; aux.protocolsError = null; }).catch(e => { aux.protocolsError = e.message; }));
  }
  if (osCan(['system.manage'])) {
    jobs.push(api('/users?page_size=200&sort=username:asc').then(r => { aux.users = r.items || []; aux.usersTotal = r.total ?? aux.users.length; aux.usersError = null; }).catch(e => { aux.usersError = e.message; }));
    jobs.push(api('/groups?page_size=200&sort=name:asc').then(r => { aux.groups = r.items || []; aux.groupsError = null; }).catch(e => { aux.groupsError = e.message; }));
  }
  if (osCan(['backup.manage'])) {
    jobs.push(api('/backup/jobs').then(r => { aux.backupJobs = r.items || []; aux.backupJobsError = null; }).catch(e => { aux.backupJobsError = e.message; }));
    jobs.push(api('/backup/targets').then(r => { aux.backupTargets = r.items || []; aux.backupTargetsError = null; }).catch(e => { aux.backupTargetsError = e.message; }));
  }
  jobs.push(api('/backup/compliance').then(r => { aux.compliance = r; }).catch(e => { aux.complianceError = e.message; }));
  jobs.push(api('/client-sync').then(r => { aux.clientSync = r; }).catch(e => { aux.clientSyncError = e.message; }));
  jobs.push(api('/ai/vectors').then(r => { aux.aiVectors = r; }).catch(e => { aux.aiVectorsError = e.message; }));
  jobs.push(api('/ai/ocr').then(r => { aux.aiOcr = r; }).catch(e => { aux.aiOcrError = e.message; }));
  jobs.push(api('/k8s/status').then(r => { aux.k8s = r; }).catch(e => { aux.k8sError = e.message; }));
  jobs.push(api('/network/bandwidth').then(r => { aux.bandwidth = r; }).catch(e => { aux.bandwidthError = e.message; }));
  jobs.push(api('/remote-access').then(r => { aux.remoteAccess = r; }).catch(e => { aux.remoteAccessError = e.message; }));
  if (osCan(['security.manage'])) jobs.push(api('/sso/providers').then(r => { aux.sso = r; }).catch(e => { aux.ssoError = e.message; }));
  await Promise.all(jobs);
  aux.loadedAt = Date.now(); OSK.settingsAux = aux; OSK._settingsAuxLoading = false;
  if (OSK.windows.some(w => w.id === 'settings')) window.osRefreshNative?.('settings');
}
window.osFilterSettingsNav = value => {
  OSK.settingsQuery = value || '';
  const q = OSK.settingsQuery.trim().toLowerCase(); let visible = 0;
  document.querySelectorAll('.os-settings-nav-btn').forEach(btn => {
    const hit = !q || (btn.dataset.kw || '').includes(q);
    btn.classList.toggle('hidden', !hit); if (hit) visible++;
  });
  document.querySelector('#os-settings-noresult')?.classList.toggle('hidden', visible > 0 || !q);
};
window.osSetSettingsPane = id => {
  if (id === 'dock') id = 'desktop';
  if (!OS_SETTINGS_PANES.some(p => p.id === id)) return;
  OSK.settingsPane = id; window.osRefreshNative?.('settings');
  if (['storage','users','backup','network','system','about'].includes(id)) osLoadSettingsAux();
  const main = document.querySelector('.os-settings-main');
  if (main) main.classList.add('pane-in');
};
function osSettingsSwitch(on, label, onclick) {
  return `<button class="os-switch${on ? ' on' : ''}" role="switch" aria-checked="${!!on}" aria-label="${esc(label)}" onclick="${onclick}"><span></span></button>`;
}
function osRenderSettings() {
  const activeId = OS_SETTINGS_PANES.some(p => p.id === OSK.settingsPane) ? OSK.settingsPane : 'appearance';
  const active = OS_SETTINGS_PANES.find(p => p.id === activeId);
  const version = window._LINAS_SETUP?.version || OSK.settingsAux?.update?.version || '0.1.0';
  const hostName = window._LINAS_SETUP?.hostname || location.hostname;
  const nav = OS_SETTINGS_PANES.map(p => `<button class="os-settings-nav-btn${p.id === activeId ? ' active' : ''}" data-pane="${p.id}" data-kw="${esc((p.name + ' ' + p.desc + ' ' + p.kw).toLowerCase())}" onclick="osSetSettingsPane('${p.id}')">${osIcon(p.icon)}<span><b>${esc(p.name)}</b></span>${osIcon('i-chevron-right')}</button>`).join('');
  return `<div class="os-settings">
    <aside class="os-settings-side" aria-label="设置分类">
      <div class="os-settings-account"><div class="os-avatar">${esc(osInitials())}</div><div><b>${esc(ME?.user?.display_name || ME?.user?.username || '')}</b><span>${esc(ME?.user?.username || '')} · ${esc(osRoleText())}</span></div></div>
      <div class="os-settings-search">${osIcon('i-search')}<input id="os-settings-search" placeholder="搜索设置" value="${esc(OSK.settingsQuery)}" autocomplete="off" oninput="osFilterSettingsNav(this.value)" aria-label="搜索设置"></div>
      <nav class="os-settings-nav">${nav}</nav>
      <div class="os-settings-noresult hidden" id="os-settings-noresult">没有匹配的设置项</div>
      <div class="os-settings-side-foot">${osIcon('i-layers')}<span><b>LINAS 桌面</b><small>v${esc(version)} · ${esc(hostName)}</small></span></div>
    </aside>
    <section class="os-settings-main" data-pane="${activeId}" aria-label="${esc(active.name)}">${osSettingsPaneHtml(activeId)}</section>
  </div>`;
}
function osSettingsPaneHtml(id) {
  if (id === 'desktop' || id === 'dock') return osSettingsDesktopPane();
  if (id === 'storage') return osSettingsStoragePane();
  if (id === 'users') return osSettingsUsersPane();
  if (id === 'backup') return osSettingsBackupPane();
  if (id === 'sync' || id === 'ai' || id === 'k8s' || id === 'connectivity') return osSettingsEnterprisePane(id);
  if (id === 'network') return osSettingsNetworkPane();
  if (id === 'system') return osSettingsSystemPane();
  if (id === 'about') return osSettingsAboutPane();
  return osSettingsAppearancePane();
}

function osSettingsEnterprisePane(id) {
  const aux = OSK.settingsAux || {};
  const openBtn = (k,label) => `<button class="os-btn primary" onclick="osOpen('${k}')">${osIcon('i-chevron-right')}${label}</button>`;
  const stat = (label,value,hint='') => `<div class="card stat"><div class="label">${label}</div><div class="value" style="font-size:18px">${value}</div>${hint?`<div class="hint">${hint}</div>`:''}</div>`;
  if (id === 'sync') {
    const c = aux.compliance, cs = aux.clientSync, sso = aux.sso;
    const checks = c ? `<div class="os-kv"><div class="k">3-2-1 合规</div><div>${c.passed}/${c.total} 项通过（${esc(c.score)}%）</div><div class="k">成功备份目标</div><div>${esc((c.successful_targets||[]).join('、')||'暂无')}</div><div class="k">云同步 / 复制任务</div><div>${esc(c.cloud_sync_jobs)} / ${esc(c.replication_jobs)}</div><div class="k">WORM 不可变快照</div><div>${esc(c.immutable_snapshots)} / ${esc(c.total_snapshots)}</div></div>` : `<div class="os-empty">${esc(aux.complianceError||'正在读取 3-2-1 合规状态…')}</div>`;
    return `<div class="os-settings-head"><div><h2>同步与远程</h2><p>客户端同步、云同步、手机相册与整机备份、SSO 单点登录。</p></div>${openBtn('sync','打开管理台')}</div><div class="os-settings-scroll"><section class="os-set-card"><div class="os-set-card-head"><div><h3>3-2-1 数据保护</h3><p>副本数量、介质、异地与不可变保护检查。</p></div></div>${checks}</section><div class="os-set-grid"><section class="os-set-card"><h3>客户端同步</h3><p>${cs ? `${(cs.folders||[]).length} 个同步文件夹 · ${(cs.devices||[]).filter(d=>!d.revoked_at).length} 台在线配对设备` : esc(aux.clientSyncError||'正在读取…')}</p></section><section class="os-set-card"><h3>云同步与云远程</h3><p>支持 S3、WebDAV、SFTP、FTP/FTPS 与 rclone 自定义远程。</p></section><section class="os-set-card"><h3>手机相册与整机备份</h3><p>照片/视频直接上传到数据集 MobileBackup；PC 可生成 Linux、macOS、Windows 的 restic 备份脚本。</p></section><section class="os-set-card"><h3>SSO 单点登录</h3><p>${sso ? `${(sso.items||[]).length} 个 OIDC 身份提供方` : esc(aux.ssoError||'需要安全管理员权限查看')}</p></section></div></div>`;
  }
  if (id === 'ai') {
    const v = aux.aiVectors, o = aux.aiOcr;
    return `<div class="os-settings-head"><div><h2>AI 与 OCR</h2><p>本机 OCR、本地向量检索与只读数据助手，全部离线运行。</p></div>${openBtn('ai','打开 AI 与 OCR')}</div><div class="os-settings-scroll"><div class="os-set-grid">${stat('OCR 识别结果', o ? esc((o.items||[]).length) : '—', o ? '本机 tesseract' : esc(aux.aiOcrError||'读取中'))}${stat('向量总数', v ? esc(v.total) : '—', v ? `维度 ${esc(v.dimension)} · ${esc(v.model)}` : esc(aux.aiVectorsError||'读取中'))}${stat('媒体索引', v ? esc((v.by_type||{}).media||0) : '—')}${stat('文件 OCR 索引', v ? esc((v.by_type||{}).file||0) : '—')}</div><section class="os-set-card"><h3>能做什么</h3><p>对媒体库照片或数据集图片执行中文/英文 OCR；把照片元数据、标签、人物与 OCR 文本重建为本地向量索引并按语义检索；向只读助手询问存储容量、告警、备份、用户、共享与负载状态。</p></section></div>`;
  }
  if (id === 'k8s') {
    const k = aux.k8s;
    return `<div class="os-settings-head"><div><h2>Kubernetes</h2><p>k3s 集群状态、节点与工作负载。</p></div>${openBtn('k8s','打开 Kubernetes')}</div><div class="os-settings-scroll"><section class="os-set-card">${k ? (k.available ? `<div class="os-kv"><div class="k">服务</div><div>${stateTag(k.service)}</div><div class="k">节点</div><div>${(k.nodes||[]).length}</div><div class="k">Namespace</div><div>${(k.namespaces||[]).length}</div><div class="k">Deployments</div><div>${(k.deployments||[]).length}</div></div>` : `<p>${esc(k.message||'k3s 服务未运行')}</p>`) : `<div class="os-empty">${esc(aux.k8sError||'正在读取集群状态…')}</div>`}</section></div>`;
  }
  const b = aux.bandwidth, r = aux.remoteAccess;
  const limited = b ? (b.interfaces||[]).filter(x=>x.applied).length : 0;
  return `<div class="os-settings-head"><div><h2>带宽与远程</h2><p>接口限速与内网穿透 / SSH 反向中继。</p></div><button class="os-btn primary" onclick="osOpen('bandwidth')">${osIcon('i-activity')}带宽管理</button></div><div class="os-settings-scroll"><div class="os-set-grid">${stat('已限速接口', b ? esc(limited) : '—', b ? `共 ${(b.interfaces||[]).length} 个接口` : esc(aux.bandwidthError||'读取中'))}${stat('SSH 反向中继', r ? stateTag(r.service) : '—', r && r.config?.enabled ? esc(r.config.relay_host) : '未启用')}${stat('直连端口转发', r ? (r.direct?.upnp?tag('已配置','ok'):tag('未配置','warn')) : '—', r ? `${r.port_forwards} 条` : '')}${stat('DDNS', r ? (r.direct?.ddns?tag('已配置','ok'):tag('未配置','warn')) : '—', r ? `${r.ddns_records} 条` : '')}</div><section class="os-set-card"><div class="os-set-card-head"><div><h3>远程访问</h3><p>优先 UPnP 端口映射 + DDNS 直连；NAT 受限时通过公网服务器建立 SSH 反向隧道中继。</p></div><button class="os-btn" onclick="osOpen('remote')">${osIcon('i-key')}配置远程访问</button></div></section></div>`;
}
function osSettingsAppearancePane() {
  const wall = OS_WALLPAPERS.find(w => w.id === OSK.settings.wallpaper) || OS_WALLPAPERS[0];
  const themes = [
    {id:'light', name:'浅色', desc:'日间玻璃'},
    {id:'dark', name:'深色', desc:'夜间玻璃'},
    {id:'system', name:'跟随系统', desc:'随设备切换'}
  ];
  const glass = [
    {id:'liquid', name:'液态玻璃', desc:'柔和折射与高光边缘'},
    {id:'clear', name:'清透', desc:'更薄、更通透'},
    {id:'dense', name:'浓郁', desc:'更高不透明度'}
  ];
  return `<div class="os-settings-head"><div><h2>外观与个性化</h2><p>主题、强调色、壁纸与玻璃材质。</p></div><span class="os-settings-badge">${osIcon('i-sparkles')}实时预览</span></div>
    <div class="os-settings-scroll">
      <section class="os-set-card"><div class="os-set-card-head"><div><h3>外观模式</h3><p>浅色、深色或跟随系统。</p></div></div>
        <div class="os-theme-cards">${themes.map(t => `<button class="os-theme-card${OSK.settings.theme === t.id ? ' active' : ''}" data-theme-choice="${t.id}" onclick="osSetTheme('${t.id}')"><span class="os-theme-mock mock-${t.id}"><i></i><i></i><i></i></span><b>${t.name}</b><small>${t.desc}</small></button>`).join('')}</div>
      </section>
      <div class="os-set-grid">
        <section class="os-set-card"><div class="os-set-card-head"><div><h3>强调色</h3><p>界面强调与选中状态。</p></div></div>
          <div class="os-accent-row os-accent-row--settings">${Object.entries(OS_ACCENTS).map(([key,a]) => `<button class="os-accent-swatch${OSK.settings.accent === key ? ' active' : ''}" data-accent-choice="${key}" style="--swatch:var(--accent-${key}-a);--swatch-soft:var(--accent-${key}-soft)" title="${a.name}" aria-label="强调色：${a.name}" onclick="osSetAccent('${key}')"><i></i><span>${a.name}</span></button>`).join('')}</div>
        </section>
        <section class="os-set-card"><div class="os-set-card-head"><div><h3>表面材质</h3><p>液态玻璃的透光、折射与高光层次。</p></div></div>
          <div class="os-glass-row">${glass.map(g => `<button class="os-glass-card${OSK.settings.glass === g.id ? ' active' : ''}" data-glass-choice="${g.id}" onclick="osSetGlass('${g.id}')"><span class="os-glass-chip chip-${g.id}"></span><b>${g.name}</b><small>${g.desc}</small></button>`).join('')}</div>
        </section>
      </div>
      <section class="os-set-card"><div class="os-set-card-head"><div><h3>桌面壁纸</h3><p>当前：${esc(wall.name)}</p></div></div>
        <div class="os-settings-wallpapers">${OS_WALLPAPERS.map(w => `<button class="os-settings-wall${OSK.settings.wallpaper === w.id ? ' active' : ''}" data-wallpaper="${w.id}" onclick="osSetWallpaper('${w.id}')"><span style="background-image:url('${w.url}')"></span><b>${esc(w.name)}</b>${OSK.settings.wallpaper === w.id ? `<i>${osIcon('i-check')}</i>` : ''}</button>`).join('')}</div>
      </section>
      <section class="os-settings-preview" aria-label="桌面外观实时预览"><div class="os-preview-meta"><b>实时预览</b><span>${esc(wall.name)} · ${OS_ACCENTS[OSK.settings.accent]?.name || '青瓷'} · ${glass.find(g => g.id === OSK.settings.glass)?.name || '液态玻璃'}</span></div><div class="os-preview-stage" style="background-image:var(--preview-overlay),url('${wall.url}')"><div class="os-preview-bar"><i></i><i></i><i></i><span></span></div><div class="os-preview-window"><span class="pv-controls"><i></i><i></i><i></i></span><span class="pv-side"><i></i><i></i><i></i></span><span class="pv-body"><i></i><i></i><i></i></span></div><div class="os-preview-dock"><i></i><i></i><i></i><i></i></div></div></section>
    </div>`;
}
function osSettingsDesktopPane() {
  const shortcuts = osActiveShortcuts();
  const pinned = OSK.pinned.map(id => osApp(id)).filter(Boolean);
  return `<div class="os-settings-head"><div><h2>桌面与 Dock</h2><p>桌面快捷方式、小组件与程序坞。</p></div><button class="os-btn primary" onclick="osOpenShortcutPicker()">${osIcon('i-plus')}添加</button></div>
    <div class="os-settings-scroll">
      <section class="os-set-card"><div class="os-set-card-head"><div><h3>桌面快捷方式</h3><p>共 ${shortcuts.length} 项</p></div><button class="os-btn sm" onclick="osResetShortcuts()">恢复默认</button></div>
        <div class="os-shortcut-list">${shortcuts.length ? shortcuts.map(sc => `<div class="os-shortcut-row">${osTile(sc,{icon:sc.icon,kind:sc.kind,tile:sc.tile,})}<div><b>${esc(sc.name)}</b><span>${esc(sc.special ? '系统入口' : (osApp(sc.appId)?.group || '应用'))}</span></div><button class="os-btn icon sm" title="移除" aria-label="移除 ${esc(sc.name)}" onclick="osRemoveShortcut(${js(sc.key)})">${osIcon('i-trash')}</button></div>`).join('') : '<div class="os-empty">桌面还没有快捷方式</div>'}</div>
      </section>
      <div class="os-set-grid">
        <section class="os-set-card"><h3>桌面</h3>
          <div class="os-set-row"><div><b>桌面小组件</b><p>存储、健康、网络与备份四类组件</p></div>${osSettingsSwitch(OSK.settings.widgets, '桌面小组件', `osSetWidgets(${!OSK.settings.widgets})`)}</div>
          <div class="os-set-row"><div><b>图标大小</b><p>桌面图标与标签尺寸</p></div><div class="os-segmented os-segmented--compact">${[['sm','小'],['md','中'],['lg','大']].map(([v,l]) => `<button class="${OSK.settings.iconSize === v ? 'active' : ''}" onclick="osSetIconSize('${v}')">${l}</button>`).join('')}</div></div>
          <div class="os-set-row"><div><b>重置布局</b><p>关闭全部窗口并恢复默认布局</p></div><button class="os-btn sm" onclick="osResetDesktopLayout()">重置</button></div>
        </section>
        <section class="os-set-card"><h3>Dock</h3>
          <div class="os-set-row"><div><b>尺寸</b><p>图标与玻璃托盘</p></div><div class="os-segmented os-segmented--compact">${[['sm','紧凑'],['md','标准'],['lg','大']].map(([v,l]) => `<button class="${OSK.settings.dockSize === v ? 'active' : ''}" onclick="osSetDockSize('${v}')">${l}</button>`).join('')}</div></div>
          <div class="os-set-row"><div><b>悬停放大</b><p>指针附近图标按距离放大</p></div>${osSettingsSwitch(OSK.settings.dockMagnify, '悬停放大', `osSetDockMagnify(${!OSK.settings.dockMagnify})`)}</div>
          <div class="os-set-row"><div><b>自动隐藏</b><p>指针移入底部边缘时显示</p></div>${osSettingsSwitch(OSK.settings.dockAutoHide, '自动隐藏', `osSetDockAutoHide(${!OSK.settings.dockAutoHide})`)}</div>
        </section>
      </div>
      <section class="os-set-card"><div class="os-set-card-head"><div><h3>已固定到 Dock</h3><p>${pinned.length} / 16 个应用</p></div><button class="os-btn sm" onclick="osOpenLauncher()">启动器</button></div>
        <div class="os-shortcut-list os-shortcut-list--compact">${pinned.length ? pinned.map(a => `<div class="os-shortcut-row">${osTile(a)}<div><b>${esc(a.name)}</b><span>${esc(a.group)}</span></div><button class="os-btn icon sm" title="解除固定" aria-label="从 Dock 移除 ${esc(a.name)}" onclick="osPinApp(${js(a.id)},false)">${osIcon('i-minus')}</button></div>`).join('') : '<div class="os-empty">Dock 暂无固定应用</div>'}</div>
      </section>
    </div>`;
}
function osSettingsRoleLabel(role) {
  if (role && typeof role === 'object' && role.label) return role.label;
  const raw = role && typeof role === 'object' ? (role.value || role.name || role.id || '') : role;
  return ({owner:'所有者',admin:'管理员',operator:'运维员',user:'普通用户'}[String(raw || '').toLowerCase()] || String(raw || '未知'));
}
function osAdminStat(label, value, sub='') {
  return `<div class="os-admin-stat"><span>${esc(label)}</span><b>${esc(value)}</b>${sub ? `<small>${esc(sub)}</small>` : ''}</div>`;
}
function osAdminTag(text, cls='') { return `<span class="os-admin-tag${cls ? ' ' + cls : ''}">${esc(text)}</span>`; }
function osAdminRow(icon, title, sub, side='') {
  return `<div class="os-admin-row"><span class="os-admin-row-ico">${osIcon(icon)}</span><div class="os-admin-row-text"><b>${esc(title)}</b><span>${esc(sub)}</span></div><div class="os-admin-row-side">${side}</div></div>`;
}
function osPoolState(pool) {
  const state = String(pool?.status || 'unknown').toLowerCase();
  const map = {online:['在线','ok'],degraded:['降级','warn'],faulted:['故障','err'],offline:['离线','err'],unavailable:['不可用','err'],removed:['已移除','err']};
  const hit = map[state];
  return {label:hit ? hit[0] : (state || '未知'), cls:hit ? hit[1] : ''};
}
function osBackupState(status) {
  const state = String(status || '').toLowerCase();
  if (['success','succeeded','ok'].includes(state)) return {label:'成功', cls:'ok'};
  if (['failed','error'].includes(state)) return {label:'失败', cls:'err'};
  if (['running','pending','queued'].includes(state)) return {label:state === 'running' ? '运行中' : '排队中', cls:'warn'};
  return {label:status || '未运行', cls:''};
}
function osSettingsStoragePane() {
  const canStorage = osCan(['storage.manage','storage.operate']);
  const canShares = osCan(['shares.manage']);
  const head = `<div class="os-settings-head"><div><h2>存储空间管理</h2><p>存储池、数据集、快照与共享入口。</p></div><button class="os-btn sm" onclick="osLoadSettingsAux(true)">${osIcon('i-refresh')}刷新</button></div>`;
  if (!canStorage) return `${head}<div class="os-settings-scroll"><section class="os-set-card"><div class="os-set-row"><div><b>当前账户无存储管理权限</b><p>存储池、数据集与磁盘配置仅对所有者、管理员或运维员开放。</p></div><span class="os-settings-badge">${osIcon('i-lock')}受限</span></div></section></div>`;
  const aux = OSK.settingsAux || {}; const st = aux.storage;
  if (!st) return `${head}<div class="os-settings-scroll"><div class="os-empty">${esc(aux.storageError || '正在读取存储状态…')}</div></div>`;
  const zfs = st.zfs || {}; const pools = st.pools || []; const datasets = st.datasets || []; const disks = st.disks || [];
  const totalBytes = pools.reduce((sum, p) => sum + Number(p.size_bytes || 0), 0);
  const allocBytes = pools.reduce((sum, p) => sum + Number(p.alloc_bytes || 0), 0);
  const usedPct = totalBytes ? Math.min(100, allocBytes / totalBytes * 100) : 0;
  const stats = `<div class="os-admin-stats">
    ${osAdminStat('ZFS 存储', zfs.available ? '可用' : '不可用', zfs.version || '未检测到 ZFS')}
    ${osAdminStat('存储池', String(pools.length), `${pools.filter(p => p.status === 'online').length} 个在线`)}
    ${osAdminStat('已用容量', fmtBytes(allocBytes), totalBytes ? `共 ${fmtBytes(totalBytes)} · ${usedPct.toFixed(1)}%` : '尚无可用容量')}
    ${osAdminStat('数据集', String(datasets.length), `${disks.length} 块物理磁盘`)}
  </div>`;
  const poolRows = pools.length ? pools.slice(0, 6).map(p => {
    const state = osPoolState(p);
    return osAdminRow('i-hard-drive', p.name, `${String(p.topology || 'single').toUpperCase()} · ${fmtBytes(p.alloc_bytes)} / ${fmtBytes(p.size_bytes)}`, osAdminTag(state.label, state.cls));
  }).join('') : `<div class="os-empty">尚未创建存储池。在存储管理中完成磁盘选择与存储池创建。</div>`;
  const datasetRows = datasets.length ? datasets.slice(0, 6).map(d => {
    const quota = d.quota_bytes ? `配额 ${fmtBytes(d.quota_bytes)}` : '不限配额';
    return osAdminRow(d.readonly ? 'i-lock' : 'i-folder', d.name, `${d.pool || d.pool_id || '存储池'} · ${d.mount_path || '未挂载'} · ${quota}`, d.readonly ? osAdminTag('只读') : osAdminTag('读写', 'ok'));
  }).join('') : `<div class="os-empty">暂无数据集。创建存储池后可在存储管理中建立数据集。</div>`;
  let sharing;
  if (!canShares) sharing = `<div class="os-settings-note">${osIcon('i-lock')}当前账户无共享管理权限，共享协议与 ACL 仅对所有者和管理员开放。</div>`;
  else {
    const shareErr = aux.sharesError || aux.protocolsError;
    if ((!aux.shares && !aux.sharesError) || (!aux.protocols && !aux.protocolsError)) sharing = `<div class="os-empty">正在读取共享状态…</div>`;
    else if (shareErr && (!aux.shares || !aux.protocols)) sharing = `<div class="os-empty">${esc(shareErr)}</div>`;
    else {
      const names = {smbd:'SMB','nfs-server':'NFS','linas-webdav.service':'WebDAV',nginx:'Web 入口'};
      const protocols = (aux.protocols || []).map(s => {
        const active = s.state === 'active';
        return osAdminTag(`${names[s.name] || s.name} ${active ? '运行中' : (s.state === 'inactive' ? '未运行' : (!s.state || s.state === 'unknown' ? '状态未知' : s.state))}`, active ? 'ok' : 'warn');
      }).join('');
      const shares = aux.shares || [];
      const shareRows = shares.length ? shares.slice(0, 6).map(s => {
        const path = `${s.dataset_name || s.dataset_id || '未绑定数据集'}${s.subpath ? '/' + s.subpath : ''}`;
        return osAdminRow('i-share', s.name, `${String(s.protocol || '').toUpperCase()} · ${path}${s.read_only ? ' · 只读' : ''}`, s.enabled ? osAdminTag('已启用', 'ok') : osAdminTag('已停用'));
      }).join('') : `<div class="os-empty">尚未发布共享文件夹。</div>`;
      sharing = `${shareErr ? `<div class="os-settings-note">${osIcon('i-alert-circle')}部分共享状态刷新失败：${esc(shareErr)}</div>` : ''}<div class="os-admin-tags">${protocols || osAdminTag('未读取到协议服务')}</div><div class="os-admin-list">${shareRows}</div>`;
    }
  }
  return `${head}<div class="os-settings-scroll">
    ${aux.storageError ? `<div class="os-settings-note">${osIcon('i-alert-circle')}最近刷新失败：${esc(aux.storageError)}</div>` : ''}
    ${stats}
    <section class="os-set-card"><div class="os-set-card-head"><div><h3>存储池</h3><p>容量、拓扑与 ZFS 健康状态。</p></div><button class="os-btn sm" onclick="osOpen('storage')">存储管理</button></div><div class="os-admin-list">${poolRows}</div></section>
    <section class="os-set-card"><div class="os-set-card-head"><div><h3>数据集</h3><p>${datasets.length} 个数据集${datasets.length > 6 ? '，显示前 6 个' : ''} · 挂载路径与配额。</p></div></div><div class="os-admin-list">${datasetRows}</div></section>
    <section class="os-set-card"><div class="os-set-card-head"><div><h3>共享与协议</h3><p>${canShares && aux.shares ? `${aux.shares.length} 个共享` : '协议服务状态与共享入口'}</p></div>${canShares ? `<button class="os-btn sm" onclick="osOpen('shares')">共享服务</button>` : ''}</div>${sharing}</section>
    <section class="os-set-card"><div class="os-set-card-head"><div><h3>扩展存储</h3><p>外接卷、远程挂载与 iSCSI LUN。</p></div></div><div class="os-settings-actions" style="justify-content:flex-start"><button class="os-btn sm" onclick="osOpen('mounts')">外接与远程挂载</button><button class="os-btn sm" onclick="osOpen('iscsi')">iSCSI 存储</button></div></section>
  </div>`;
}
function osSettingsUsersPane() {
  const head = `<div class="os-settings-head"><div><h2>用户管理</h2><p>账户、角色、用户组与身份入口。</p></div><div class="os-settings-actions"><button class="os-btn sm primary" onclick="osOpen('users')">用户与组</button><button class="os-btn sm" onclick="osLoadSettingsAux(true)">${osIcon('i-refresh')}刷新</button></div></div>`;
  if (!osCan(['system.manage'])) return `${head}<div class="os-settings-scroll"><section class="os-set-card"><div class="os-set-row"><div><b>当前账户无用户管理权限</b><p>账户、角色与用户组配置仅对所有者和管理员开放。</p></div><span class="os-settings-badge">${osIcon('i-lock')}受限</span></div></section></div>`;
  const aux = OSK.settingsAux || {}; const users = aux.users;
  if (!users) return `${head}<div class="os-settings-scroll"><div class="os-empty">${esc(aux.usersError || '正在读取用户列表…')}</div></div>`;
  const groups = aux.groups || [];
  const active = users.filter(u => u.status === 'active').length;
  const mfa = users.filter(u => (u.mfa_methods || []).length > 0).length;
  const stats = `<div class="os-admin-stats">
    ${osAdminStat('用户总数', String(aux.usersTotal ?? users.length), users.length < (aux.usersTotal ?? users.length) ? `已读取 ${users.length} 个` : '本地与目录账户')}
    ${osAdminStat('正常账户', String(active), `${users.length - active} 个非活动`)}
    ${osAdminStat('已启用 MFA', String(mfa), `${users.length ? Math.round(mfa / users.length * 100) : 0}% 账户覆盖`)}
    ${osAdminStat('用户组', aux.groups ? String(groups.length) : '—', aux.groupsError || '角色与成员分组')}
  </div>`;
  const userRows = users.length ? users.slice(0, 8).map(u => {
    const role = osSettingsRoleLabel(u.role);
    const statusText = u.status === 'active' ? '正常' : (u.status === 'disabled' ? '已停用' : (u.status || '未知'));
    const status = u.status === 'active' ? osAdminTag(statusText, 'ok') : osAdminTag(statusText, 'warn');
    const mfaTag = (u.mfa_methods || []).length ? osAdminTag('MFA', 'ok') : osAdminTag('未启用 MFA');
    return osAdminRow('i-users', u.display_name || u.username, `@${u.username} · ${role}${u.auth_source === 'directory' ? ' · 目录账户' : ''}`, `${status}${mfaTag}`);
  }).join('') : `<div class="os-empty">尚未创建其他用户。</div>`;
  let groupsBody;
  if (aux.groupsError) groupsBody = `<div class="os-empty">${esc(aux.groupsError)}</div>`;
  else if (!aux.groups) groupsBody = `<div class="os-empty">正在读取用户组…</div>`;
  else groupsBody = groups.length ? groups.slice(0, 6).map(g => osAdminRow('i-users', g.name, g.description || `GID ${g.gid ?? '-'}`, osAdminTag(`${g.member_count ?? 0} 人`))).join('') : `<div class="os-empty">尚未创建自定义用户组。</div>`;
  return `${head}<div class="os-settings-scroll">
    ${aux.usersError ? `<div class="os-settings-note">${osIcon('i-alert-circle')}最近刷新失败：${esc(aux.usersError)}</div>` : ''}
    ${stats}
    <section class="os-set-card"><div class="os-set-card-head"><div><h3>用户</h3><p>${aux.usersTotal ?? users.length} 个账户${users.length > 8 ? '，显示前 8 个' : ''} · 角色、状态与 MFA。</p></div><button class="os-btn sm" onclick="osOpen('users')">管理账户</button></div><div class="os-admin-list">${userRows}</div></section>
    <section class="os-set-card"><div class="os-set-card-head"><div><h3>用户组</h3><p>成员分组与描述。</p></div><button class="os-btn sm" onclick="osOpen('users')">管理用户组</button></div><div class="os-admin-list">${groupsBody}</div></section>
    <section class="os-set-card"><div class="os-set-card-head"><div><h3>身份与访问</h3><p>目录账户、角色绑定与安全基线。</p></div></div><div class="os-settings-actions" style="justify-content:flex-start"><button class="os-btn sm" onclick="osOpen('directory')">目录服务</button>${osCan(['security.manage']) ? `<button class="os-btn sm" onclick="osOpen('security')">安全中心</button>` : ''}</div></section>
  </div>`;
}
function osSettingsBackupPane() {
  const head = `<div class="os-settings-head"><div><h2>备份和还原</h2><p>备份任务、目标、远程复制与还原入口。</p></div><div class="os-settings-actions"><button class="os-btn sm primary" onclick="osOpen('backup')">备份与恢复</button><button class="os-btn sm" onclick="osLoadSettingsAux(true)">${osIcon('i-refresh')}刷新</button></div></div>`;
  if (!osCan(['backup.manage'])) return `${head}<div class="os-settings-scroll"><section class="os-set-card"><div class="os-set-row"><div><b>当前账户无备份管理权限</b><p>备份目标、任务与恢复操作仅对所有者、管理员或运维员开放。</p></div><span class="os-settings-badge">${osIcon('i-lock')}受限</span></div></section></div>`;
  const aux = OSK.settingsAux || {}; const jobs = aux.backupJobs;
  if (!jobs) return `${head}<div class="os-settings-scroll"><div class="os-empty">${esc(aux.backupJobsError || '正在读取备份任务…')}</div></div>`;
  const targets = aux.backupTargets || [];
  const enabled = jobs.filter(j => j.enabled).length;
  const succeeded = jobs.filter(j => ['success','succeeded','ok'].includes(String(j.last_status || '').toLowerCase())).length;
  const failed = jobs.filter(j => ['failed','error'].includes(String(j.last_status || '').toLowerCase())).length;
  const kinds = [...new Set(targets.map(t => String(t.kind || '').toUpperCase()).filter(Boolean))];
  const stats = `<div class="os-admin-stats">
    ${osAdminStat('备份任务', String(jobs.length), `${enabled} 个已启用`)}
    ${osAdminStat('备份目标', aux.backupTargets ? String(targets.length) : '—', kinds.join(' · ') || '尚未配置目标')}
    ${osAdminStat('上次成功', String(succeeded), '按最近运行状态统计')}
    ${osAdminStat('上次失败', String(failed), failed ? '请检查运行记录' : '当前无失败任务')}
  </div>`;
  const jobRows = jobs.length ? jobs.slice(0, 6).map(j => {
    const state = osBackupState(j.last_status);
    return osAdminRow('i-archive', j.name, `${j.target_name || j.target_id || '未绑定目标'} · ${j.schedule || '手动'} · ${j.last_run_at ? fmtDate(j.last_run_at) : '从未运行'}`, osAdminTag(state.label, state.cls));
  }).join('') : `<div class="os-empty">尚未创建备份任务。在备份与恢复中选择数据集、目标与保留策略。</div>`;
  let targetBody;
  if (aux.backupTargetsError) targetBody = `<div class="os-empty">${esc(aux.backupTargetsError)}</div>`;
  else if (!aux.backupTargets) targetBody = `<div class="os-empty">正在读取备份目标…</div>`;
  else targetBody = targets.length ? targets.slice(0, 5).map(t => osAdminRow('i-server', t.name, `${String(t.kind || 'local').toUpperCase()} · 创建于 ${fmtDate(t.created_at)}`, osAdminTag('已配置', 'ok'))).join('') : `<div class="os-empty">尚未配置备份目标。</div>`;
  return `${head}<div class="os-settings-scroll">
    ${aux.backupJobsError ? `<div class="os-settings-note">${osIcon('i-alert-circle')}最近刷新失败：${esc(aux.backupJobsError)}</div>` : ''}
    ${stats}
    <section class="os-set-card"><div class="os-set-card-head"><div><h3>备份任务</h3><p>${jobs.length} 个任务${jobs.length > 6 ? '，显示前 6 个' : ''} · 目标、计划与最近运行状态。</p></div><button class="os-btn sm" onclick="osOpen('backup')">管理任务</button></div><div class="os-admin-list">${jobRows}</div></section>
    <section class="os-set-card"><div class="os-set-card-head"><div><h3>备份目标</h3><p>本地、USB、S3、SFTP 与 WebDAV 目标。</p></div></div><div class="os-admin-list">${targetBody}</div></section>
    <section class="os-set-card"><div class="os-set-card-head"><div><h3>复制与容灾</h3><p>配置异地复制站点、任务与运行记录。</p></div><button class="os-btn sm" onclick="osOpen('replication')">存储复制</button></div></section>
  </div>`;
}
function osSettingsNetworkPane() {
  if (!osCan(['network.manage'])) return `<div class="os-settings-head"><div><h2>网络</h2><p>当前账户无网络管理权限。</p></div></div><div class="os-settings-scroll"><section class="os-set-card"><div class="os-set-row"><div><b>只读连接</b><p>连接状态可见；接口与防火墙配置仅限管理员。</p></div><span class="os-settings-badge">${osIcon('i-lock')}只读</span></div></section></div>`;
  const aux = OSK.settingsAux || {}; const net = aux.net;
  if (!net) return `<div class="os-settings-head"><div><h2>网络设置</h2><p>主机、接口与地址状态。</p></div><button class="os-btn sm" onclick="osLoadSettingsAux(true)">${osIcon('i-refresh')}刷新</button></div><div class="os-settings-scroll"><div class="os-empty">${esc(aux.netError || '正在读取网络状态…')}</div></div>`;
  const ifaces = net.interfaces || [];
  return `<div class="os-settings-head"><div><h2>网络</h2><p>主机 ${esc(net.hostname || 'LINAS')} · DNS ${esc((net.dns || []).join(', ') || '自动')}</p></div><button class="os-btn sm" onclick="osLoadSettingsAux(true)">${osIcon('i-refresh')}刷新</button></div>
    <div class="os-settings-scroll">
      <section class="os-set-card"><div class="os-set-card-head"><div><h3>网络接口</h3><p>${ifaces.filter(i => i.carrier && i.name !== 'lo').length} 个接口已连接</p></div><div class="os-settings-actions"><button class="os-btn sm" onclick="osOpen('network')">接口设置</button><button class="os-btn sm primary" onclick="osOpen('network',{message:{type:'linas-network-tab',index:1}})">${osIcon('i-shield')}防火墙</button></div></div>
        <div class="os-net-list">${ifaces.length ? ifaces.map(i => `<div class="os-net-iface"><span class="os-net-led${i.carrier ? ' ok' : ''}"></span><div><b>${esc(i.name)}</b><span>${i.carrier ? '已连接' : '未连接'}${(i.addresses || []).length ? ' · ' + esc((i.addresses || []).map(a => `${a.family} ${a.address}`).join(' · ')) : ''}</span></div>${(i.addresses || []).length ? `<span class="os-net-addr">${esc(i.addresses[0].address)}</span>` : ''}</div>`).join('') : '<div class="os-empty">未读取到网络接口</div>'}</div>
      </section>
      <section class="os-set-card"><div class="os-set-row"><div><b>网络变更保护</b><p>接口与防火墙变更进入 120 秒试运行，未确认时自动回滚。</p></div><span class="os-settings-badge">${osIcon('i-shield')}自动回滚</span></div></section>
    </div>`;
}
function osSettingsSystemPane() {
  const aux = OSK.settingsAux || {}; const u = aux.update;
  const version = u?.version || window._LINAS_SETUP?.version || '0.1.0';
  const channel = u?.update_channel;
  const canPower = osCan(['system.manage']) && osIsOwner();
  return `<div class="os-settings-head"><div><h2>更新与电源</h2><p>版本、更新通道与电源。</p></div><button class="os-btn sm" onclick="osLoadSettingsAux(true)">${osIcon('i-refresh')}刷新</button></div>
    <div class="os-settings-scroll">
      <section class="os-set-card"><div class="os-set-card-head"><div><h3>系统版本</h3><p>当前版本 ${esc(version)}</p></div><span class="os-settings-badge">${channel?.configured ? '签名通道已配置' : '离线更新模式'}</span></div>
        <div class="os-set-row"><div><b>更新通道</b><p>${esc(u ? (channel?.note || (channel?.configured ? '签名更新通道已配置' : '未配置签名更新通道')) : (aux.updateError || '正读取更新状态…'))}</p></div><div class="os-settings-actions"><button class="os-btn sm" onclick="osOpen('ops')">更新与运行模式</button><button class="os-btn sm" onclick="osOpen('logs')">系统运维</button></div></div>
        <div class="os-set-row"><div><b>硬件与电源</b><p>传感器、风扇、UPS 与来电自启</p></div><button class="os-btn sm" onclick="osOpen('hardware')">打开硬件与电源</button></div>
      </section>
      <section class="os-set-card"><div class="os-set-card-head"><div><h3>电源</h3><p>重启或关闭系统服务，运行中的容器与虚拟机会停止。</p></div></div>
        ${canPower ? `<div class="os-settings-actions"><button class="os-btn" onclick="osPower('reboot')">${osIcon('i-refresh')}重启 LINAS</button><button class="os-btn danger" onclick="osPower('poweroff')">${osIcon('i-power')}关闭 LINAS</button></div>` : `<div class="os-settings-note">${osIcon('i-lock')}仅所有者可执行电源操作。</div>`}
      </section>
    </div>`;
}
function osSettingsAboutPane() {
  const version = window._LINAS_SETUP?.version || OSK.settingsAux?.update?.version || '0.1.0';
  const hostName = window._LINAS_SETUP?.hostname || location.hostname;
  return `<div class="os-settings-head"><div><h2>关于本机</h2><p>设备、账户与桌面版本。</p></div></div>
    <div class="os-settings-scroll">
      <section class="os-about-hero"><span class="os-brand-mark">${osIcon('i-layers')}</span><div><h2>LINAS</h2><p>私有云桌面 · 浏览器端</p></div><span class="os-about-ver">v${esc(version)}</span></section>
      <div class="os-set-grid">
        <section class="os-set-card"><h3>本机信息</h3><div class="os-about-kv"><span>主机名</span><b>${esc(hostName)}</b><span>访问地址</span><b>${esc(location.origin)}</b><span>当前账户</span><b>${esc(ME?.user?.username || '')} · ${esc(osRoleText())}</b><span>桌面引擎</span><b>DOM / CSS / SVG + 同源业务窗口</b></div></section>
        <section class="os-set-card"><h3>桌面能力</h3><div class="os-about-tags"><span>桌面快捷方式</span><span>系统设置</span><span>液态玻璃</span><span>Dock 放大</span><span>四类小组件</span><span>窗口吸附</span><span>启动器搜索</span><span>通知中心</span></div></section>
      </div>
      <section class="os-set-card"><div class="os-set-card-head"><div><h3>帮助与诊断</h3><p>快捷键、问题编号与脱敏诊断包。</p></div><div class="os-settings-actions"><button class="os-btn sm" onclick="osOpen('help')">${osIcon('i-help-circle')}帮助与诊断</button><button class="os-btn sm" onclick="osSetSettingsPane('system')">系统与电源</button></div></div></section>
    </div>`;
}
window.osRenderSettings = osRenderSettings;

/* ---------- Help + Task Center native apps ---------- */
function osRenderNative(id) { return id === 'settings' ? osRenderSettings() : id === 'help' ? osRenderHelp() : id === 'taskcenter' ? osRenderTaskCenter() : '<div class="os-empty">该原生应用暂不可用</div>'; }
function osDiagId() {
  const ver = window._LINAS_SETUP?.version || '0.1.0'; const page = OSK.active || 'desktop';
  const raw = `${ver}|${page}|${new Date().toISOString().slice(0,10)}`;
  let h = 0; for (let i=0;i<raw.length;i++) h = (h * 31 + raw.charCodeAt(i)) >>> 0;
  return `LINAS-${ver}-${new Date().toISOString().slice(0,10).replace(/-/g,'')}-${h.toString(16).toUpperCase().padStart(8,'0')}`;
}
function osRenderHelp() {
  const q = OSK.helpQuery.trim().toLowerCase();
  let content = '';
  if (OSK.helpTab === 'docs') {
    const items = OS_HELP.filter(h => !q || [h.title, h.body, h.cat, h.kw].join(' ').toLowerCase().includes(q));
    content = `<div class="os-help-search"><input id="os-help-q" placeholder="搜索功能索引" value="${esc(OSK.helpQuery)}" oninput="OSK.helpQuery=this.value;osRenderHelpList()">${q ? `<button class="os-btn" onclick="OSK.helpQuery='';osRenderHelp()">清除</button>` : ''}</div><div id="os-help-list">${osHelpListHtml(items)}</div>`;
  } else if (OSK.helpTab === 'shortcuts') {
    content = `<div class="os-kv" style="grid-template-columns:150px 1fr">${OS_SHORTCUTS.map(([k,v]) => `<div class="k"><span class="code">${esc(k)}</span></div><div>${esc(v)}</div>`).join('')}</div>`;
  } else {
    content = `<div class="os-help-item"><h3>问题定位卡</h3><div class="os-kv"><div class="k">诊断编号</div><div><input id="os-diag-id" readonly value="${esc(osDiagId())}" style="max-width:360px"></div><div class="k">当前页面</div><div>${esc(OSK.active ? (osApp(OSK.active)?.name || OSK.active) : '桌面')}</div><div class="k">系统版本</div><div>${esc(window._LINAS_SETUP?.version || '0.1.0')}</div><div class="k">主机</div><div>${esc(window._LINAS_SETUP?.hostname || location.hostname)}</div><div class="k">最近 trace</div><div class="code">${esc(window.__LINAS_LAST_TRACE || '无错误 trace')}</div></div><p style="margin-top:12px">诊断编号只包含版本、时间、页面和错误码哈希，不包含密码或令牌。导出完整诊断包需要服务端脱敏处理，链接有效期 24 小时。</p><div class="form-actions" style="justify-content:flex-start"><button class="os-btn primary" onclick="osCopyDiag()">复制诊断编号</button><button class="os-btn" id="os-export-diag-btn" onclick="osExportDiag()">导出脱敏诊断包</button></div></div>
    <div class="os-help-item"><h3>常见错误码</h3><p><span class="code">LINAS-AUTH-002</span> 验证码错误或已使用；<span class="code">LINAS-AUTH-003</span> 账户暂时锁定；<span class="code">LINAS-AUTHZ-001</span> 当前账户没有该操作权限；<span class="code">LINAS-STATE-001</span> 对象状态已变化，需重新读取；<span class="code">LINAS-OFFLINE</span> 离线模式阻止联网操作。</p></div>`;
  }
  return `<div class="os-native-head"><div><h2>参考与问题定位</h2><p>快捷键、功能索引与诊断信息。</p></div><button class="os-btn" onclick="osOpen('help')">桌面帮助</button></div>
    <div class="os-native-tabs"><button class="${OSK.helpTab==='docs'?'active':''}" onclick="OSK.helpTab='docs';osRefreshNative('help')">功能索引</button><button class="${OSK.helpTab==='shortcuts'?'active':''}" onclick="OSK.helpTab='shortcuts';osRefreshNative('help')">快捷键</button><button class="${OSK.helpTab==='diag'?'active':''}" onclick="OSK.helpTab='diag';osRefreshNative('help')">问题定位</button></div>${content}`;
}
function osHelpListHtml(items) {
  if (!items.length) return '<div class="os-empty">未找到匹配条目。</div>';
  return items.map(h => `<article class="os-help-item"><h3>${esc(h.cat)} · ${esc(h.title)}</h3><p>${esc(h.body)}</p></article>`).join('');
}
window.osRenderHelpList = () => { const list = $('#os-help-list'); if (!list) return; const q = OSK.helpQuery.trim().toLowerCase(); list.innerHTML = osHelpListHtml(OS_HELP.filter(h => !q || [h.title,h.body,h.cat,h.kw].join(' ').toLowerCase().includes(q))); };
window.osRefreshNative = id => {
  const host = $(`#os-native-${id}`); if (!host) return;
  const active = document.activeElement, inside = active && host.contains(active);
  const focusId = inside ? active.id : '', focusPane = inside ? (active.dataset?.pane || '') : '', focusOnclick = inside ? (active.getAttribute('onclick') || '') : '';
  if (id === 'settings') {
    const main = host.querySelector('.os-settings-main');
    const fnMode = !!(host.querySelector('.fn-settings') && main && window.OS_FNOS_PANES && typeof window.osSettingsPaneHtml === 'function');
    if (fnMode) {
      // 设置页数据刷新只替换右侧主区域，不重建侧栏，保留滚动位置并跳过入场动画，避免页面切换/刷新抖动。
      const activeId = window.OS_FNOS_PANES.some(p => p.id === OSK.settingsPane) ? OSK.settingsPane : 'device';
      const paneDef = window.OS_FNOS_PANES.find(p => p.id === activeId) || {};
      const inner = main.querySelector('.fn-scroll'); const innerTop = inner ? inner.scrollTop : 0;
      host.querySelectorAll('.os-settings-nav-btn').forEach(b => { const on = b.dataset.pane === activeId; b.classList.toggle('active', on); if (on) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current'); });
      main.classList.add('no-anim');
      main.dataset.pane = activeId;
      main.setAttribute('aria-label', paneDef.name || '');
      main.innerHTML = window.osSettingsPaneHtml(activeId);
      const newInner = main.querySelector('.fn-scroll'); if (newInner) newInner.scrollTop = innerTop;
    } else {
      const sc = host.querySelector('.os-settings-scroll'); const top = sc ? sc.scrollTop : 0;
      const paneTop = main ? main.scrollTop : 0;
      const nav = host.querySelector('.os-settings-nav'); const navTop = nav ? nav.scrollTop : 0;
      const side = host.querySelector('.os-settings-side'); const sideTop = side ? side.scrollTop : 0;
      host.innerHTML = osRenderNative(id);
      const ns = host.querySelector('.os-settings-scroll'); if (ns) ns.scrollTop = top;
      const nm = host.querySelector('.os-settings-main'); if (nm) nm.scrollTop = paneTop;
      const nn = host.querySelector('.os-settings-nav'); if (nn) nn.scrollTop = navTop;
      const nside = host.querySelector('.os-settings-side'); if (nside) nside.scrollTop = sideTop;
    }
  } else host.innerHTML = osRenderNative(id);
  if (inside) {
    let target = focusId ? host.querySelector('#' + CSS.escape(focusId)) : null;
    if (!target && focusPane) target = host.querySelector(`[data-pane="${CSS.escape(focusPane)}"]`);
    if (!target && focusOnclick) target = [...host.querySelectorAll('button,input,select,a')].find(el => el.getAttribute('onclick') === focusOnclick);
    if (!target) target = host.querySelector('.os-settings-nav-btn.active');
    try { target?.focus({preventScroll:true}); } catch (_) { target?.focus(); }
  }
};
window.osCopyDiag = async () => { const id = osDiagId(); try { await navigator.clipboard.writeText(id); osToast('诊断编号已复制', 'ok'); } catch (_) { const el = $('#os-diag-id'); el?.focus(); el?.select(); osToast('剪贴板不可用，已选中编号可手动复制', 'err'); } };
window.osExportDiag = async () => {
  const btn = $('#os-export-diag-btn'); if (btn) { btn.disabled = true; btn.textContent = '正在生成诊断包…'; }
  try {
    const res = await api('/system/diagnostics', {raw:true});
    if (!res.ok) { const d = await res.json().catch(() => ({})); throw new Error(errText(d) || '生成诊断包失败'); }
    const blob = await res.blob(); const url = URL.createObjectURL(blob); const a = document.createElement('a'); const pkg = res.headers.get('x-linas-package-id') || Date.now(); a.href = url; a.download = `linas-diagnostics-${pkg}.zip`; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
    osToast('诊断包已生成并开始下载', 'ok');
  } catch (e) { osToast(e.message || '生成诊断包失败', 'err'); }
  finally { if (btn) { btn.disabled = false; btn.textContent = '导出脱敏诊断包'; } }
};
function osRenderTaskCenter() {
  const t = OSK.tasks;
  if (!t) { setTimeout(() => osLoadTaskCenter(), 30); return `<div class="os-native-head"><div><h2>任务中心</h2><p>查看当前账户可见的后台任务、耗时、状态与日志尾部。</p></div><button class="os-btn" onclick="osLoadTaskCenter(true)">刷新</button></div><div class="os-empty">正在读取任务…</div>`; }
  const running = t.items.filter(x => ['running','queued','pending','paused'].includes(x.state));
  const history = t.items.filter(x => !running.includes(x));
  const list = OSK.taskTab === 'running' ? running : history;
  let html = `<div class="os-native-head"><div><h2>任务中心</h2><p>任务来自诊断包生成与备份运行记录。状态未知时不会显示成功。</p></div><button class="os-btn" onclick="osLoadTaskCenter(true)">刷新</button></div>
    <div class="os-native-tabs"><button class="${OSK.taskTab==='running'?'active':''}" onclick="OSK.taskTab='running';osRefreshNative('taskcenter')">运行中 ${running.length}</button><button class="${OSK.taskTab==='history'?'active':''}" onclick="OSK.taskTab='history';osRefreshNative('taskcenter')">历史 ${history.length}</button></div>`;
  if (t.error) html += `<div class="os-empty">${esc(t.error)}</div>`;
  else if (!list.length) html += `<div class="os-empty">${OSK.taskTab==='running' ? '当前没有运行中的任务' : '执行备份、诊断或更新后，任务会出现在这里'}</div>`;
  else html += list.map(item => {
    const open = OSK.expandedTasks?.has(item.id);
    return `<div class="os-task-item"><span class="os-notif-icon ${item.state==='failed'?'critical':item.state==='running'?'warn':''}">${osIcon(item.icon || 'i-clock')}</span><div class="body"><div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap"><b>${esc(item.title)}</b>${['success','failed','running'].includes(item.state) ? stateTag(item.state) : tag(String(item.state || '未知'), 'info')}</div><div class="sub">${esc(item.resource || '系统')} · ${fmtDate(item.started_at || item.created_at)}${item.finished_at ? ' → ' + fmtDate(item.finished_at) : ''}${item.creator ? ' · ' + esc(item.creator) : ''}</div>${item.error ? `<div class="sub" style="color:var(--red)">${esc(item.error)}</div>` : ''}${item.log ? `<div style="margin-top:8px"><button class="os-btn" onclick="osToggleTaskLog('${esc(item.id)}')">${open ? '收起日志' : '查看日志'}</button></div>${open ? `<div class="os-task-log">${esc(item.log)}</div>` : ''}` : ''}</div></div>`;
  }).join('');
  return html;
}
window.osToggleTaskLog = id => { if (!OSK.expandedTasks) OSK.expandedTasks = new Set(); OSK.expandedTasks.has(id) ? OSK.expandedTasks.delete(id) : OSK.expandedTasks.add(id); osRefreshNative('taskcenter'); };
window.osLoadTaskCenter = async force => {
  if (!force && OSK.tasks) return;
  const items = [];
  try {
    const diag = await api('/system/diagnostics/packages').catch(() => null);
    if (diag) (diag.items || []).slice(0, 20).forEach(p => items.push({id:'diag:' + p.id, title:'诊断包生成', resource:p.filename, state:(p.state || p.status || 'unknown'), created_at:p.created_at, finished_at:p.created_at, icon:'i-tool', log:`文件：${p.filename}\n大小：${fmtBytes(p.size_bytes)}\nSHA-256：${p.sha256}\n过期时间：${fmtDate(p.expires_at)}`}));
  } catch (_) {}
  if (osCan(['backup.manage'])) {
    try {
      const j = await api('/backup/jobs'); const jobs = j.items || [];
      const results = await Promise.allSettled(jobs.slice(0, 20).map(job => api(`/backup/jobs/${encodeURIComponent(job.id)}/runs`).then(r => (r.items || []).slice(0, 5).map(run => ({job, run})))));
      results.forEach(r => { if (r.status === 'fulfilled') r.value.forEach(({job, run}) => items.push({id:'backup:' + job.id + ':' + (run.id || run.started_at), title:`备份任务 · ${job.name}`, resource:(run.snapshot_id ? '快照 ' + run.snapshot_id.slice(0, 12) : job.target_name || job.target_id), state:run.status === 'success' || run.status === 'succeeded' ? 'success' : run.status === 'running' ? 'running' : run.status === 'failed' ? 'failed' : run.status, started_at:run.started_at, finished_at:run.finished_at, icon:'i-archive', error:run.error, log:`任务：${job.name}\n开始：${fmtDate(run.started_at)}\n结束：${fmtDate(run.finished_at)}\n状态：${run.status}\n快照：${run.snapshot_id || '-'}\n错误：${run.error || '无'}`})); });
    } catch (_) {}
  }
  items.sort((a,b) => String(b.started_at || b.created_at || '').localeCompare(String(a.started_at || a.created_at || '')));
  OSK.tasks = {items};
  if (OSK.windows.some(w => w.id === 'taskcenter')) osRefreshNative('taskcenter');
};

/* ---------- Lock / login / power ---------- */
async function osLock() {
  if (OSK.locked) return;
  closeMenus(); closePanels(); osCloseLauncher(); osCloseModal(); OSK.locked = true;
  const l = $('#os-lock'); if (l) { const wall = OS_WALLPAPERS.find(w => w.id === OSK.settings.wallpaper) || OS_WALLPAPERS[0]; l.style.backgroundImage = `var(--lock-overlay),url('${wall.url}')`; l.classList.remove('hidden'); }
  OSK.windows.forEach(w => w.el?.querySelector('.os-window')?.blur());
  const inp = $('#os-lock-pass'); if (inp) { inp.value = ''; setTimeout(() => inp.focus(), 50); }
}
window.osLock = osLock; window.desktopLock = osLock;
window.osUnlock = async () => {
  const inp = $('#os-lock-pass'); const pw = inp?.value || ''; if (!pw) { osToast('密码不能为空', 'err'); return; }
  const btn = $('#os-lock .os-btn.primary'); if (btn) { btn.disabled = true; btn.textContent = '正在验证…'; }
  try {
    await api('/auth/reverify', {method:'POST', body:{password:pw}});
    inp.value = ''; OSK.locked = false; $('#os-lock')?.classList.add('hidden'); OSK.lastInput = Date.now(); osToast('已解锁', 'ok');
  } catch (e) { osToast(e.message || '用户名或密码错误', 'err'); inp.select?.(); }
  finally { if (btn) { btn.disabled = false; btn.textContent = '解锁'; } }
};
window.desktopUnlock = osUnlock;
window.osSwitchAccount = async () => {
  if (!await uiConfirm('切换账户将退出当前会话并关闭全部应用窗口，继续？')) return;
  await osLogout();
};
window.osLogout = async () => {
  if (window.closeEventStream) closeEventStream();
  try { await api('/auth/logout', {method:'POST', noAuthRedirect:true}); } catch (_) { /* local session still cleared below; server session may expire naturally */ }
  try { sessionStorage.removeItem('linas.os.open.' + (ME?.user?.id || 'local')); } catch (_) {}
  OSK.timers.forEach(clearInterval); OSK.timers = []; window._osTimers = [];
  OSK.windows.forEach(w => w.el?.remove()); OSK.windows = []; OSK.active = null;
  ME = null; document.body.classList.remove('desktop-host'); showLogin();
};
window.osPower = action => {
  const label = action === 'reboot' ? '重启' : '关机';
  const expected = action === 'reboot' ? 'REBOOT' : 'POWEROFF';
  if (!osCan(['system.manage']) || !osIsOwner()) { osToast('仅所有者可以执行电源操作', 'err'); return; }
  osModal(label + ' LINAS', `<p>将先请求服务按正常流程停止容器与虚拟机，然后执行${label}。确认文本为 <span class="code">${expected}</span>。</p><label>输入 ${expected} 确认</label><input id="os-power-confirm" autocomplete="off" placeholder="${expected}"><div class="form-actions"><button class="os-btn" onclick="osCloseModal()">取消</button><button class="os-btn ${action==='poweroff'?'danger':'primary'}" onclick="osConfirmPower('${action}','${expected}')">确认${label}</button></div>`);
};
window.osConfirmPower = async (action, expected) => {
  const text = ($('#os-power-confirm')?.value || '').trim(); if (text !== expected) { osToast(`确认文本必须为 ${expected}`, 'err'); return; }
  try { await api('/system/power', {method:'POST', body:{action, confirm:text}}); osCloseModal(); osToast(`${action === 'reboot' ? '重启' : '关机'}指令已下发`, 'ok'); } catch (e) { osToast(e.message, 'err'); }
};
window.desktopPower = osPower;
window.osShowChangePassword = () => osModal('修改密码', `<p>修改后当前会话保持有效，下次登录使用新密码。</p><label>当前密码</label><input id="os-pw-cur" type="password" autocomplete="current-password"><label>新密码</label><input id="os-pw-new" type="password" autocomplete="new-password" placeholder="至少 12 位，含大小写、数字与符号"><label>确认新密码</label><input id="os-pw-new2" type="password" autocomplete="new-password"><div class="form-actions"><button class="os-btn" onclick="osCloseModal()">取消</button><button class="os-btn primary" onclick="osSubmitPassword()">保存新密码</button></div>`);
window.osSubmitPassword = async () => {
  const cur = $('#os-pw-cur')?.value || '', nw = $('#os-pw-new')?.value || '', nw2 = $('#os-pw-new2')?.value || '';
  if (!cur || !nw) { osToast('当前密码与新密码不能为空', 'err'); return; }
  if (nw !== nw2) { osToast('两次输入的新密码不一致', 'err'); return; }
  try { await api('/account/password', {method:'POST', body:{current_password:cur, new_password:nw}}); osCloseModal(); osToast('密码已修改', 'ok'); } catch (e) { osToast(e.message, 'err'); }
};
function osIdleTick() { if (OSK.locked || document.hidden) return; if (Date.now() - OSK.lastInput > 10 * 60 * 1000) osLock(); }

/* ---------- Health / keyboard / messages ---------- */
async function osHealthTick() {
  const wasOffline = OSK.offline;
  let ok = false;
  try { const r = await fetch('/api/v1/health', {cache:'no-store', credentials:'same-origin'}); ok = r.ok; } catch (_) { ok = false; }
  OSK.offline = !ok; window._LINAS_OFFLINE = OSK.offline;
  const state = $('#os-net-state'); if (state) { state.classList.toggle('down', OSK.offline); const txt = state.querySelector('span:last-child'); if (txt) txt.textContent = OSK.offline ? '连接中断' : '在线'; state.title = OSK.offline ? '实时连接中断，正在重连；写操作已暂停' : '实时连接正常'; }
  if (wasOffline && !OSK.offline) osResync();
}
function osResync() {
  osLoadWidgets(); osPollAlerts(true);
  OSK.windows.forEach(w => { if (!w.app.native) osSendToApp(w.id, {type:'linas-resync'}); });
}

function osKeyboard(e) {
  const lock = $('#os-lock'); if (lock && !lock.classList.contains('hidden')) { if (e.key === 'Tab') osTrapTab(e, lock); return; }
  const launcher = $('#os-launcher'); if (launcher && !launcher.classList.contains('hidden')) { if (e.key === 'Tab') { osTrapTab(e, launcher); return; } }
  const modal = $('#os-modal'); if (modal && !modal.classList.contains('hidden')) { if (e.key === 'Tab') { osTrapTab(e, modal); return; } }
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); osOpenLauncher(); return; }
  if (e.key === 'F1') { e.preventDefault(); if (!OSK.locked) osOpen('help'); return; }
  if (e.ctrlKey && e.altKey && e.key.toLowerCase() === 'l') { e.preventDefault(); osLock(); return; }
  if (e.key === 'Escape') { closeMenus(); closePanels(); osCloseLauncher(); osCloseModal(); OSK.switcher = null; $('#os-switcher')?.classList.add('hidden'); return; }
  if (e.altKey && e.key === 'Tab') { e.preventDefault(); osCycleSwitcher(e.shiftKey ? -1 : 1); return; }
  if (e.type === 'keyup' && e.key === 'Alt' && OSK.switcher) { const id = OSK.switcher.ids[OSK.switcher.i]; OSK.switcher = null; $('#os-switcher')?.classList.add('hidden'); if (id) { osRestoreWindow(id); osFocus(id, true); } }
}
function osCycleSwitcher(delta) {
  const visible = OSK.windows.filter(w => !w.minimized); if (!visible.length) return;
  if (!OSK.switcher) { const ids = visible.slice().sort((a,b) => Number(b.el.style.zIndex || 0) - Number(a.el.style.zIndex || 0)).map(w => w.id); OSK.switcher = {ids, i:0}; }
  else OSK.switcher.i = (OSK.switcher.i + delta + OSK.switcher.ids.length) % OSK.switcher.ids.length;
  const sw = $('#os-switcher'); if (!sw) return;
  sw.innerHTML = OSK.switcher.ids.map((id, i) => { const a = osApp(id); return `<button class="os-switcher-item${i === OSK.switcher.i ? ' active' : ''}" onclick="osPickSwitcher(${i})">${osTile(a)}<span>${esc(a.name)}</span></button>`; }).join('');
  sw.classList.remove('hidden');
}
window.osPickSwitcher = i => { if (!OSK.switcher) return; const id = OSK.switcher.ids[i]; OSK.switcher = null; $('#os-switcher')?.classList.add('hidden'); osRestoreWindow(id); osFocus(id, true); };
function osMessages(e) {
  if (e.origin !== location.origin) return;
  const m = e.data || {};
  if (m.type === 'linas-app-route') { const w = OSK.windows.find(x => x.id === m.app); if (w) { const title = w.el.querySelector('.os-win-title span'); if (title) title.textContent = w.app.name; } }
  else if (m.type === 'linas-auth-expired' || m.type === 'linas-logout') { osLogout(); }
  else if (m.type === 'linas-toast') { osToast(String(m.message || ''), m.kind || ''); }
}
window.addEventListener('message', osMessages);
window.addEventListener('online', osHealthTick); window.addEventListener('offline', osHealthTick);
window.addEventListener('resize', () => {
  const wasMobile = OSK.mobile; OSK.mobile = window.matchMedia('(max-width: 768px)').matches;
  if (!OSK.root) return;
  if (!OSK.mobile) { OSK.windows.forEach(w => { if (!w.max && !w.snapped) osApplyGeom(w, w.geom); }); }
  else { OSK.windows.forEach(w => { if (!w.minimized) w.minimized = true; w.el?.classList.add('minimized'); }); if (OSK.active) osFocus(OSK.active); }
  if (wasMobile !== OSK.mobile) { osRenderDock(); osRenderWelcome(); }
});
document.addEventListener('pointerdown', () => { OSK.lastInput = Date.now(); }, {passive:true});
document.addEventListener('keydown', e => { OSK.lastInput = Date.now(); osKeyboard(e); });
document.addEventListener('keyup', osKeyboard);
document.addEventListener('click', e => {
  if (!e.target.closest('#os-menu') && !e.target.closest('.os-brand') && !e.target.closest('.os-current-app') && !e.target.closest('.os-dock-app') && !e.target.closest('#os-current-app')) closeMenus();
  if (!e.target.closest('#os-panel') && !e.target.closest('#os-cc-btn') && !e.target.closest('#os-alert-btn') && !e.target.closest('#os-user-btn') && !e.target.closest('#os-clock')) closePanels();
});
document.addEventListener('contextmenu', e => { if (OSK.root && !e.target.closest('.os-window')) { if (e.target.closest('.os-dock-app,.os-desktop-icon,.os-workspace')) return; } if (OSK.root && !e.target.closest('.os-window')) e.preventDefault(); });
matchMedia('(prefers-color-scheme: dark)').addEventListener?.('change', () => { if (OSK.settings.theme === 'system') { osApplyAccent(); osApplyTheme(); osRefreshAppearanceHosts(); } });

// Compatibility aliases for older inline handlers in app.js.
window.desktopOpen = id => osOpen(id);
window.desktopCloseWindow = () => { if (OSK.active) osCloseWindow(OSK.active); };
window.desktopMinimize = flag => { if (OSK.active) (flag === false ? osRestoreWindow(OSK.active) : osMinimizeWindow(OSK.active)); };