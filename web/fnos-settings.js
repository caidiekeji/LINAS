'use strict';
/* ============================================================
   LINAS 系统设置 · fnOS 信息架构
   一级分类：设备信息 / 用户管理 / 存储空间管理 / 硬盘信息 / 网络设置 / 远程访问 /
   SSH / 安全性 / 文件共享协议 / 通知设置 / UPS 管理 / 备份和还原 / 应用
   二级分类：外观与个性化 / 桌面与 Dock / 更新与电源 / 关于本机
   全部数据来自真实后端接口，写操作与既有页面共用同一批 API。
   ============================================================ */
(function () {
  if (typeof window.osSettingsPaneHtml !== 'function') return;
  const ORIGIN = window.osSettingsPaneHtml;
  const ORIGINAL_LOAD_AUX = window.osLoadSettingsAux;

  const PANES = [
    { id:'device', name:'设备信息', icon:'i-monitor', desc:'设备概况、存储与硬件资源', kw:'设备 设备信息 设备名称 设备id 系统版本 本次运行时间 检查更新 存储空间 系统安装空间 硬件 cpu 内存 网络 运行时间' },
    { id:'users', name:'用户管理', icon:'i-users', desc:'账户、角色、用户组与身份入口', kw:'用户 用户管理 账户 角色 权限 用户组 群组 账号 管理员 mfa 目录' },
    { id:'storage', name:'存储空间管理', icon:'i-hard-drive', desc:'存储池、数据集与快照', kw:'存储 存储空间 存储池 数据集 快照 阈值 zfs raid 容量' },
    { id:'disks', name:'硬盘信息', icon:'i-database', desc:'物理磁盘、健康状态与 SMART', kw:'硬盘 硬盘信息 磁盘 sata nvme ssd hdd smart 温度 健康 通电 序列号' },
    { id:'network', name:'网络设置', icon:'i-globe', desc:'主机、接口、地址与防火墙', kw:'网络 网络设置 主机 接口 ip dns 地址 网关 防火墙' },
    { id:'remote', name:'远程访问', icon:'i-key', desc:'内网穿透、DDNS 与证书', kw:'远程 远程访问 穿透 中继 p2p upnp ddns 证书 tls 隧道' },
    { id:'ssh', name:'SSH', icon:'i-terminal', desc:'SSH 服务、访问规则与会话', kw:'ssh 终端 端口 密钥 会话 访问规则 sftp 密码登录' },
    { id:'security', name:'安全性', icon:'i-shield', desc:'安全概览、基线、防火墙与防护', kw:'安全 安全性 基线 防火墙 审计 单点登录 sso mfa 会话 令牌 证书' },
    { id:'protocols', name:'文件共享协议', icon:'i-share', desc:'SMB、NFS、WebDAV 等协议开关与参数', kw:'共享 文件共享协议 协议 smb nfs webdav ftp afp rsync iscsi samba' },
    { id:'notifications', name:'通知设置', icon:'i-bell', desc:'通知渠道、投递记录与告警规则', kw:'通知 通知设置 告警 邮件 webhook 渠道 投递 规则 提醒' },
    { id:'ups', name:'UPS 管理', icon:'i-power', desc:'不间断电源、停电策略与断电演练', kw:'ups 电源 停电 电池 续航 自检 关机 来电自启' },
    { id:'backup', name:'备份和还原', icon:'i-archive', desc:'备份任务、目标、复制与还原', kw:'备份 备份和还原 还原 恢复 目标 任务 复制 容灾 replication 3-2-1' },
    { id:'apps', name:'应用', icon:'i-grid', desc:'应用中心、Docker、虚拟机与运行状态', kw:'应用 应用中心 docker 容器 虚拟机 镜像 kubernetes k8s ai ocr 下载 定时任务' },
    { id:'appearance', name:'外观与个性化', icon:'i-palette', desc:'主题、材质与壁纸', personal:true, kw:'外观 个性化 主题 颜色 壁纸 玻璃 液态玻璃 强调色 浅色 深色' },
    { id:'desktop', name:'桌面与 Dock', icon:'i-layout', desc:'快捷方式、组件与 Dock', personal:true, kw:'桌面 快捷方式 图标 小组件 布局 图标大小 dock 程序坞 放大 自动隐藏' },
    { id:'system', name:'更新与电源', icon:'i-power-off', desc:'系统版本、更新、重启与关机', personal:true, kw:'更新 电源 系统 版本 重启 关机 运行模式 离线 运维' },
    { id:'about', name:'关于本机', icon:'i-info', desc:'设备、账户与版本', personal:true, kw:'关于 关于本机 版本 设备 账户 帮助 诊断' }
  ];

  /* ---------- 通用小工具 ---------- */
  const clampPct = v => Math.min(100, Math.max(0, v));
  const pctOf = (used, total) => total > 0 ? clampPct(used / total * 100) : 0;
  const pctFmt = v => `${(Math.round(v * 100) / 100).toFixed(2)}%`;
  const usageTone = v => v >= 95 ? 'err' : v >= 85 ? 'warn' : '';
  const pill = (text, cls = '') => `<span class="fn-pill${cls ? ' ' + cls : ''}">${esc(text)}</span>`;
  const kvRow = (label, value, cls = '') => `<div class="fn-kv-row"><span>${esc(label)}</span><b${cls ? ` class="${cls}"` : ''}>${value}</b></div>`;
  const emptyBox = text => `<div class="fn-card"><div class="os-empty">${esc(text)}</div></div>`;
  const note = (text, tone = '', icon = 'i-info') => `<div class="fn-note${tone ? ' ' + tone : ''}">${osIcon(icon)}<div>${text}</div></div>`;
  const numOr = (v, fb = 0) => { const n = Number(v); return Number.isFinite(n) ? n : fb; };

  function head(icon, title, sub, actions = '') {
    return `<div class="fn-page-head"><div class="fn-head-id"><span class="fn-head-ico">${osIcon(icon)}</span><div><h2>${esc(title)}</h2><p>${sub}</p></div></div><div class="fn-head-actions">${actions}<button class="os-btn sm" onclick="osLoadSettingsAux(true)">${osIcon('i-refresh')}刷新</button></div></div>`;
  }
  function restricted(icon, title, sub) {
    return `${head(icon, title, esc(sub))}<div class="fn-scroll"><section class="fn-card"><div class="fn-svc"><span class="fn-svc-ico">${osIcon('i-lock')}</span><div class="fn-svc-text"><b>当前账户无此设置权限</b><span>${esc(sub)}；请使用所有者或管理员账户查看与修改。</span></div>${pill('受限')}</div></section></div>`;
  }
  async function run(fn, okMsg) {
    try {
      const r = await fn();
      if (okMsg) osToast(okMsg, 'ok');
      return r;
    } catch (e) {
      osToast(e?.message || String(e), 'err');
      return null;
    }
  }
  function ring(pct, label, big) {
    const tone = usageTone(pct);
    const p = Math.round(pct * 100) / 100;
    return `<div class="fn-ring${tone ? ' ' + tone : ''}" style="--pct:${p}" role="img" aria-label="${esc(label)} ${pctFmt(p)}"><div class="fn-ring-in"><b>${esc(big ?? pctFmt(p))}</b>${label ? `<small>${esc(label)}</small>` : ''}</div></div>`;
  }
  function duration(secs) {
    const s = Number(secs);
    if (!Number.isFinite(s) || s <= 0) return '—';
    const h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60);
    return h > 0 ? `${h} 小时 ${m} 分钟` : `${m} 分钟`;
  }

  /* ---------- 设备信息 ---------- */
  function devicePane() {
    const aux = OSK.settingsAux || {};
    const dash = aux.dash;
    const hostName = dash?.hostname || window._LINAS_SETUP?.hostname || location.hostname;
    const version = aux.update?.version || window._LINAS_SETUP?.version || '0.1.0';
    const actions = `<button class="os-btn sm primary" onclick="osOpen('ops')">${osIcon('i-refresh')}检查更新</button>`;
    const hd = head('i-monitor', '设备信息', '设备概况、存储空间与硬件资源', actions);
    if (!dash && !aux.dashError) return `${hd}<div class="fn-scroll"><div class="os-empty">正在读取设备状态…</div></div>`;
    const m = dash?.metrics || {};
    const hw = dash?.hardware || {};
    const pools = aux.storage?.pools || [];
    const disks = Array.isArray(aux.disks) ? aux.disks : [];
    const poolTotal = pools.reduce((a, p) => a + numOr(p.size_bytes), 0);
    const poolAlloc = pools.reduce((a, p) => a + numOr(p.alloc_bytes), 0);
    let diskCount = 0;
    if (disks.length) diskCount = disks.length;
    else { const set = new Set(); pools.forEach(p => (p.devices || []).forEach(d => set.add(String(d)))); diskCount = set.size; }
    const hddCount = disks.filter(d => d.kind === 'hdd').length;
    const hddLabel = disks.length ? `HDD ${hddCount} · 共 ${diskCount} 块` : `${diskCount} 块磁盘`;
    const poolPct = pctOf(poolAlloc, poolTotal);
    const sysTotal = numOr(m.disk_total), sysUsed = numOr(m.disk_used);
    const sysPct = pctOf(sysUsed, sysTotal);
    const rootDisk = disks.find(d => d.system_disk);
    const rootKind = rootDisk ? String(rootDisk.kind || '').toUpperCase() : '';
    const ra = aux.remoteAccess;
    const remoteOn = !!ra?.config?.enabled;
    const ifaces = (aux.net?.interfaces || []).filter(i => i.name !== 'lo');
    const memTotal = numOr(m.mem_total), memUsed = numOr(m.mem_used);
    const memPct = pctOf(memUsed, memTotal);
    const cores = numOr(hw.cpu_cores), threads = numOr(hw.cpu_threads);
    const cpuSpec = [cores ? `${cores} 核心` : '', threads ? `${threads} 线程` : ''].filter(Boolean).join(' · ');

    const hero = `<div class="fn-grid-hero">
      <section class="fn-card fn-device-card" style="--i:0">
        <div class="fn-card-head"><div><p class="fn-card-title" style="margin-bottom:var(--space-1)">${osIcon('i-monitor')}设备信息</p><div class="fn-device-name">${esc(hostName)}</div></div><span class="fn-device-mark">${osIcon('i-server')}</span></div>
        <div><p class="fn-card-title" style="margin-bottom:var(--space-1)">设备 ID</p><div class="fn-device-id">${esc(hw.device_id || '未读取到 /etc/machine-id')}</div></div>
      </section>
      <section class="fn-card" style="--i:1">
        <p class="fn-card-title">${osIcon('i-layers')}系统版本</p>
        <div class="fn-version">LINAS ${esc(version)}</div>
        <div class="fn-kv" style="margin-top:var(--space-2)">
          ${kvRow('内核版本', esc(dash?.kernel || '—'), 'mono')}
          ${kvRow('本次运行时间', esc(m.uptime_secs != null ? fmtUptime(m.uptime_secs) : '—'))}
        </div>
      </section>
      <section class="fn-card" style="--i:2">
        <p class="fn-card-title">${osIcon('i-user')}账户与远程</p>
        <div class="fn-kv">
          ${kvRow('当前账户', esc(ME?.user?.username || '—'))}
          ${kvRow('角色', esc(osRoleText()))}
          ${kvRow('远程访问', remoteOn ? pill('已启用', 'ok') : pill('未开启'))}
        </div>
      </section>
    </div>`;

    const storageCard = `<section class="fn-card" style="--i:3">
      <div class="fn-card-head"><div><h3>存储空间</h3><p>${pools.length} 个存储池 · ${esc(hddLabel)}</p></div><button class="os-btn sm" onclick="osSetSettingsPane('storage')">管理存储</button></div>
      <div class="fn-meter">${ring(poolPct, '已使用')}
        <div class="fn-legend">
          <div class="fn-legend-row"><i></i><span>已用</span><b>${esc(fmtBytes(poolAlloc))}</b></div>
          <div class="fn-legend-row"><i class="dim"></i><span>总容量</span><b>${esc(fmtBytes(poolTotal))}</b></div>
          <div class="fn-legend-row"><i class="dim"></i><span>${esc(hddLabel)}</span><b>${pools.length ? esc(pools.map(p => p.name).slice(0, 3).join(' · ')) : '未创建存储池'}</b></div>
        </div>
      </div>
    </section>`;

    const sysCard = `<section class="fn-card" style="--i:4">
      <div class="fn-card-head"><div><h3>系统安装空间</h3><p>系统盘根分区用量${rootKind ? ` · 硬盘类型 ${esc(rootKind)}` : ''}</p></div></div>
      <div class="fn-meter">${ring(sysPct, '已使用')}
        <div class="fn-legend">
          <div class="fn-legend-row"><i class="${usageTone(sysPct) === 'err' ? 'err' : usageTone(sysPct) === 'warn' ? 'warn' : ''}"></i><span>已用</span><b>${esc(fmtBytes(sysUsed))}</b></div>
          <div class="fn-legend-row"><i class="dim"></i><span>总容量</span><b>${esc(fmtBytes(sysTotal))}</b></div>
          <div class="fn-legend-row"><i class="dim"></i><span>硬盘类型</span><b>${esc(rootKind || '未知')}</b></div>
        </div>
      </div>
    </section>`;

    const hwCard = `<section class="fn-card" style="--i:5">
      <div class="fn-card-head"><div><h3>硬件信息</h3><p>处理器、内存与实时负载</p></div></div>
      <div class="fn-kv">
        ${kvRow('CPU', esc(hw.cpu_model || '未读取到处理器型号'))}
        ${kvRow('核心 / 线程', esc(cpuSpec || '—'))}
        ${kvRow('运行内存', `${esc(fmtBytes(memTotal))}${memTotal ? ` <span style="color:var(--fn-muted);font-weight:550">（已用 ${esc(fmtBytes(memUsed))} · ${pctFmt(memPct)}）</span>` : ''}`)}
        ${kvRow('CPU 使用率', `${esc(m.cpu_pct != null ? m.cpu_pct : '—')}%`)}
        ${kvRow('系统负载', esc((m.load || []).map(v => Number(v).toFixed(2)).join(' · ') || '—'))}
        ${kvRow('温度', m.temperature_c != null ? `${esc(m.temperature_c)} °C` : '未检测到温度传感器')}
      </div>
    </section>`;

    const netRows = ifaces.length ? ifaces.map(i => {
      const v4 = (i.addresses || []).filter(a => String(a.family || '').toLowerCase().includes('4') || /^\d+\.\d+\.\d+\.\d+$/.test(a.address || '')).map(a => a.address).filter(Boolean);
      const v6 = (i.addresses || []).filter(a => String(a.family || '').toLowerCase().includes('6') || (a.address || '').includes(':')) .map(a => a.address).filter(Boolean);
      const side = i.carrier ? pill('已连接', 'ok') : pill('未连接');
      return `<div class="fn-svc"><span class="fn-svc-ico">${osIcon(i.name && String(i.name).startsWith('wl') ? 'i-wifi' : 'i-router')}</span>
        <div class="fn-svc-text"><b>${esc(i.name)}${i.speed ? ` · ${esc(i.speed)} Mb/s` : ''}${i.duplex ? ` · ${esc(i.duplex)}` : ''}${i.mtu ? ` · MTU ${esc(i.mtu)}` : ''}</b>
        <span>IPv4 ${esc(v4.join(', ') || '未分配')} · IPv6 ${esc(v6.join(', ') || '未分配')}${i.mac ? ` · MAC ${esc(i.mac)}` : ''}</span></div>
        <div class="fn-svc-side">${side}</div></div>`;
    }).join('') : `<div class="os-empty">未读取到网络接口（需要网络管理权限或接口不可用）。</div>`;

    const netCard = `<section class="fn-card" style="--i:6">
      <div class="fn-card-head"><div><h3>网络</h3><p>主机 ${esc(aux.net?.hostname || hostName)} · DNS ${esc((aux.net?.dns || []).join(', ') || '自动')}</p></div><button class="os-btn sm" onclick="osOpen('network')">网络与防火墙</button></div>
      ${netRows}
    </section>`;

    return `${hd}<div class="fn-scroll">
      ${aux.dashError ? note(`读取设备状态失败：${esc(aux.dashError)}`, 'warn', 'i-alert-circle') : ''}
      ${hero}
      <div class="fn-grid-2">${storageCard}${sysCard}</div>
      <div class="fn-grid-2">${hwCard}${netCard}</div>
    </div>`;
  }

  /* ---------- 硬盘信息 ---------- */
  function disksPane() {
    const aux = OSK.settingsAux || {};
    const actions = `<button class="os-btn sm" onclick="osOpen('hardware')">硬件与电源</button>`;
    const hd = head('i-database', '硬盘信息', '物理磁盘、健康状态与 SMART 指标', actions);
    if (!osCan(['monitor.read'])) return restricted('i-database', '硬盘信息', '磁盘与 SMART 信息仅对所有者、管理员或运维员开放');
    const disks = aux.disks;
    const health = aux.disksHealth || [];
    if (!disks && !aux.disksError && !aux.disksHealthError) return `${hd}<div class="fn-scroll"><div class="os-empty">正在读取磁盘列表…</div></div>`;
    const list = Array.isArray(disks) ? disks : [];
    const hMap = new Map(health.map(h => [String(h.device || ''), h]));
    const healthyState = s => ['ok', 'good', 'passed', 'healthy'].includes(String(s || '').toLowerCase());
    const badState = s => ['fail', 'failed', 'critical', 'bad'].includes(String(s || '').toLowerCase());
    const abnormal = health.filter(h => h.state && !healthyState(h.state) && !['unknown', 'unavailable'].includes(String(h.state).toLowerCase())).length;
    const kindLabel = k => ({ hdd:'HDD', ssd:'SSD', nvme:'NVMe' }[String(k || '').toLowerCase()] || String(k || '磁盘').toUpperCase());

    const stats = `<div class="fn-stats">
      <div class="fn-stat" style="--i:0"><span>物理磁盘</span><b>${list.length}</b><small>${esc(list.map(d => d.name).slice(0, 6).join(' · ') || '未检测到磁盘')}</small></div>
      <div class="fn-stat" style="--i:1"><span>已加入存储池</span><b>${list.filter(d => d.pool_member).length}</b><small>${list.filter(d => !d.pool_member && !d.system_disk).length} 块空闲可用</small></div>
      <div class="fn-stat" style="--i:2"><span>系统盘</span><b>${list.filter(d => d.system_disk).length}</b><small>${esc(list.filter(d => d.system_disk).map(d => `${d.name} ${kindLabel(d.kind)}`).join(' · ') || '未识别')}</small></div>
      <div class="fn-stat" style="--i:3"><span>健康异常</span><b>${abnormal}</b><small>${health.length ? `已采集 ${health.length} 块盘 SMART` : '尚未采集 SMART 记录'}</small></div>
    </div>`;

    let cards;
    if (list.length) {
      cards = `<div class="fn-grid-2">${list.map((d, i) => {
        const h = hMap.get(String(d.device || '')) ;
        const hp = h ? (healthyState(h.state) ? pill('健康', 'ok') : badState(h.state) ? pill('异常', 'err') : pill(h.state || '未知', 'warn')) : pill('未检测');
        return `<section class="fn-card" style="--i:${i + 4}">
          <div class="fn-card-head"><div><h3>${esc(d.device || d.name)} · ${esc(kindLabel(d.kind))}</h3><p>${esc(d.model || d.vendor || '型号未上报')}</p></div><div class="fn-pill-row">${d.system_disk ? pill('系统盘', 'info') : ''}${d.pool_member ? pill('存储池成员', 'ok') : (d.system_disk ? '' : pill('未使用'))}${hp}</div></div>
          <div class="fn-kv">
            ${kvRow('容量', esc(fmtBytes(d.size_bytes)))}
            ${kvRow('序列号', esc(d.serial || '—'), 'mono')}
            ${kvRow('挂载点', esc((d.mountpoints || []).join(', ') || '未挂载'))}
            ${h ? kvRow('温度', h.temperature_c != null ? `${esc(h.temperature_c)} °C` : '—') : ''}
            ${h ? kvRow('通电时间', h.power_on_hours != null ? `${esc(h.power_on_hours)} 小时` : '—') : ''}
            ${h ? kvRow('重映射 / 待映射扇区', `${esc(h.reallocated_sectors ?? '—')} / ${esc(h.pending_sectors ?? '—')}`) : ''}
            ${h ? kvRow('最近检测', esc(fmtDate(h.checked_at))) : ''}
            ${h?.message ? kvRow('SMART 说明', `<span style="color:var(--fn-muted);font-weight:550">${esc(h.message)}</span>`) : ''}
          </div>
        </section>`;
      }).join('')}</div>`;
    } else {
      cards = emptyBox(aux.disksError ? `读取磁盘列表失败：${aux.disksError}` : '未检测到物理磁盘，或当前环境未暴露 /sys/block 磁盘设备。');
    }
    return `${hd}<div class="fn-scroll">
      ${aux.disksError ? note(`读取磁盘列表失败：${esc(aux.disksError)}`, 'warn', 'i-alert-circle') : ''}
      ${aux.disksHealthError ? note(`读取 SMART 健康记录失败：${esc(aux.disksHealthError)}`, 'warn', 'i-alert-circle') : ''}
      ${stats}${cards}
    </div>`;
  }

  /* ---------- SSH ---------- */
  function sshPane() {
    const aux = OSK.settingsAux || {};
    const actions = `<button class="os-btn sm" onclick="osOpen('security')">安全中心</button>`;
    const hd = head('i-terminal', 'SSH', 'SSH 服务、访问规则与当前会话', actions);
    if (!osCan(['security.manage'])) return restricted('i-terminal', 'SSH', 'SSH 配置与会话仅对所有者或管理员开放');
    const s = aux.ssh;
    if (!s && !aux.sshError) return `${hd}<div class="fn-scroll"><div class="os-empty">正在读取 SSH 服务状态…</div></div>`;
    let serviceCard;
    if (s) {
      serviceCard = `<section class="fn-card" style="--i:0">
        <div class="fn-card-head"><div><h3>SSH 服务</h3><p>控制远程终端与 SFTP 文件传输；修改后立即校验配置并重载 sshd。</p></div>${pill(s.enabled ? '已启用' : '已关闭', s.enabled ? 'ok' : '')}</div>
        <div class="fn-svc"><span class="fn-svc-ico">${osIcon('i-terminal')}</span><div class="fn-svc-text"><b>启用 SSH 服务</b><span>服务状态 ${esc(s.service_state || 'unknown')} · 配置文件 ${esc(s.config_path || '/etc/ssh/sshd_config.d/linas.conf')}</span></div><div class="fn-svc-side">${osSettingsSwitch(!!s.enabled, '启用 SSH 服务', `fnSshSave({enabled:${!s.enabled}})`)}</div></div>
        <div class="fn-svc"><span class="fn-svc-ico">${osIcon('i-hash')}</span><div class="fn-svc-text"><b>监听端口</b><span>默认 22；不能与 Web 管理端和媒体应用端口冲突。</span></div><div class="fn-svc-side"><input id="fn-ssh-port" type="number" min="1" max="65535" step="1" value="${esc(s.port ?? 22)}" aria-label="SSH 端口" class="fn-num lg"><button class="os-btn sm primary" onclick="fnSshSave({port:Number(document.querySelector('#fn-ssh-port').value)})">保存端口</button></div></div>
        <div class="fn-svc"><span class="fn-svc-ico">${osIcon('i-key')}</span><div class="fn-svc-text"><b>密码登录</b><span>关闭后仅允许 SSH 公钥登录，建议保持关闭并配合密钥使用。</span></div><div class="fn-svc-side">${osSettingsSwitch(!!s.password_authentication, 'SSH 密码登录', `fnSshSave({password_authentication:${!s.password_authentication}})`)}</div></div>
      </section>`;
    } else {
      serviceCard = `${aux.sshError ? note(`读取 SSH 状态失败：${esc(aux.sshError)}`, 'err', 'i-alert-circle') : emptyBox('未能读取 SSH 服务状态。')}`;
    }

    const sess = aux.sshSessions;
    let sessBody;
    if (!sess && !aux.sshSessionsError) sessBody = `<div class="os-empty">正在读取 SSH 会话…</div>`;
    else if (aux.sshSessionsError) sessBody = `<div class="os-empty">${esc(aux.sshSessionsError)}</div>`;
    else if (!(sess || []).length) sessBody = `<div class="os-empty">当前没有活动的 SSH 会话${aux.ssh?.port ? `（监听端口 ${esc(aux.ssh.port)}）` : ''}。</div>`;
    else sessBody = sess.map(x => `<div class="fn-svc"><span class="fn-svc-ico">${osIcon('i-user')}</span><div class="fn-svc-text"><b>${esc(x.peer || '未知来源')}</b><span>本地 ${esc(x.local || '—')}${x.user ? ` · 用户 ${esc(x.user)}` : ''}${x.process ? ` · 进程 ${esc(x.process)}` : ''}</span></div><div class="fn-svc-side">${pill('已连接', 'ok')}<button class="os-btn sm" onclick="fnSshDisconnect(${js(x.id)})">断开</button></div></div>`).join('');
    const sessCard = `<section class="fn-card" style="--i:1"><div class="fn-card-head"><div><h3>当前 SSH 会话</h3><p>来自 ss 的已建立 SSH 连接，可直接断开。</p></div></div>${sessBody}</section>`;

    const rules = aux.sshRules;
    let rulesBody;
    if (!rules && !aux.sshRulesError) rulesBody = `<div class="os-empty">正在读取访问规则…</div>`;
    else if (aux.sshRulesError) rulesBody = `<div class="os-empty">${esc(aux.sshRulesError)}</div>`;
    else if (!(rules || []).length) rulesBody = `<div class="os-empty">尚未配置 SSH 访问规则（默认按系统防火墙与账户策略放行）。新增规则请在安全中心 → SSH 访问控制与会话中完成。</div>`;
    else rulesBody = rules.map(r => `<div class="fn-svc"><span class="fn-svc-ico">${osIcon(r.kind === 'deny' ? 'i-badge-x' : 'i-badge-check')}</span><div class="fn-svc-text"><b>${esc(r.kind === 'deny' ? '拒绝' : r.kind === 'allow' ? '允许' : r.kind)} ${esc(r.value)}</b><span>${esc(r.note || '无备注')} · 创建于 ${esc(fmtDate(r.created_at))}</span></div><div class="fn-svc-side"><button class="os-btn sm" onclick="fnSshRuleDel(${js(r.id)})">删除</button></div></div>`).join('');
    const rulesCard = `<section class="fn-card" style="--i:2"><div class="fn-card-head"><div><h3>访问规则</h3><p>按来源地址允许或拒绝 SSH 登录。</p></div><button class="os-btn sm" onclick="osOpen('security')">新增与编辑</button></div>${rulesBody}</section>`;

    return `${hd}<div class="fn-scroll">${aux.sshError ? note(`读取 SSH 状态失败：${esc(aux.sshError)}`, 'warn', 'i-alert-circle') : ''}${serviceCard}${sessCard}${rulesCard}</div>`;
  }
  window.fnSshSave = patch => run(async () => {
    const cur = OSK.settingsAux?.ssh || {};
    const portEl = document.querySelector('#fn-ssh-port');
    const port = patch?.port ?? Number(portEl ? portEl.value : (cur.port ?? 22));
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('SSH 端口必须为 1–65535 的整数');
    await api('/security/ssh', { method:'PUT', body: {
      enabled: patch?.enabled ?? !!cur.enabled,
      port,
      password_authentication: patch?.password_authentication ?? !!cur.password_authentication
    }});
    await loadAux(true);
    return true;
  }, 'SSH 设置已保存');
  window.fnSshDisconnect = sid => run(async () => {
    if (!await uiConfirm('断开该 SSH 会话？对方连接会立即中断。')) return;
    await api(`/security/ssh-sessions/${encodeURIComponent(sid)}/disconnect`, { method:'POST', body:{ confirm:'DISCONNECT SESSION' } });
    await loadAux(true);
  }, 'SSH 会话已断开');
  window.fnSshRuleDel = id => run(async () => {
    if (!await uiConfirm('删除这条 SSH 访问规则？')) return;
    await api(`/security/ssh-access-rules/${encodeURIComponent(id)}`, { method:'DELETE' });
    await loadAux(true);
  }, '访问规则已删除');

  /* ---------- 安全性 ---------- */
  function securityPane() {
    const aux = OSK.settingsAux || {};
    const actions = `<button class="os-btn sm" onclick="fnBaselineRun()">${osIcon('i-check-circle')}基线复检</button><button class="os-btn sm" onclick="osOpen('security')">安全中心</button>`;
    const hd = head('i-shield', '安全性', '安全概览、安全基线、防火墙、SFTP 与访问防护', actions);
    if (!osCan(['security.manage'])) return restricted('i-shield', '安全性', '安全概览与基线仅对所有者或管理员开放');
    const ov = aux.secOverview;
    if (!ov && !aux.secOverviewError) return `${hd}<div class="fn-scroll"><div class="os-empty">正在读取安全概览…</div></div>`;
    let body = '';
    if (aux.secOverviewError) body += note(`读取安全概览失败：${esc(aux.secOverviewError)}`, 'err', 'i-alert-circle');
    if (ov) {
      const sum = ov.summary || {};
      const mfaRate = sum.users_total > 0 ? Math.round(sum.users_mfa / sum.users_total * 100) : 0;
      const fw = ov.firewall || {};
      const cert = ov.certificate || {};
      const ssh = ov.ssh || {};
      const stats = `<div class="fn-stats">
        <div class="fn-stat" style="--i:0"><span>活跃登录会话</span><b>${esc(sum.active_sessions ?? '—')}</b><small>未过期的 Web 会话</small></div>
        <div class="fn-stat" style="--i:1"><span>活跃 API 令牌</span><b>${esc(sum.active_api_tokens ?? '—')}</b><small>${sum.active_api_tokens ? '建议定期轮换与撤销' : '当前没有长期令牌'}</small></div>
        <div class="fn-stat" style="--i:2"><span>MFA 覆盖率</span><b>${esc(mfaRate)}%</b><small>${esc(sum.users_mfa ?? 0)} / ${esc(sum.users_total ?? 0)} 个启用账户</small></div>
        <div class="fn-stat" style="--i:3"><span>24 小时失败操作</span><b>${esc(sum.failed_24h ?? '—')}</b><small>${sum.failed_24h ? '可在审计日志中查看来源' : '无失败记录'}</small></div>
      </div>`;

      const checkTone = st => st === 'pass' ? 'ok' : st === 'warn' ? 'warn' : st === 'fail' ? 'err' : 'info';
      const checkLabel = st => ({ pass:'通过', warn:'注意', fail:'失败', info:'信息' }[st] || st || '未知');
      const checks = (ov.checks || []).map(c => `<div class="fn-svc"><span class="fn-svc-ico">${osIcon(checkTone(c.status) === 'ok' ? 'i-shield-check' : 'i-shield')}</span><div class="fn-svc-text"><b>${esc(c.title || c.id)}</b><span>${esc(c.detail || '')}</span></div><div class="fn-svc-side">${pill(checkLabel(c.status), checkTone(c.status))}</div></div>`).join('') || `<div class="os-empty">没有返回安全检查项。</div>`;

      const certText = cert.not_after ? `${esc(cert.not_after)}${cert.days_remaining != null ? ` <span style="color:var(--fn-muted);font-weight:550">（剩余 ${esc(cert.days_remaining)} 天）</span>` : ''}` : '未读取到证书';
      const protectCard = `<section class="fn-card" style="--i:1">
        <div class="fn-card-head"><div><h3>访问防护</h3><p>SSH、防火墙与 HTTPS 证书的当前状态。</p></div></div>
        <div class="fn-kv">
          ${kvRow('SSH 服务', `${ssh.enabled ? pill('已启用', 'ok') : pill('已关闭')} <span style="color:var(--fn-muted);font-weight:550">端口 ${esc(ssh.port ?? '—')} · 密码登录${ssh.password_authentication ? '开启' : '关闭'}</span>`)}
          ${kvRow('主机防火墙', fw.active ? pill('运行中', 'ok') : fw.configured ? pill('已配置未运行', 'warn') : pill('未配置'))}
          ${kvRow('HTTPS 证书到期', certText)}
        </div>
        <div class="fn-row-actions" style="justify-content:flex-start;margin-top:var(--space-3)"><button class="os-btn sm" onclick="osOpen('network')">防火墙与网络</button><button class="os-btn sm" onclick="osSetSettingsPane('ssh')">SSH 设置</button><button class="os-btn sm" onclick="osOpen('audit')">审计日志</button></div>
      </section>`;

      const checksCard = `<section class="fn-card" style="--i:2"><div class="fn-card-head"><div><h3>安全防护检查</h3><p>来自 /security/overview 的实时检查结果。</p></div></div>${checks}</section>`;

      /* 基线 */
      const bl = aux.secBaseline;
      let blBody;
      if (!bl && !aux.secBaselineError) blBody = `<div class="os-empty">正在运行安全基线检查…</div>`;
      else if (aux.secBaselineError) blBody = `<div class="os-empty">${esc(aux.secBaselineError)}</div>`;
      else {
        const list = bl.checks || [];
        const failed = list.filter(c => c.status !== true && !c.recommendation);
        const shown = (failed.length ? failed : list).slice(0, 10);
        blBody = `<div class="fn-svc"><span class="fn-svc-ico">${osIcon(bl.passed ? 'i-badge-check' : 'i-alert-triangle')}</span><div class="fn-svc-text"><b>${bl.passed ? '全部基线项通过' : `${failed.length} 项未通过`}</b><span>通过 ${esc(bl.passed_count ?? 0)} / ${esc(bl.total ?? list.length)} 项 · 检查于 ${esc(fmtDate(bl.checked_at))}</span></div><div class="fn-svc-side">${pill(bl.passed ? '合规' : '需整改', bl.passed ? 'ok' : 'warn')}</div></div>` +
          shown.map(c => `<div class="fn-svc"><span class="fn-svc-ico">${osIcon(c.status === true ? 'i-check-circle' : 'i-alert-circle')}</span><div class="fn-svc-text"><b>${esc(c.title || c.id)}</b><span>${esc(c.detail || '')}${c.recommendation ? ' · 建议项' : ''}</span></div><div class="fn-svc-side">${pill(c.status === true ? '通过' : (c.recommendation ? '建议' : '未通过'), c.status === true ? 'ok' : (c.recommendation ? 'info' : 'warn'))}</div></div>`).join('');
      }
      const baselineCard = `<section class="fn-card" style="--i:3"><div class="fn-card-head"><div><h3>安全基线</h3><p>内核、SSH、SMB、防火墙、审计与 AppArmor 等加固项。</p></div><button class="os-btn sm" onclick="fnBaselineRun()">重新检查</button></div>${blBody}</section>`;

      /* SFTP 组策略 */
      const sg = aux.sftpGroups;
      let sgBody;
      if (!sg && !aux.sftpGroupsError) sgBody = `<div class="os-empty">正在读取 SFTP 组策略…</div>`;
      else if (aux.sftpGroupsError) sgBody = `<div class="os-empty">${esc(aux.sftpGroupsError)}</div>`;
      else if (!(sg || []).length) sgBody = `<div class="os-empty">尚未配置 SFTP 组策略，SFTP 用户默认受其主目录约束。</div>`;
      else sgBody = sg.map(g => `<div class="fn-svc"><span class="fn-svc-ico">${osIcon('i-folder')}</span><div class="fn-svc-text"><b>${esc(g.group_name)}</b><span>目录 ${esc(g.path)} · ${g.chroot ? 'chroot 隔离' : '不隔离'} · ${g.writable ? '可写' : '只读'}</span></div><div class="fn-svc-side">${g.enabled ? pill('已启用', 'ok') : pill('已停用')}</div></div>`).join('');
      const sftpCard = `<section class="fn-card" style="--i:4"><div class="fn-card-head"><div><h3>SFTP 组策略</h3><p>按用户组限制 SFTP 可见目录与读写权限。</p></div><button class="os-btn sm" onclick="osOpen('security')">管理组策略</button></div>${sgBody}</section>`;

      body += stats + protectCard + checksCard + baselineCard + sftpCard;
    }
    return `${hd}<div class="fn-scroll">${body}</div>`;
  }
  window.fnBaselineRun = () => { const a = OSK.settingsAux || {}; a.secBaseline = null; a.secBaselineAt = 0; OSK.settingsAux = a; loadAux(true); };

  /* ---------- 文件共享协议 ---------- */
  const PROTOCOLS = [
    { key:'smb', name:'SMB / CIFS', service:'smbd', icon:'i-folder', cfg:'smb', desc:'Windows、macOS 与移动端的文件共享，支持签名、加密与多通道。' },
    { key:'nfs', name:'NFS', service:'nfs-server', icon:'i-server', cfg:'nfs', desc:'Linux / Unix 主机之间的文件共享，支持 NFSv4.1 与 NFSv3。' },
    { key:'webdav', name:'WebDAV', service:'linas-webdav.service', icon:'i-globe', cfg:'webdav', desc:'通过 HTTPS 挂载网盘，支持只读模式与请求体上限。' },
    { key:'ftp', name:'FTP', service:'vsftpd.service', icon:'i-cloud', desc:'传统文件传输协议，由共享文件夹的协议类型驱动启停。' },
    { key:'afp', name:'AFP', service:'netatalk.service', icon:'i-share', desc:'旧版 macOS 与 Time Machine 兼容协议。' },
    { key:'rsync', name:'rsync', service:'linas-rsyncd.service', icon:'i-refresh', desc:'rsync 守护进程，用于服务器之间的增量同步。' },
    { key:'iscsi', name:'iSCSI', service:null, icon:'i-database', desc:'块级存储服务，在 iSCSI 存储中配置 Target 与 LUN。' }
  ];
  function protoState(aux, service) {
    if (!service) return null;
    const hit = (aux.protocols || []).find(s => s.name === service);
    return hit ? String(hit.state || 'unknown') : 'unknown';
  }
  function statePill(state) {
    if (state === 'active') return pill('运行中', 'ok');
    if (state === 'inactive' || state === 'failed') return pill(state === 'failed' ? '异常' : '已停止', state === 'failed' ? 'warn' : '');
    if (state === 'unknown' || state == null) return pill('未知');
    return pill(state, 'info');
  }
  function protocolsPane() {
    const aux = OSK.settingsAux || {};
    const actions = `<button class="os-btn sm" onclick="osOpen('shares')">共享服务</button>`;
    const hd = head('i-share', '文件共享协议', 'SMB、NFS、WebDAV、FTP、AFP、rsync 与 iSCSI 的运行状态和关键参数', actions);
    if (!osCan(['monitor.read'])) return restricted('i-share', '文件共享协议', '协议服务状态仅对所有者、管理员或运维员开放');
    if (!aux.protocols && !aux.protocolsError) return `${hd}<div class="fn-scroll"><div class="os-empty">正在读取协议服务状态…</div></div>`;
    const canNet = osCan(['network.manage']);
    const ps = aux.protocolSettings || {};
    const rows = PROTOCOLS.map((p, i) => {
      const st = protoState(aux, p.service);
      const cfg = p.cfg ? ps[p.cfg] : null;
      let detail = '';
      if (p.key === 'smb' && cfg) detail = `签名 ${esc(cfg.signing || '—')} · 加密${cfg.encryption ? '开启' : '关闭'} · 多通道${cfg.multichannel ? '开启' : '关闭'} · Time Machine${cfg.time_machine ? '开启' : '关闭'} · 网络发现${cfg.network_discovery === false ? '关闭' : '开启'}`;
      else if (p.key === 'nfs' && cfg) detail = `NFSv4.1 ${cfg.nfsv4_1 ? '开启' : '关闭'} · NFSv3 ${cfg.nfsv3 ? '开启' : '关闭'} · 允许网段 ${esc((cfg.allowed_cidrs || []).join(', ') || '未限制')}`;
      else if (p.key === 'webdav' && cfg) detail = `${cfg.read_only ? '只读' : '可读写'} · 请求体上限 ${esc(fmtBytes(cfg.request_body_limit_bytes))} · 空闲超时 ${esc(cfg.idle_timeout_seconds ?? '—')} 秒`;
      const switchHtml = (cfg && canNet)
        ? osSettingsSwitch(!!cfg.enabled, `${p.name} 开关`, `fnProtoToggle(${js(p.key)},${!cfg.enabled})`)
        : '';
      const side = p.key === 'iscsi'
        ? `<button class="os-btn sm" onclick="osOpen('iscsi')">管理 iSCSI</button>`
        : `<button class="os-btn sm" onclick="osOpen('shares')">共享列表</button>`;
      return `<div class="fn-svc" style="animation:fnRise .32s var(--fn-ease) both;animation-delay:${i * 24}ms">
        <span class="fn-svc-ico">${osIcon(p.icon)}</span>
        <div class="fn-svc-text"><b>${esc(p.name)}${cfg ? (cfg.enabled ? '' : ' · 已关闭') : ''}</b><span>${esc(p.desc)}${detail ? `<br>${detail}` : ''}</span></div>
        <div class="fn-svc-side">${statePill(st)}${switchHtml}${side}</div>
      </div>`;
    }).join('');
    return `${hd}<div class="fn-scroll">
      ${aux.protocolsError ? note(`读取协议服务状态失败：${esc(aux.protocolsError)}`, 'warn', 'i-alert-circle') : ''}
      ${aux.protocolSettingsError ? note(`读取协议参数失败：${esc(aux.protocolSettingsError)}`, 'warn', 'i-alert-circle') : ''}
      ${!canNet && osCan(['monitor.read']) ? note('当前账户为只读权限：可查看协议状态与参数，开关与参数修改需要网络管理权限。', '', 'i-lock') : ''}
      <section class="fn-card" style="--i:0"><div class="fn-card-head"><div><h3>协议服务</h3><p>服务状态来自 systemd；SMB / NFS / WebDAV 的开关与全局参数直接写入协议配置并重载服务。</p></div></div>${rows}</section>
      <section class="fn-card" style="--i:1"><div class="fn-card-head"><div><h3>共享文件夹</h3><p>${aux.shares ? `已配置 ${esc(aux.shares.length)} 个共享文件夹` : '共享文件夹列表与权限在共享服务中维护'}</p></div><button class="os-btn sm" onclick="osOpen('shares')">打开共享服务</button></div></section>
    </div>`;
  }
  window.fnProtoToggle = (proto, enabled) => run(async () => {
    await api(`/shares/protocol/${encodeURIComponent(proto)}/settings`, { method:'PUT', body:{ enabled: !!enabled } });
    await loadAux(true);
  }, '协议设置已保存');

  /* ---------- 通知设置 ---------- */
  function notificationsPane() {
    const aux = OSK.settingsAux || {};
    const actions = `<button class="os-btn sm" onclick="osOpen('alerts')">告警中心</button>`;
    const hd = head('i-bell', '通知设置', '通知渠道、最近投递与告警规则概览', actions);
    if (!osCan(['monitor.read'])) return restricted('i-bell', '通知设置', '通知与告警配置仅对所有者、管理员或运维员开放');
    const n = aux.notifications;
    if (!n && !aux.notificationsError) return `${hd}<div class="fn-scroll"><div class="os-empty">正在读取通知配置…</div></div>`;
    const channels = n?.items || [];
    const events = n?.events || [];
    const rules = Array.isArray(aux.alertRules) ? aux.alertRules : [];
    const canTest = osCan(['security.manage']);
    const stats = `<div class="fn-stats">
      <div class="fn-stat" style="--i:0"><span>通知渠道</span><b>${channels.length}</b><small>${channels.filter(c => c.enabled !== false).length} 个已启用</small></div>
      <div class="fn-stat" style="--i:1"><span>告警规则</span><b>${aux.alertRules ? rules.length : '—'}</b><small>${aux.alertRules ? `${rules.filter(r => r.enabled).length} 条启用 · ${rules.filter(r => r.builtin).length} 条内置` : (aux.alertRulesError || '读取中')}</small></div>
      <div class="fn-stat" style="--i:2"><span>最近投递</span><b>${events.length}</b><small>${events.filter(x => x.status === 'sent' || x.status === 'success').length} 条成功</small></div>
      <div class="fn-stat" style="--i:3"><span>投递失败</span><b>${events.filter(x => x.status === 'failed' || x.error).length}</b><small>可在告警中心重试</small></div>
    </div>`;

    const kindLabel = k => ({ email:'邮件', webhook:'Webhook', wecom:'企业微信', dingtalk:'钉钉', feishu:'飞书', lark:'飞书', telegram:'Telegram', generic:'通用' }[String(k || '').toLowerCase()] || String(k || '渠道'));
    let channelBody;
    if (aux.notificationsError) channelBody = `<div class="os-empty">${esc(aux.notificationsError)}</div>`;
    else if (!channels.length) channelBody = `<div class="os-empty">尚未配置通知渠道。在告警中心新增邮件、Webhook 或即时通讯渠道后，告警与系统事件会按最低级别投递。</div>`;
    else channelBody = channels.map(c => `<div class="fn-svc"><span class="fn-svc-ico">${osIcon('i-bell')}</span><div class="fn-svc-text"><b>${esc(c.name || c.id)}</b><span>${esc(kindLabel(c.kind))} · 最低级别 ${esc(c.min_severity || '—')}${c.last_test_at ? ` · 最近测试 ${esc(fmtDate(c.last_test_at))}${c.last_test_ok === false ? '（失败）' : c.last_test_ok === true ? '（通过）' : ''}` : ''}</span></div><div class="fn-svc-side">${c.enabled !== false ? pill('已启用', 'ok') : pill('已停用')}${canTest ? `<button class="os-btn sm" onclick="fnNotifyTest(${js(c.id)})">发送测试</button>` : ''}</div></div>`).join('');
    const channelCard = `<section class="fn-card" style="--i:0"><div class="fn-card-head"><div><h3>通知渠道</h3><p>系统事件与告警的投递通道。</p></div><button class="os-btn sm" onclick="osOpen('alerts')">管理渠道</button></div>${channelBody}</section>`;

    let eventBody;
    if (!events.length) eventBody = `<div class="os-empty">暂无通知投递记录。</div>`;
    else eventBody = events.slice(0, 8).map(x => {
      const ok = x.status === 'sent' || x.status === 'success';
      const bad = x.status === 'failed' || !!x.error;
      return `<div class="fn-svc"><span class="fn-svc-ico">${osIcon(bad ? 'i-bell-off' : 'i-bell-ring')}</span><div class="fn-svc-text"><b>${esc(x.title || '系统通知')}</b><span>${esc(x.severity || '—')} · ${esc(fmtDate(x.created_at || x.sent_at))}${x.error ? ` · ${esc(x.error)}` : ''}</span></div><div class="fn-svc-side">${pill(ok ? '已发送' : bad ? '失败' : (x.status || '待发送'), ok ? 'ok' : bad ? 'err' : 'warn')}</div></div>`;
    }).join('');
    const eventCard = `<section class="fn-card" style="--i:1"><div class="fn-card-head"><div><h3>最近投递记录</h3><p>最近 8 条通知事件${events.length > 8 ? `（共 ${events.length} 条）` : ''}。</p></div></div>${eventBody}</section>`;

    let ruleBody;
    if (aux.alertRulesError) ruleBody = `<div class="os-empty">${esc(aux.alertRulesError)}</div>`;
    else if (!rules.length) ruleBody = `<div class="os-empty">尚未配置告警规则。</div>`;
    else ruleBody = rules.slice(0, 8).map(r => {
      const cond = r.threshold_min != null || r.threshold_max != null
        ? `范围 ${r.threshold_min ?? '−∞'} ~ ${r.threshold_max ?? '+∞'}`
        : `${r.operator || ''} ${r.threshold ?? ''}`.trim();
      return `<div class="fn-svc"><span class="fn-svc-ico">${osIcon(r.enabled ? 'i-activity' : 'i-moon')}</span><div class="fn-svc-text"><b>${esc(r.name || r.id)}</b><span>${esc(r.metric)} ${esc(cond)} · 持续 ${esc(r.duration_seconds ?? 60)} 秒 · 级别 ${esc(r.severity || '—')}${r.builtin ? ' · 内置' : ''}</span></div><div class="fn-svc-side">${r.enabled ? pill('已启用', 'ok') : pill('已停用')}</div></div>`;
    }).join('');
    const ruleCard = `<section class="fn-card" style="--i:2"><div class="fn-card-head"><div><h3>告警规则</h3><p>内置与自定义阈值规则${rules.length > 8 ? `，显示前 8 条（共 ${rules.length} 条）` : ''}。</p></div><button class="os-btn sm" onclick="osOpen('alerts')">管理规则</button></div>${ruleBody}</section>`;

    return `${hd}<div class="fn-scroll">${aux.notificationsError ? note(`读取通知配置失败：${esc(aux.notificationsError)}`, 'warn', 'i-alert-circle') : ''}${stats}${channelCard}${eventCard}${ruleCard}</div>`;
  }
  window.fnNotifyTest = id => run(async () => {
    const r = await api(`/notifications/${encodeURIComponent(id)}/test`, { method:'POST' });
    if (r && r.ok === false) throw new Error(r.error || '通知测试失败');
    osToast(`测试通知已发送${r?.test_ms != null ? `（${r.test_ms} ms）` : ''}`, 'ok');
    await loadAux(true);
  });

  /* ---------- UPS 管理 ---------- */
  function upsPane() {
    const aux = OSK.settingsAux || {};
    const actions = `<button class="os-btn sm" onclick="osOpen('hardware')">硬件与电源</button>`;
    const hd = head('i-power', 'UPS 管理', '不间断电源状态、市电中断关机策略与断电演练', actions);
    if (!osCan(['monitor.read'])) return restricted('i-power', 'UPS 管理', 'UPS 状态仅对所有者、管理员或运维员开放');
    const list = aux.ups;
    if (!list && !aux.upsError) return `${hd}<div class="fn-scroll"><div class="os-empty">正在读取 UPS 设备…</div></div>`;
    if (aux.upsError) return `${hd}<div class="fn-scroll">${note(`读取 UPS 设备失败：${esc(aux.upsError)}`, 'err', 'i-alert-circle')}</div>`;
    if (!list.length) return `${hd}<div class="fn-scroll">
      <section class="fn-card" style="--i:0"><div class="fn-card-head"><div><h3>尚未接入 UPS</h3><p>支持两类接入方式：sysfs 电池设备（/sys/class/power_supply）或 NUT 驱动（usbhid-ups、nutdrv_qx 等）。接入后在“硬件与电源”中登记并配置停电关机策略。</p></div>${pill('未配置')}</div>
      <div class="fn-row-actions" style="justify-content:flex-start"><button class="os-btn sm primary" onclick="osOpen('hardware')">前往硬件与电源</button></div></section>
    </div>`;
    const canCfg = osCan(['system.manage']);
    const cards = list.map((u, i) => {
      const online = u.online === true;
      const offline = u.online === false;
      const pct = u.battery_percent != null ? Number(u.battery_percent) : null;
      const batteryTone = pct == null ? '' : pct <= 20 ? ' err' : pct <= 40 ? ' warn' : '';
      const stateCls = online ? 'ok' : offline ? 'err' : 'warn';
      const stateTxt = u.state || (online ? '在线' : offline ? '电池供电' : '状态未知');
      const batteryRing = `<div class="fn-ring${batteryTone}" style="--pct:${pct == null ? 0 : clampPct(pct)}" role="img" aria-label="UPS 电量 ${pct == null ? '未知' : pct + '%'}"><div class="fn-ring-in"><b>${pct == null ? '—' : `${pct}%`}</b><small>电量</small></div></div>`;
      return `<section class="fn-card" style="--i:${i}">
        <div class="fn-card-head"><div><h3>${esc(u.name || u.id)}</h3><p>${esc(String(u.source || 'sysfs').toUpperCase())}${u.nut_name ? ` · NUT ${esc(u.nut_name)}${u.nut_driver ? `（${esc(u.nut_driver)}）` : ''}` : ` · ${esc(u.sysfs_path || '')}`}</p></div><div class="fn-pill-row">${pill(stateTxt, stateCls)}${u.error ? pill('读取异常', 'err') : ''}</div></div>
        <div class="fn-meter" style="margin-bottom:var(--space-3)">${batteryRing}
          <div class="fn-legend">
            <div class="fn-legend-row"><i class="${online ? '' : 'err'}"></i><span>供电状态</span><b>${online ? '市电在线' : offline ? '电池供电中' : '无法判定'}</b></div>
            <div class="fn-legend-row"><i class="dim"></i><span>预计续航</span><b>${esc(duration(u.runtime_seconds))}</b></div>
            <div class="fn-legend-row"><i class="dim"></i><span>原始状态</span><b>${esc(u.status || '—')}</b></div>
          </div>
        </div>
        <div class="fn-kv">
          ${kvRow('市电中断后自动关机', canCfg ? osSettingsSwitch(!!u.shutdown_on_battery, '市电中断后自动关机', `fnUpsPolicy(${js(u.id)},{shutdown_on_battery:${!u.shutdown_on_battery}})`) : (u.shutdown_on_battery ? '已开启' : '已关闭'))}
          ${kvRow('延迟关机（分钟）', canCfg ? `<input id="fn-ups-min-${esc(u.id)}" type="number" min="1" max="1440" value="${esc(u.shutdown_after_minutes ?? 5)}" aria-label="延迟关机分钟" class="fn-num">` : esc(u.shutdown_after_minutes ?? '—'))}
          ${kvRow('电量低于（%）关机', canCfg ? `<input id="fn-ups-pct-${esc(u.id)}" type="number" min="5" max="95" value="${esc(u.shutdown_at_percent ?? 30)}" aria-label="低电量关机百分比" class="fn-num">` : esc(u.shutdown_at_percent ?? '—'))}
          ${kvRow('当前决策', u.would_shutdown ? pill('满足关机条件', 'err') : pill('保持运行', 'ok'))}
          ${kvRow('决策说明', esc(u.decision_reason || '—'), 'dim')}
          ${u.last_event_at ? kvRow('最近事件', esc(fmtDate(u.last_event_at))) : ''}
          ${u.last_action ? kvRow('最近动作', esc(u.last_action), 'dim') : ''}
          ${u.on_battery_since ? kvRow('电池供电开始', esc(fmtDate(u.on_battery_since))) : ''}
        </div>
        ${canCfg ? `<div class="fn-row-actions" style="margin-top:var(--space-3);justify-content:flex-start">
          <button class="os-btn sm primary" onclick="fnUpsApply(${js(u.id)})">保存策略</button>
          <button class="os-btn sm" onclick="fnUpsTest(${js(u.id)})">${osIcon('i-activity')}断电演练</button>
          <button class="os-btn sm" onclick="osOpen('hardware')">设备管理</button>
        </div>` : note('当前账户为只读权限：查看 UPS 状态需要运维员及以上，修改策略需要系统管理权限。', '', 'i-lock')}
      </section>`;
    }).join('');
    return `${hd}<div class="fn-scroll">${note('断电演练只执行关机决策逻辑并返回结果，不会真正关闭设备。', '', 'i-info')}${cards}</div>`;
  }
  window.fnUpsPolicy = (id, patch) => window.fnUpsApply(id, patch);
  window.fnUpsApply = (id, patch) => run(async () => {
    const list = OSK.settingsAux?.ups || [];
    const u = list.find(x => x.id === id);
    if (!u) throw new Error('未找到该 UPS 设备，请刷新后重试');
    const minEl = document.querySelector(`#fn-ups-min-${CSS.escape(id)}`);
    const pctEl = document.querySelector(`#fn-ups-pct-${CSS.escape(id)}`);
    const body = {
      name: u.name || 'UPS',
      source: u.source || 'sysfs',
      shutdown_on_battery: patch?.shutdown_on_battery ?? !!u.shutdown_on_battery,
      shutdown_after_minutes: patch?.shutdown_after_minutes ?? (minEl ? Number(minEl.value) : Number(u.shutdown_after_minutes ?? 5)),
      shutdown_at_percent: patch?.shutdown_at_percent ?? (pctEl ? Number(pctEl.value) : Number(u.shutdown_at_percent ?? 30))
    };
    if (body.source === 'nut') { body.nut_name = u.nut_name; body.nut_driver = u.nut_driver; }
    if (!Number.isInteger(body.shutdown_after_minutes) || body.shutdown_after_minutes < 1 || body.shutdown_after_minutes > 1440) throw new Error('延迟关机时间必须在 1–1440 分钟之间');
    if (!Number.isInteger(body.shutdown_at_percent) || body.shutdown_at_percent < 5 || body.shutdown_at_percent > 95) throw new Error('关机电量阈值必须在 5%–95% 之间');
    await api(`/system/ups/${encodeURIComponent(id)}`, { method:'PUT', body });
    await loadAux(true);
  }, 'UPS 策略已保存');
  window.fnUpsTest = id => run(async () => {
    const r = await api(`/system/ups/${encodeURIComponent(id)}/test`, { method:'POST', body:{ simulate_on_battery:true } });
    const verdict = r?.would_shutdown ? '将触发关机' : '不会关机';
    osToast(`断电演练完成：${r?.state || '—'} · ${verdict}${r?.reason ? `（${r.reason}）` : ''}`, r?.would_shutdown ? 'warn' : 'ok');
    await loadAux(true);
  });

  /* ---------- 远程访问 ---------- */
  function remotePane() {
    const aux = OSK.settingsAux || {};
    const actions = `<button class="os-btn sm" onclick="osOpen('remote')">远程访问管理</button><button class="os-btn sm" onclick="osOpen('ddns')">DDNS 与证书</button>`;
    const hd = head('i-key', '远程访问', '内网穿透中继、UPnP 端口转发、DDNS 与 HTTPS 证书', actions);
    const ra = aux.remoteAccess;
    if (!ra && !aux.remoteAccessError) return `${hd}<div class="fn-scroll"><div class="os-empty">正在读取远程访问状态…</div></div>`;
    const cfg = ra?.config || {};
    const ddns = Array.isArray(aux.ddns) ? aux.ddns : (aux.ddns?.items || []);
    const certInfo = aux.certs?.certificate || '';
    const notAfter = (certInfo.match(/notAfter=(.+)/) || [])[1];
    const stats = `<div class="fn-stats">
      <div class="fn-stat" style="--i:0"><span>远程访问</span><b>${cfg.enabled ? '已启用' : '未开启'}</b><small>${cfg.enabled ? '通过中继或直连访问本机' : '开启前请先确认账号与中继配置'}</small></div>
      <div class="fn-stat" style="--i:1"><span>中继服务</span><b>${esc(ra?.service || '未知').toUpperCase()}</b><small>${cfg.relay_host ? `${cfg.relay_host}:${cfg.relay_port || 22}` : '未配置中继主机'}</small></div>
      <div class="fn-stat" style="--i:2"><span>UPnP 端口转发</span><b>${esc(ra?.port_forwards ?? 0)}</b><small>${ra?.direct?.upnp ? '直连可用' : '未建立直连映射'}</small></div>
      <div class="fn-stat" style="--i:3"><span>DDNS 记录</span><b>${ddns.length}</b><small>${esc(ddns.filter(d => d.enabled !== false).map(d => d.domain).slice(0, 2).join(' · ') || '未配置域名')}</small></div>
    </div>`;
    const raCard = `<section class="fn-card" style="--i:4">
      <div class="fn-card-head"><div><h3>中继配置</h3><p>反向 SSH 隧道中继，用于在 NAT 后安全访问本机。</p></div>${pill(cfg.enabled ? '已启用' : '未启用', cfg.enabled ? 'ok' : '')}</div>
      <div class="fn-kv">
        ${kvRow('中继主机', esc(cfg.relay_host || '未配置'), 'mono')}
        ${kvRow('中继端口 / 远程端口', `${esc(cfg.relay_port ?? 22)} / ${esc(cfg.relay_remote_port || '自动分配')}`)}
        ${kvRow('本地服务端口', esc(cfg.local_port ?? 8666))}
        ${kvRow('中继传输开关', cfg.enable_relay ? pill('已启用', 'ok') : pill('已关闭'))}
        ${kvRow('直连状态', `${ra?.direct?.upnp ? pill('UPnP 就绪', 'ok') : pill('UPnP 不可用')} ${ra?.direct?.ddns ? pill('DDNS 就绪', 'ok') : pill('DDNS 未配置')}`)}
        ${kvRow('中继公钥', ra?.public_key ? `<span class="mono" style="font-size:11px;overflow-wrap:anywhere">${esc(ra.public_key)}</span>` : '未生成')}
      </div>
      <div class="fn-row-actions" style="justify-content:flex-start;margin-top:var(--space-3)"><button class="os-btn sm" onclick="${osCan(['network.manage']) ? `osOpen('remote')` : ''}" ${osCan(['network.manage']) ? '' : 'disabled'}>修改中继配置</button></div>
    </section>`;
    let ddnsBody;
    if (aux.ddnsError) ddnsBody = `<div class="os-empty">${esc(aux.ddnsError)}</div>`;
    else if (!ddns.length) ddnsBody = `<div class="os-empty">尚未配置 DDNS，无法通过固定域名访问本机。</div>`;
    else ddnsBody = ddns.map(d => `<div class="fn-svc"><span class="fn-svc-ico">${osIcon('i-globe')}</span><div class="fn-svc-text"><b>${esc(d.domain)}</b><span>${esc(String(d.provider || '').toUpperCase())} · 最近 IP ${esc(d.last_ip || '未更新')}${d.last_update_at ? ` · ${esc(fmtDate(d.last_update_at))}` : ''}</span></div><div class="fn-svc-side">${d.enabled !== false ? pill('已启用', 'ok') : pill('已停用')}</div></div>`).join('');
    const ddnsCard = `<section class="fn-card" style="--i:5"><div class="fn-card-head"><div><h3>DDNS 动态域名</h3><p>域名解析随公网 IP 自动更新。</p></div><button class="os-btn sm" onclick="osOpen('ddns')">管理 DDNS</button></div>${ddnsBody}</section>`;
    const certCard = `<section class="fn-card" style="--i:6"><div class="fn-card-head"><div><h3>HTTPS 证书</h3><p>由 linas-tls-init 托管的 Web 管理端证书。</p></div><button class="os-btn sm" onclick="osOpen('ddns')">安装/更新证书</button></div>
      <div class="fn-kv">${kvRow('到期时间', esc(notAfter || (aux.certsError ? '读取失败' : '未读取到证书信息')), notAfter ? 'mono' : 'dim')}${kvRow('托管方式', esc(aux.certs?.managed || 'linas-tls-init'))}</div>
    </section>`;
    return `${hd}<div class="fn-scroll">${aux.remoteAccessError ? note(`读取远程访问失败：${esc(aux.remoteAccessError)}`, 'warn', 'i-alert-circle') : ''}${aux.certsError ? note(`读取证书信息失败：${esc(aux.certsError)}`, 'warn', 'i-alert-circle') : ''}${stats}${raCard}${ddnsCard}${certCard}</div>`;
  }

  /* ---------- 应用 ---------- */
  function appsPane() {
    const aux = OSK.settingsAux || {};
    const actions = `<button class="os-btn sm primary" onclick="osOpen('compose')">应用中心</button>`;
    const hd = head('i-grid', '应用', '应用中心入口、已部署应用、虚拟机与运行治理', actions);
    const appData = aux.appsList;
    const vmData = aux.vmsList;
    const apps = appData?.items || [];
    const vms = vmData?.items || [];
    const runningApps = apps.filter(a => a.status?.running || a.status?.state === 'running').length;
    const runningVms = vms.filter(v => String(v.state || '').toLowerCase() === 'running').length;
    const stats = `<div class="fn-stats">
      <div class="fn-stat" style="--i:0"><span>已部署应用</span><b>${appData ? apps.length : '—'}</b><small>${appData ? `${runningApps} 个运行中 · Docker ${appData.docker_available ? '可用' : '未就绪'}` : (aux.appsListError || '需要容器管理权限')}</small></div>
      <div class="fn-stat" style="--i:1"><span>虚拟机</span><b>${vmData ? vms.length : '—'}</b><small>${vmData ? `${runningVms} 台运行中 · KVM ${vmData.kvm_available ? '可用' : '不可用'}` : (aux.vmsListError || '需要虚拟机权限')}</small></div>
      <div class="fn-stat" style="--i:2"><span>应用中心</span><b>模板</b><small>Compose 模板与一键部署</small></div>
      <div class="fn-stat" style="--i:3"><span>硬件加速</span><b>直通</b><small>GPU 转码与设备分配</small></div>
    </div>`;
    const entries = [
      { id:'compose', name:'应用中心', icon:'i-store', desc:'模板与一键部署', tone:'' },
      { id:'apps', name:'Docker 应用', icon:'i-container', desc:'容器部署与启停', tone:'' },
      { id:'vms', name:'虚拟机', icon:'i-monitor', desc:'KVM 虚拟机与 VNC', tone:'' },
      { id:'downloads', name:'下载器', icon:'i-download', desc:'离线下载与任务', tone:'' },
      { id:'ai', name:'AI 与 OCR', icon:'i-sparkles', desc:'文字识别与向量检索', tone:'info' },
      { id:'k8s', name:'Kubernetes', icon:'i-layers', desc:'k3s 集群与工作负载', tone:'info' },
      { id:'tasks', name:'定时任务', icon:'i-clock', desc:'计划任务与触发记录', tone:'' },
      { id:'hardware', name:'硬件与电源', icon:'i-cpu', desc:'加速器、风扇与 UPS', tone:'warn' },
      { id:'logs', name:'日志与运维', icon:'i-terminal', desc:'系统日志与诊断', tone:'' }
    ];
    const grid = `<div class="fn-app-grid" style="margin-bottom:var(--space-3)">${entries.map((e, i) => {
      const app = (typeof osApp === 'function' ? osApp(e.id) : null);
      const allowed = app ? osAllowed(app) : true;
      return `<button class="fn-app-card" style="--i:${i}" data-tone="${e.tone}" ${allowed ? `onclick="osOpen(${js(e.id)})"` : 'disabled aria-disabled="true" title="当前账户无权限"'}>
        <span class="fn-app-ico">${osIcon(e.icon)}</span>
        <span class="fn-app-text"><b>${esc(e.name)}</b><span>${esc(allowed ? e.desc : '当前账户无权限')}</span></span>
        <span class="fn-pill${allowed ? ' info' : ''}">${allowed ? '打开' : '受限'}</span>
      </button>`;
    }).join('')}</div>`;

    const stateTxt = s => ({ running:'运行中', stopped:'已停止', paused:'已暂停', exited:'已退出', created:'已创建', missing:'未部署', docker_unavailable:'Docker 未就绪', starting:'启动中', restarting:'重启中' }[String(s || '').toLowerCase()] || s || '未知');
    const stateCls = s => ({ running:'ok', starting:'warn', restarting:'warn', paused:'warn', exited:'', stopped:'', created:'info', missing:'err', docker_unavailable:'warn' }[String(s || '').toLowerCase()] || '');
    let appBody;
    if (!appData && !aux.appsListError) appBody = `<div class="os-empty">正在读取已部署应用…</div>`;
    else if (aux.appsListError) appBody = `<div class="os-empty">${esc(aux.appsListError)}</div>`;
    else if (!apps.length) appBody = `<div class="os-empty">尚未部署应用。可在应用中心选择模板或前往 Docker 应用手动创建。</div>`;
    else appBody = apps.slice(0, 8).map(a => {
      const st = a.status?.state || (a.status?.running ? 'running' : '');
      return `<div class="fn-svc"><span class="fn-svc-ico">${osIcon('i-container')}</span><div class="fn-svc-text"><b>${esc(a.name || a.id)}</b><span>${esc(a.image || '镜像未记录')}${a.enabled === false ? ' · 已停用' : ''}</span></div><div class="fn-svc-side">${pill(stateTxt(st), stateCls(st))}<button class="os-btn sm" onclick="osOpen('apps')">管理</button></div></div>`;
    }).join('');
    const appCard = `<section class="fn-card" style="--i:9"><div class="fn-card-head"><div><h3>已部署应用</h3><p>${appData ? `${apps.length} 个容器化应用${apps.length > 8 ? '，显示前 8 个' : ''}` : '容器化应用的运行状态'}。</p></div><button class="os-btn sm" onclick="osOpen('apps')">打开 Docker 应用</button></div>${appBody}</section>`;

    let vmBody;
    if (!vmData && !aux.vmsListError) vmBody = `<div class="os-empty">正在读取虚拟机…</div>`;
    else if (aux.vmsListError) vmBody = `<div class="os-empty">${esc(aux.vmsListError)}</div>`;
    else if (!vms.length) vmBody = `<div class="os-empty">尚未创建虚拟机。可在虚拟机页面新建并分配 CPU、内存、磁盘与 ISO。</div>`;
    else vmBody = vms.slice(0, 6).map(v => `<div class="fn-svc"><span class="fn-svc-ico">${osIcon('i-monitor')}</span><div class="fn-svc-text"><b>${esc(v.name || v.id)}</b><span>${esc(v.vcpus ?? '—')} vCPU · ${esc(v.memory_mb ?? '—')} MB · ${esc(v.disk_gb ?? '—')} GB${v.os_type ? ` · ${esc(v.os_type)}` : ''}</span></div><div class="fn-svc-side">${pill(stateTxt(v.state), stateCls(v.state))}<button class="os-btn sm" onclick="osOpen('vms')">管理</button></div></div>`).join('');
    const vmCard = `<section class="fn-card" style="--i:10"><div class="fn-card-head"><div><h3>虚拟机</h3><p>${vmData ? `${vms.length} 台虚拟机${vms.length > 6 ? '，显示前 6 台' : ''}` : 'KVM 虚拟机运行状态'}。</p></div><button class="os-btn sm" onclick="osOpen('vms')">打开虚拟机</button></div>${vmBody}</section>`;

    return `${hd}<div class="fn-scroll">${aux.appsListError && !appData ? note(`读取应用列表失败：${esc(aux.appsListError)}`, 'warn', 'i-alert-circle') : ''}${aux.vmsListError && !vmData ? note(`读取虚拟机列表失败：${esc(aux.vmsListError)}`, 'warn', 'i-alert-circle') : ''}${stats}${grid}${appCard}${vmCard}</div>`;
  }

  /* ---------- 扩展加载：既有辅助数据 + fnOS 页面所需数据 ---------- */
  async function loadAux(force = false) {
    const cur = OSK.settingsAux || {};
    const needBaseline = OSK.settingsPane === 'security' && osCan(['security.manage']) && (force || !cur.secBaseline || Date.now() - (cur.secBaselineAt || 0) > 60000);
    if (!force && !needBaseline && cur.loadedAt && Date.now() - cur.loadedAt < 15000) return;
    if (OSK._fnAuxLoading) return;
    OSK._fnAuxLoading = true;
    try {
      if (ORIGINAL_LOAD_AUX) { try { await ORIGINAL_LOAD_AUX(force); } catch (_) { /* 原有加载失败时仍继续加载扩展项 */ } }
      const aux = { ...(OSK.settingsAux || {}) };
      const jobs = [];
      const get = (key, errKey, path, map) => jobs.push(
        api(path).then(r => { aux[key] = map ? map(r) : r; aux[errKey] = null; })
          .catch(e => { if (aux[key] === undefined) aux[key] = null; aux[errKey] = e?.message || String(e); })
      );
      get('dash', 'dashError', '/dashboard/overview');
      if (osCan(['monitor.read'])) {
        get('disks', 'disksError', '/storage/disks', r => r.items || []);
        get('disksHealth', 'disksHealthError', '/storage/disks/health', r => r.items || []);
        get('ups', 'upsError', '/system/ups', r => r.items || []);
        get('notifications', 'notificationsError', '/notifications');
        get('deliveries', 'deliveriesError', '/notifications/deliveries', r => r.items || []);
        get('alertRules', 'alertRulesError', '/alerts/rules', r => r.items || []);
      }
      if (osCan(['security.manage'])) {
        get('ssh', 'sshError', '/security/ssh');
        get('sshSessions', 'sshSessionsError', '/security/ssh-sessions', r => r.items || []);
        get('sshRules', 'sshRulesError', '/security/ssh-access-rules', r => r.items || []);
        get('secOverview', 'secOverviewError', '/security/overview');
        get('sftpGroups', 'sftpGroupsError', '/security/sftp-groups', r => r.items || []);
        if (needBaseline) get('secBaseline', 'secBaselineError', '/security/baseline');
      }
      if (osCan(['shares.manage'])) get('protocolSettings', 'protocolSettingsError', '/shares/protocol/settings');
      if (osCan(['network.manage']) || osCan(['monitor.read'])) get('ddns', 'ddnsError', '/ddns', r => r.items || []);
      if (osCan(['network.manage'])) get('certs', 'certsError', '/network/certificates');
      if (osCan(['apps.manage', 'apps.operate'])) get('appsList', 'appsListError', '/apps');
      if (osCan(['vms.manage', 'vms.operate'])) get('vmsList', 'vmsListError', '/vms');
      await Promise.all(jobs);
      if (aux.secBaseline && needBaseline) aux.secBaselineAt = Date.now();
      aux.loadedAt = Date.now();
      OSK.settingsAux = aux;
    } finally {
      OSK._fnAuxLoading = false;
    }
    if (OSK.windows.some(w => w.id === 'settings')) window.osRefreshNative?.('settings');
  }
  window.osLoadSettingsAux = loadAux;

  /* ---------- 设置窗口外壳 ---------- */
  function renderSettings() {
    const activeId = PANES.some(p => p.id === OSK.settingsPane) ? OSK.settingsPane : 'device';
    const active = PANES.find(p => p.id === activeId);
    const version = window._LINAS_SETUP?.version || OSK.settingsAux?.update?.version || '0.1.0';
    const hostName = window._LINAS_SETUP?.hostname || OSK.settingsAux?.dash?.hostname || location.hostname;
    const btn = p => `<button class="os-settings-nav-btn${p.id === activeId ? ' active' : ''}" data-pane="${p.id}" data-kw="${esc((p.name + ' ' + p.desc + ' ' + (p.kw || '')).toLowerCase())}" onclick="osSetSettingsPane(${js(p.id)})" title="${esc(p.desc)}">${osIcon(p.icon)}<span><b>${esc(p.name)}</b></span>${osIcon('i-chevron-right')}</button>`;
    const core = PANES.filter(p => !p.personal);
    const personal = PANES.filter(p => p.personal);
    const nav = `<nav class="os-settings-nav" aria-label="设置分类">
      <div class="fn-nav-group">${core.map(btn).join('')}</div>
      <div class="fn-nav-sep" aria-hidden="true"></div>
      <div class="fn-nav-group">${personal.map(btn).join('')}</div>
    </nav>`;
    return `<div class="os-settings fn-settings">
      <aside class="os-settings-side" aria-label="设置分类">
        <div class="os-settings-account"><div class="os-avatar">${esc(osInitials())}</div><div><b>${esc(ME?.user?.display_name || ME?.user?.username || '')}</b><span>${esc(ME?.user?.username || '')} · ${esc(osRoleText())}</span></div></div>
        <div class="os-settings-search">${osIcon('i-search')}<input id="os-settings-search" placeholder="搜索设置项" value="${esc(OSK.settingsQuery || '')}" autocomplete="off" oninput="osFilterSettingsNav(this.value)" aria-label="搜索设置项"></div>
        ${nav}
        <div class="os-settings-noresult hidden" id="os-settings-noresult">没有匹配的设置项</div>
        <div class="os-settings-side-foot">${osIcon('i-layers')}<span><b>LINAS 设备设置</b><small>v${esc(version)} · ${esc(hostName)}</small></span></div>
      </aside>
      <section class="os-settings-main" data-pane="${activeId}" aria-label="${esc(active.name)}">${window.osSettingsPaneHtml(activeId)}</section>
    </div>`;
  }
  window.osRenderSettings = renderSettings;
  window.osFilterSettingsNav = value => {
    OSK.settingsQuery = value || '';
    const q = OSK.settingsQuery.trim().toLowerCase();
    const groups = [...document.querySelectorAll('.os-settings-nav .fn-nav-group')];
    let visible = 0;
    groups.forEach(group => {
      let inGroup = 0;
      group.querySelectorAll('.os-settings-nav-btn').forEach(btn => {
        const hit = !q || (btn.dataset.kw || '').includes(q);
        btn.classList.toggle('hidden', !hit);
        if (hit) inGroup++;
      });
      group.classList.toggle('hidden', inGroup === 0);
      visible += inGroup;
    });
    const sep = document.querySelector('.os-settings-nav .fn-nav-sep');
    if (sep) sep.classList.toggle('hidden', groups.some(g => g.classList.contains('hidden')));
    document.querySelector('#os-settings-noresult')?.classList.toggle('hidden', visible > 0 || !q);
  };
  window.osSetSettingsPane = id => {
    if (id === 'dock') id = 'desktop';
    if (!PANES.some(p => p.id === id)) return;
    const changed = OSK.settingsPane !== id;
    OSK.settingsPane = id;
    const host = document.querySelector('#os-native-settings');
    const main = host?.querySelector('.os-settings-main');
    if (host && main && host.querySelector('.fn-settings')) {
      // 只切换当前激活项与右侧内容区，侧栏保持不动，避免整窗重建造成抖动。
      host.querySelectorAll('.os-settings-nav-btn').forEach(b => { const on = b.dataset.pane === id; b.classList.toggle('active', on); if (on) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current'); });
      if (changed) {
        const def = PANES.find(p => p.id === id) || {};
        main.classList.remove('no-anim');
        main.dataset.pane = id;
        main.setAttribute('aria-label', def.name || '');
        main.innerHTML = window.osSettingsPaneHtml(id);
        main.scrollTop = 0;
        const scroller = main.querySelector('.fn-scroll'); if (scroller) scroller.scrollTop = 0;
      }
    } else {
      window.osRefreshNative?.('settings');
    }
    loadAux();
  };
  window.osSettingsPaneHtml = function (id) {
    switch (id) {
      case 'device': return devicePane();
      case 'disks': return disksPane();
      case 'ssh': return sshPane();
      case 'security': return securityPane();
      case 'protocols': return protocolsPane();
      case 'notifications': return notificationsPane();
      case 'ups': return upsPane();
      case 'remote': return remotePane();
      case 'apps': return appsPane();
      case 'storage': case 'users': case 'backup': case 'network': case 'system': case 'about': case 'appearance': case 'desktop':
        return ORIGIN.call(window, id);
      default: return devicePane();
    }
  };
  window.OS_FNOS_PANES = PANES;
})();