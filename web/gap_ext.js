'use strict';
/* LINAS P0-P5 capability governance frontend: real endpoints only, no placeholders. */
(function(){
  if (typeof VIEWS === 'undefined') return;
  const GAP_PAGES = [
    // 存储与磁盘
    {group:'存储与磁盘',id:'disk-erase',label:'磁盘定位与擦除',icon:'i-hard-drive',tab:'storage',keep:['disk-erase']},
    {group:'存储与磁盘',id:'pool-retire',label:'存储池成员盘退役',icon:'i-hard-drive',tab:'storage',keep:['pool-retire']},
    {group:'存储与磁盘',id:'external-format',label:'外部盘格式化',icon:'i-server',tab:'storage',keep:['external-format']},
    // 协议与 iSCSI
    {group:'共享与协议',id:'proto-services',label:'文件协议服务、参数与会话',icon:'i-globe',tab:'protocol',keep:['proto-services']},
    {group:'共享与协议',id:'iscsi',label:'iSCSI 服务与 Target',icon:'i-database',tab:'protocol',keep:['iscsi']},
    // 搜索、上传与压缩
    {group:'搜索与文件',id:'file-search',label:'文件搜索与索引',icon:'i-search',tab:'search',keep:['file-search']},
    {group:'搜索与文件',id:'upload-sessions',label:'分段上传会话',icon:'i-cloud-upload',tab:'search',keep:['upload-sessions']},
    {group:'搜索与文件',id:'archive-compress',label:'压缩文件',icon:'i-archive',tab:'search',keep:['archive-compress']},
    {group:'搜索与文件',id:'archive-extract',label:'预览与解压',icon:'i-folder-open',tab:'search',keep:['archive-extract']},
    {group:'搜索与文件',id:'archive-jobs',label:'压缩解压任务',icon:'i-clock',tab:'search',keep:['archive-jobs']},
    // 配置备份
    {group:'配置与恢复',id:'config-export',label:'配置备份导出',icon:'i-archive',tab:'cfgbackup',keep:['config-export']},
    {group:'配置与恢复',id:'config-restore',label:'配置恢复任务',icon:'i-replay',tab:'cfgbackup',keep:['config-restore']},
    {group:'配置与恢复',id:'config-verify',label:'完整性校验计划与处置',icon:'i-shield-check',tab:'cfgbackup',keep:['config-verify']},
    // 加速器
    {group:'硬件与加速',id:'accel-devices',label:'加速器设备与自检',icon:'i-cpu',tab:'accelerators',keep:['accel-devices']},
    {group:'硬件与加速',id:'accel-policy',label:'硬件转码策略',icon:'i-sliders',tab:'accelerators',keep:['accel-policy']},
    {group:'硬件与加速',id:'accel-assignments',label:'设备分配与占用历史',icon:'i-clock',tab:'accelerators',keep:['accel-assignments']},
    // 安全
    {group:'安全与访问',id:'security-baseline',label:'安全基线',icon:'i-shield-check',tab:'security',keep:['security-baseline']},
    {group:'安全与访问',id:'audit-retention',label:'审计导出与保留',icon:'i-audit',tab:'security',keep:['audit-retention']},
    {group:'安全与访问',id:'sftp-groups',label:'SFTP 组策略',icon:'i-server',tab:'security',keep:['sftp-groups']},
    {group:'安全与访问',id:'ssh-keys',label:'个人 SSH 公钥',icon:'i-key',tab:'security',keep:['ssh-keys']},
    {group:'安全与访问',id:'ssh-access',label:'SSH 访问控制与会话',icon:'i-terminal',tab:'security',keep:['ssh-access']},
    // 网络
    {group:'网络扩展',id:'network-core',label:'主机名、DNS 与静态路由',icon:'i-router',tab:'network',keep:['network-core']},
    {group:'网络扩展',id:'firewall',label:'防火墙规则管理',icon:'i-shield',tab:'network',keep:['firewall']},
    {group:'网络扩展',id:'reverse-proxy',label:'反向代理管理',icon:'i-globe',tab:'network',keep:['reverse-proxy']},
    // 应用与容器
    {group:'应用与容器',id:'app-upgrades',label:'应用升级治理',icon:'i-container',tab:'apps',keep:['app-upgrades']},
    {group:'应用与容器',id:'container-runtime',label:'容器运行时治理',icon:'i-layers',tab:'apps',keep:['container-runtime']},
    {group:'应用与容器',id:'registries',label:'镜像仓库凭据与清理',icon:'i-database',tab:'apps',keep:['registries']},
    {group:'应用与容器',id:'downloads-policy',label:'下载服务治理',icon:'i-download',tab:'apps',keep:['downloads-policy']},
    // 媒体
    {group:'媒体与识别',id:'media-models',label:'模型包与 AI 索引',icon:'i-sparkles',tab:'media',keep:['media-models']},
    {group:'媒体与识别',id:'subtitles',label:'字幕管理',icon:'i-film',tab:'media',keep:['subtitles']},
    {group:'媒体与识别',id:'lyrics',label:'歌词管理',icon:'i-music',tab:'media',keep:['lyrics']},
    {group:'媒体与识别',id:'dlna-service',label:'DLNA 服务与暴露范围',icon:'i-cast',tab:'media',keep:['dlna-service']},
    {group:'媒体与识别',id:'dlna-cast',label:'DLNA 发现与投送',icon:'i-play',tab:'media',keep:['dlna-cast']},
    // 虚拟化
    {group:'虚拟化',id:'vm-config',label:'虚拟机硬件、网络与直通',icon:'i-monitor',tab:'vms',keep:['vm-config']},
    {group:'虚拟化',id:'vm-bridges',label:'宿主网络桥',icon:'i-network',tab:'vms',keep:['vm-bridges']},
    {group:'虚拟化',id:'vm-pci',label:'PCI 直通设备',icon:'i-cpu',tab:'vms',keep:['vm-pci']},
    // 监控与通知
    {group:'监控与通知',id:'realtime-monitor',label:'实时监控与指标保留',icon:'i-activity',tab:'monitor',keep:['realtime-monitor']},
    {group:'监控与通知',id:'alert-rules',label:'告警规则与静音',icon:'i-bell',tab:'monitor',keep:['alert-rules']},
    {group:'监控与通知',id:'notification-channels',label:'通知渠道与测试',icon:'i-bell',tab:'monitor',keep:['notification-channels']},
    {group:'监控与通知',id:'notification-logs',label:'通知投递日志',icon:'i-list',tab:'monitor',keep:['notification-logs']},
    {group:'监控与通知',id:'maintenance',label:'维护窗口与紧急静音',icon:'i-clock',tab:'monitor',keep:['maintenance']},
    // 任务与风扇
    {group:'任务与硬件',id:'shell-tasks',label:'计划任务（Shell）',icon:'i-clock',tab:'tasks',keep:['shell-tasks']},
    {group:'任务与硬件',id:'fan-policy',label:'风扇策略与测试',icon:'i-wind',tab:'tasks',keep:['fan-policy']},
    // 生命周期
    {group:'系统生命周期',id:'install-schedules',label:'预约安装',icon:'i-history',tab:'lifecycle',keep:['install-schedules']},
    {group:'系统生命周期',id:'offline-privacy',label:'离线模式与出站隐私',icon:'i-eye-off',tab:'lifecycle',keep:['offline-privacy']},
    {group:'系统生命周期',id:'recovery-console',label:'恢复模式与紧急密码',icon:'i-shield',tab:'lifecycle',keep:['recovery-console']}
  ];
  const GAP_ALIAS = {storage:'disk-erase',protocol:'proto-services',search:'file-search',cfgbackup:'config-export',security:'security-baseline',network:'network-core',apps:'app-upgrades',media:'media-models',vms:'vm-config',accelerators:'accel-devices',monitor:'realtime-monitor',tasks:'shell-tasks',lifecycle:'install-schedules'};
  const GE = { page:'disk-erase', tab:'storage', data:{} };
  const val = id => $('#'+id)?.value?.trim() ?? '';
  const num = id => Number(val(id)||0);
  const chk = id => !!$('#'+id)?.checked;
  const list = (x,k='items') => (x&&Array.isArray(x[k]))?x[k]:[];
  const E = s => esc(s == null ? '' : String(s));
  const jsonText = v => esc(JSON.stringify(v??{}));

  /* ---------- 结果可视化：把任意接口返回渲染成字段表/列表/状态标签，不再直接吐裸 JSON ----------
   * 用户要求"所有 JSON 都要做成可视化操作"：
   *   - 对象 → 键值字段表（.kv），状态类字段自动上色标签
   *   - 标量数组 → 标签串
   *   - 对象数组 → 表格（列取自并集，最多 8 列，超出折叠）
   *   - 深层嵌套 → 递归，最多 4 层，再深降级为代码块
   * 保留 kbJsonBlock 原文折叠入口，便于排障时查看原始响应。
   */
  // 字段名中文化（只覆盖常见键，未知键原样显示）
  const GE_KEY_LABEL = {
    ok:'结果', success:'结果', passed:'通过', valid:'有效', available:'可用', ready:'就绪',
    state:'状态', status:'状态', phase:'阶段', result:'结果', outcome:'结果', level:'级别', severity:'级别',
    error:'错误', message:'消息', msg:'消息', detail:'详情', details:'详情', reason:'原因', warning:'警告', warnings:'警告',
    path:'路径', file:'文件', files:'文件', name:'名称', id:'ID', type:'类型', kind:'类型', mode:'模式',
    size:'大小', bytes:'字节数', count:'数量', total:'总数', used:'已用', free:'可用', percent:'占比',
    created_at:'创建时间', updated_at:'更新时间', started_at:'开始时间', finished_at:'结束时间', ts:'时间', at:'时间', time:'时间',
    elapsed_ms:'耗时', duration_ms:'耗时', latency_ms:'耗时', exit_code:'退出码', exit:'退出',
    hostname:'主机名', ip:'IP 地址', ipv4:'IPv4', ipv6:'IPv6', port:'端口', protocol:'协议', service:'服务', services:'服务',
    enabled:'已启用', active:'活动', paused:'已暂停', running:'运行中', restart:'重启',
    image:'镜像', images:'镜像', container:'容器', containers:'容器', tag:'标签', tags:'标签', repo:'仓库', registry:'仓库',
    source:'来源', target:'目标', src:'来源', dst:'目标', from:'来源', to:'目标',
    rule:'规则', rules:'规则', action:'动作', priority:'优先级', hits:'命中', matched:'匹配',
    user:'用户', username:'用户名', uid:'UID', gid:'GID', group:'组', groups:'组', owner:'所有者', permission:'权限', permissions:'权限',
    dataset:'数据集', pool:'存储池', snapshot:'快照', snapshots:'快照', version:'版本', revision:'修订',
    free_bytes:'可用空间', total_bytes:'总空间', used_bytes:'已用空间', disk:'磁盘', disks:'磁盘', disk_usage:'磁盘占用',
    memory:'内存', cpu:'CPU', load:'负载', uptime:'运行时间', temperature:'温度', metrics:'指标',
    output:'输出', stdout:'标准输出', stderr:'错误输出', code:'代码', command:'命令', cmd:'命令',
    line:'行号', lines:'行数', entries:'条目', items:'条目', list:'列表', rows:'行', page:'页', pages:'页数'
  };
  const GE_KEY_CAT = {
    ok:'ok', valid:'ok', success:'ok', passed:'ok', available:'ok', ready:'ok', healthy:'ok',
    active:'ok', running:'ok', enabled:'ok', connected:'ok', synced:'ok',
    degraded:'warn', warn:'warn', warning:'warn', pending:'warn', queued:'warn', paused:'warn', partial:'warn', soon:'warn',
    failed:'err', error:'err', critical:'err', fatal:'err', offline:'err', disabled:'err', expired:'err', stopped:'err', unavailable:'err'
  };
  function geKeyLabel(k){
    const s = String(k);
    if (GE_KEY_LABEL[s]) return GE_KEY_LABEL[s];
    // 下划线/连字符转空格，首字母大写
    const t = s.replace(/[_-]+/g,' ').trim();
    return t.charAt(0).toUpperCase() + t.slice(1);
  }
  function geIsStateLike(k, v){
    if (typeof v !== 'string' || !v) return false;
    const key = /(state|status|result|outcome|level|severity|health|enabled|active|running|available|ready)$/i.test(String(k));
    return key || !!GE_KEY_CAT[v.toLowerCase()];
  }
  function geValNode(k, v, depth){
    // 标量
    if (v === null || v === undefined) return '<span class="sub">—</span>';
    if (typeof v === 'boolean') return v ? tag('是','ok') : tag('否','muted');
    if (typeof v === 'number') return `<span class="code">${esc(String(v))}</span>`;
    if (typeof v === 'string') {
      if (geIsStateLike(k, v)) {
        const cat = GE_KEY_CAT[v.toLowerCase()] || 'info';
        return tag(enumCn ? enumCn(v) || v : v, cat);
      }
      if (/^\d{4}-\d{2}-\d{2}T/.test(v)) return esc(fmtDate(v));
      if (/^[0-9a-f]{32,}$/i.test(v)) return `<span class="code" title="${esc(v)}">${esc(v.slice(0,12))}…</span>`;
      return esc(v);
    }
    // 数组
    if (Array.isArray(v)) {
      if (!v.length) return '<span class="sub">（空）</span>';
      const allScalar = v.every(x => x === null || ['string','number','boolean'].includes(typeof x));
      if (allScalar) {
        if (v.length > 12) return `${v.slice(0,12).map(x => tag(String(x), 'info')).join(' ')} <span class="sub">等 ${v.length} 项</span>`;
        return v.map(x => tag(String(x), 'info')).join(' ');
      }
      const allObj = v.every(x => x && typeof x === 'object' && !Array.isArray(x));
      if (allObj) return geTableFrom(v, depth + 1);
      return geJsonTree(v, depth + 1);
    }
    // 对象
    if (typeof v === 'object') {
      const keys = Object.keys(v);
      if (!keys.length) return '<span class="sub">（空）</span>';
      if (depth >= 4) return `<pre class="code" style="white-space:pre-wrap;max-height:200px;overflow:auto">${esc(JSON.stringify(v,null,2))}</pre>`;
      // 粗判"这个值会不会渲染成宽内容（表格/子对象）"，是则整行放，避免在 1fr 列里被压扁
      const isWide = (x) => Array.isArray(x) ? (x.length > 0 && x.every(y => y && typeof y === 'object' && !Array.isArray(y))) : (x && typeof x === 'object');
      // 深嵌套（depth>=2）改用缩进树：每层一行 "键: 值"，避免 kv 两列在窄容器里叠成竖排
      if (depth >= 2) {
        return `<div class="ge-tree">${keys.map(key => {
          const val = v[key];
          const scalar = val === null || val === undefined || ['string','number','boolean'].includes(typeof val);
          if (scalar) return `<div class="ge-tree-row"><span class="ge-tree-k">${esc(geKeyLabel(key))}</span><span class="ge-tree-v">${geValNode(key, val, depth + 1)}</span></div>`;
          return `<div class="ge-tree-row"><span class="ge-tree-k">${esc(geKeyLabel(key))}</span></div><div class="ge-tree-sub">${geValNode(key, val, depth + 1)}</div>`;
        }).join('')}</div>`;
      }
      return `<div class="kv ge-nested">${keys.map(key => `<div class="k">${esc(geKeyLabel(key))}</div><div class="v${isWide(v[key]) ? ' ge-wide' : ''}">${geValNode(key, v[key], depth + 1)}</div>`).join('')}</div>`;
    }
    return esc(String(v));
  }
  // 宽内容（表格/子对象）在 kv 的 1fr 列里会被压扁 —— 用一个 span 标记让它跨整行。
  function geSpan(html){ return `<div class="ge-span">${html}</div>`; }
  function geTableFrom(rows, depth){
    const cols = Array.from(new Set(rows.flatMap(r => Object.keys(r))));
    const show = cols.slice(0, 8);
    const th = show.map(c => `<th>${esc(geKeyLabel(c))}</th>`).join('');
    const trs = rows.map(r => `<tr>${show.map(c => `<td>${geValNode(c, r[c], depth + 1)}</td>`).join('')}</tr>`).join('');
    const more = cols.length > show.length ? `<div class="sub" style="margin-top:4px">另有 ${cols.length - show.length} 列未显示，展开"原始 JSON"可查看全部</div>` : '';
    return `<div class="ge-table-wrap"><table class="ge-table"><thead><tr>${th}</tr></thead><tbody>${trs}</tbody></table></div>${more}`;
  }
  function geJsonTree(v, depth){
    if (depth >= 4) return `<pre class="code" style="white-space:pre-wrap;max-height:200px;overflow:auto">${esc(JSON.stringify(v,null,2))}</pre>`;
    if (Array.isArray(v)) {
      if (!v.length) return '<span class="sub">（空）</span>';
      return v.map((x, i) => `<div class="sub" style="margin:2px 0">#${i + 1} ${geValNode('', x, depth + 1)}</div>`).join('');
    }
    const keys = Object.keys(v);
    if (!keys.length) return '<span class="sub">（空）</span>';
    return `<div class="kv">${keys.map(k => `<div class="k">${esc(geKeyLabel(k))}</div><div>${geValNode(k, v[k], depth + 1)}</div>`).join('')}</div>`;
  }
  // 统一的可视化结果块：字段/列表 + 可折叠的原始 JSON（排障用）
  function geViz(v){
    let body;
    try { body = geValNode('', v, 0); }
    catch (e) { body = `<pre class="code" style="white-space:pre-wrap">${esc(JSON.stringify(v ?? {}, null, 2))}</pre>`; }
    const raw = esc(JSON.stringify(v ?? {}, null, 2));
    const hasStructure = v && typeof v === 'object' && Object.keys(v).length > 0;
    const rawFold = hasStructure
      ? `<details style="margin-top:8px"><summary class="sub" style="cursor:pointer">${esc('查看原始 JSON')}</summary><pre class="code" style="white-space:pre-wrap;max-height:260px;overflow:auto;margin-top:6px">${raw}</pre></details>`
      : '';
    return `<div class="ge-viz">${body}${rawFold}</div>`;
  }
  window.geViz = geViz;
  // 结果弹窗：标题 + 可视化 + 原始折叠
  function geResult(title, v){ modal(title, geViz(v)); }
  window.geResult = geResult;

  // 查询条件的可读摘要：把 query 对象拼成"关键词 · 类型 · 范围"一类的短文本，
  // 不再在表格单元格里塞一整段 JSON。
  function geQuerySummary(q){
    if (!q || typeof q !== 'object') return '<span class="sub">—</span>';
    const parts = [];
    const push = (label, v) => { if (v !== undefined && v !== null && v !== '') parts.push(`${label}:${v}`); };
    push('关键词', q.keyword || q.q || q.query);
    push('范围', q.mode || q.scope);
    push('类型', q.kind || q.type);
    push('排序', q.sort);
    push('目录', q.path);
    if (q.include_hidden === true) parts.push('含隐藏项');
    for (const [k, v] of Object.entries(q)) {
      if (['keyword','q','query','mode','scope','kind','type','sort','path','include_hidden'].includes(k)) continue;
      if (v === null || v === undefined || v === '' || typeof v === 'object') continue;
      parts.push(`${geKeyLabel(k)}:${v}`);
    }
    if (!parts.length) return '<span class="sub">（无额外条件）</span>';
    return `<span class="code" style="white-space:normal">${esc(parts.join(' · '))}</span>`;
  }
  window.geQuerySummary = geQuerySummary;

  // 负载/内存：把对象摊成"1 分钟 0.42 · 5 分钟 0.31 · 15 分钟 0.25"这种短文本，
  // 没有对象时退回"—"，不再在 kv 里塞一段 JSON。
  function geNum(x){ return (x === null || x === undefined || x === '' || isNaN(Number(x))) ? null : Number(x); }
  function geLoadText(load){
    if (!load || typeof load !== 'object') return '<span class="sub">—</span>';
    const parts = [];
    for (const [k, v] of Object.entries(load)) {
      const n = geNum(v);
      parts.push(`${esc(geKeyLabel(k))} ${esc(n === null ? String(v) : n.toFixed(2))}`);
    }
    return parts.length ? `<span class="code">${esc(parts.join(' · '))}</span>` : '<span class="sub">—</span>';
  }
  function geMemText(mem){
    if (!mem || typeof mem !== 'object') return '<span class="sub">—</span>';
    const used = geNum(mem.used ?? mem.used_bytes ?? mem.mem_used);
    const total = geNum(mem.total ?? mem.total_bytes ?? mem.mem_total);
    const pct = geNum(mem.percent ?? mem.usage_pct);
    const parts = [];
    if (used !== null) parts.push(fmtBytes(used));
    if (total !== null) parts.push('共 ' + fmtBytes(total));
    if (pct !== null) parts.push(pct.toFixed(1) + '%');
    const extra = Object.entries(mem).filter(([k]) => !['used','used_bytes','mem_used','total','total_bytes','mem_total','percent','usage_pct'].includes(k));
    for (const [k, v] of extra) {
      if (v === null || typeof v === 'object') continue;
      parts.push(`${esc(geKeyLabel(k))} ${esc(String(v))}`);
    }
    return parts.length ? `<span class="code">${esc(parts.join(' · '))}</span>` : '<span class="sub">—</span>';
  }
  window.geLoadText = geLoadText;
  window.geMemText = geMemText;

  async function run(fn, okMsg='操作完成'){ try{ await fn(); if(okMsg) toast(okMsg,'ok'); }catch(e){ showErr(e); } }
  window.geRun = (fn,msg) => run(fn,msg);
  function emptyBox(t){ return `<div class="empty">${esc(t)}</div>`; }
  function section(title, body, sub='', key=''){ return `<div class="card" style="margin-top:14px"${key?` data-gap-key="${esc(key)}"`:''}><div class="toolbar"><h3>${esc(title)}</h3><span class="sub">${esc(sub)}</span></div>${body}</div>`; }
  function inputRow(items){ return `<div class="toolbar">${items}</div>`; }
  function btn(label, handler, cls='sm'){ return `<button class="btn ${cls}" onclick="${handler}">${esc(label)}</button>`; }

  function gapTabs(){
    const el=$('#gap-tabs'); if(!el) return;
    let html='', last='';
    GAP_PAGES.forEach(p=>{
      if(p.group!==last){ last=p.group; html+=`<div class="gap-menu-group">${esc(p.group)}</div>`; }
      html+=`<button class="gap-menu-item${GE.page===p.id?' active':''}" onclick="gapGo('${p.id}')" aria-current="${GE.page===p.id?'page':'false'}"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#${p.icon||'i-grid'}"></use></svg><span>${esc(p.label)}</span></button>`;
    });
    el.innerHTML=html;
  }
  window.gapSetInitial = id => { if (GAP_PAGES.some(p=>p.id===id)) GE.page=id; };
  window.gapGo = t => {
    const key=GAP_ALIAS[t]||t;
    const page=GAP_PAGES.find(p=>p.id===key);
    GE.page=page?key:GAP_PAGES[0].id;
    gapTabs(); loadGapTab();
  };
  window.gapRefresh = () => loadGapTab();
  window.geOpen = tab => {
    if (APP_MODE === 'gaps') { gapGo(tab); return; }
    if (!APP_MODE && typeof window.osOpen === 'function' && location.pathname.replace(/\/+$/,'').endsWith('/desktop')) { window.osOpen('gaps', {message:{type:'linas-gap-tab', tab}}); return; }
    if (typeof window.go === 'function') { window.go('gaps'); setTimeout(()=>gapGo(tab), 60); return; }
    gapGo(tab);
  };
  window.addEventListener('message', e => {
    if (e.origin !== location.origin) return;
    const m = e.data || {};
    if (m.type === 'linas-gap-tab' && APP_MODE === 'gaps') gapGo(m.tab || 'storage');
  });

  // Shared list helpers
  async function dsOptions(){
    const r=await api('/files/datasets'); return list(r).map(d=>`<option value="${esc(d.id)}">${esc(d.name)}</option>`).join('');
  }
  async function poolOptions(){
    const r=await api('/storage/overview'); return list(r,'pools').map(p=>`<option value="${esc(p.id)}">${esc(p.name)}</option>`).join('');
  }

  // ---------- P1 storage ops ----------
  async function renderStorageTab(){
    const [disks, erases, ov] = await Promise.all([api('/storage/disks'),api('/storage/disk-erases'),api('/storage/overview').catch(()=>({pools:[]}))]);
    const pools=list(ov,'pools');
    const diskRows=list(disks).map(d=>[`${esc(d.name)} ${d.system_disk?tag('系统盘','warn'):''} ${d.pool_member?tag('池成员','info'):''}`,esc(d.model||'-'),fmtBytes(d.size_bytes||d.size||0),`<span class="code">${esc(d.serial||'-')}</span>`,esc(d.kind||d.transport||'-'),`<div class="row-actions">${d.locatable?btn('定位','geLocateDisk('+js(String(d.name))+')'):''}${!d.system_disk&&!d.pool_member?btn('擦除','geShowErase('+js(String(d.name))+','+js(String(d.serial||''))+','+js(String(d.kind||''))+')','sm danger'):''}</div>`]);
    const eraseRows=list(erases).map(e=>[esc(e.disk),esc(e.method),stateTag(e.state),`${Number(e.progress_pct||0).toFixed(1)}%`,fmtBytes(e.bytes_written||0),fmtDate(e.started_at),e.can_cancel&&['queued','running'].includes(e.state)?btn('取消','geCancelErase('+js(String(e.id))+')','sm danger'):esc(e.error||'-')]);
    const poolRows=pools.map(p=>[esc(p.name),stateTag(p.health||p.status||'unknown'),`<div class="row-actions">${btn('退役成员盘','geShowRetire('+js(String(p.id))+','+js(String(p.name))+')')}</div>`]);
    const html=section('磁盘定位与擦除',inputRow(`<span class="sub">擦除需要磁盘序列号与当前账户密码；不可逆操作仅允许非系统盘、非池成员盘。</span>`)+table(['磁盘','型号','容量','序列号','类型','操作'],diskRows,'未检测到磁盘')+`<h3 style="margin-top:14px">擦除任务</h3>`+table(['磁盘','方式','状态','进度','已写','开始时间','操作'],eraseRows,'暂无擦除任务'), 'disk-erase')+
      section('存储池成员盘退役',table(['存储池','健康','操作'],poolRows,'暂无存储池'),'仅允许已 detach 的成员盘；确认文本 RETIRE MEMBER <disk>', 'pool-retire')+
      section('外部盘格式化',inputRow(`<input id="ge-ext-disk" placeholder="磁盘名，如 sdb" style="max-width:160px"><select id="ge-ext-fs"><option value="ext4">ext4</option><option value="exfat">exFAT</option><option value="ntfs">NTFS</option></select><input id="ge-ext-label" placeholder="卷标（可选）"><input id="ge-ext-confirm" placeholder="FORMAT <disk>" style="max-width:220px">`+btn('格式化','geFormatExternal()','primary')),'将清空整块外部磁盘，确认文本必须为 FORMAT <磁盘名>', 'external-format');
    $('#gap-body').innerHTML=html;
  }
  window.geLocateDisk = name => run(async()=>{ const r=await api(`/storage/disks/${encodeURIComponent(name)}/locate`,{method:'POST',body:{duration_seconds:30}}); toast('已点亮定位灯：'+(r.control||name),'ok'); },'');
  window.geShowErase = (disk,serial,kind) => modal('擦除磁盘 '+disk,`<p class="sub">将清空整个磁盘，所有数据不可恢复。磁盘类型：${esc(kind||'未知')}，序列号：<span class="code">${esc(serial||'未读取到')}</span></p><label>方式</label><select id="ge-er-method"><option value="overwrite">全盘写零（可取消）</option><option value="trim">TRIM（SSD/NVMe，可取消）</option><option value="ata-secure-erase">ATA Secure Erase（不可取消）</option><option value="nvme-format">NVMe Format（不可取消）</option></select><label>输入磁盘序列号确认</label><input id="ge-er-serial" placeholder="${esc(serial)}"><label>当前账户密码</label><input id="ge-er-pass" type="password"><div class="form-actions"><button class="btn danger" onclick="geStartErase(${js(disk)})">开始擦除</button></div>`);
  window.geStartErase = disk => run(async()=>{ await api(`/storage/disks/${encodeURIComponent(disk)}/erase`,{method:'POST',body:{method:val('ge-er-method'),serial:val('ge-er-serial'),password:val('ge-er-pass')}}); closeModal(); toast('擦除任务已创建','ok'); loadGapTab(); });
  window.geCancelErase = id => run(async()=>{ await api(`/storage/disk-erases/${encodeURIComponent(id)}/cancel`,{method:'POST',body:{}}); toast('取消请求已提交','ok'); loadGapTab(); });
  window.geShowRetire = (poolId,poolName) => modal('退役成员盘 · '+poolName,`<label>磁盘名</label><input id="ge-retire-disk" placeholder="sdb"><p class="sub">仅对已 detach 的成员盘生效；确认文本为 RETIRE MEMBER &lt;disk&gt;。</p><label>确认文本</label><input id="ge-retire-confirm"><label>当前账户密码</label><input id="ge-retire-pass" type="password"><div class="form-actions"><button class="btn danger" onclick="geRetire(${js(poolId)})">退役</button></div>`);
  window.geRetire = poolId => run(async()=>{ await api(`/storage/pools/${encodeURIComponent(poolId)}/members/${encodeURIComponent(val('ge-retire-disk'))}/retire`,{method:'POST',body:{confirm:val('ge-retire-confirm'),password:val('ge-retire-pass')}}); closeModal(); toast('成员盘已退役','ok'); loadGapTab(); });
  window.geFormatExternal = () => run(async()=>{ const disk=val('ge-ext-disk'); await api('/storage/external/format',{method:'POST',body:{disk,filesystem:val('ge-ext-fs'),label:val('ge-ext-label'),confirm:val('ge-ext-confirm')}}); toast('外部盘格式化完成','ok'); loadGapTab(); });

  // ---------- P1 protocols & iSCSI ----------
  async function renderProtocolTab(){
    const [status,settings,iscsi,targets,sessions] = await Promise.all([api('/shares/protocol/status'),api('/shares/protocol/settings'),api('/iscsi/service').catch(()=>({enabled:false})),api('/iscsi/targets').catch(()=>({items:[]})),api('/shares/protocol/sessions').catch(()=>({items:[]}))]);
    const ps=list(status,'services');
    const protoKeys=['smb','nfs','webdav'];
    const svcNames={smb:'smbd',nfs:'nfs-server',webdav:'linas-webdav.service'};
    const protoRows=protoKeys.map(k=>{ const p=ps.find(x=>x.name===svcNames[k])||{}; return [esc(k.toUpperCase()),p.state==='active'?tag('运行中','ok'):tag(p.state||'unknown',p.state==='active'?'ok':'warn'),esc(svcNames[k]),`<div class="row-actions">${btn('启动','geProtoService('+js(k)+',"start")')}${btn('停止','geProtoService('+js(k)+',"stop")','sm danger')}${btn('重载','geProtoService('+js(k)+',"reload")')}</div>`]; });
    const settingForms=protoKeys.map(k=>{
      const c=settings[k]||{}; const chk=(id,v)=>`<label class="check-line"><input type="checkbox" id="${id}" ${v?'checked':''}><span>${esc('')}</span></label>`;
      if(k==='smb'){
        const sel=(v,cur)=>v===cur?' selected':'';
        return `<div class="card" style="margin-bottom:10px"><h3>SMB 全局参数</h3><label class="check-line"><input type="checkbox" id="ge-ps-smb-enabled" ${c.enabled!==false?'checked':''}><span>启用 SMB 协议</span></label><label>签名要求</label><select id="ge-ps-smb-signing"><option value="mandatory"${sel('mandatory',c.signing||'mandatory')}>强制签名（推荐）</option><option value="auto"${sel('auto',c.signing)}>自动协商</option><option value="disabled"${sel('disabled',c.signing)}>关闭签名</option></select><label class="check-line"><input type="checkbox" id="ge-ps-smb-encryption" ${c.encryption?'checked':''}><span>要求 SMB 传输加密</span></label><label class="check-line"><input type="checkbox" id="ge-ps-smb-multichannel" ${c.multichannel!==false?'checked':''}><span>启用 SMB Multichannel 多通道</span></label><label class="check-line"><input type="checkbox" id="ge-ps-smb-timemachine" ${c.time_machine?'checked':''}><span>启用 macOS Time Machine 兼容模式</span></label><label class="check-line"><input type="checkbox" id="ge-ps-smb-discovery" ${c.network_discovery!==false?'checked':''}><span>启用网络发现（NetBIOS 广播）</span></label><div class="form-actions">${btn('保存 SMB 参数','geSaveProtoSettings(\'smb\')','primary')}</div></div>`;
      }
      if(k==='nfs'){
        const cidrs=(c.allowed_cidrs||[]).join('\n');
        return `<div class="card" style="margin-bottom:10px"><h3>NFS 全局参数</h3><label class="check-line"><input type="checkbox" id="ge-ps-nfs-enabled" ${c.enabled?'checked':''}><span>启用 NFS 协议</span></label><label class="check-line"><input type="checkbox" checked disabled><span>NFSv4.1 始终启用（固定开启）</span></label><label class="check-line"><input type="checkbox" id="ge-ps-nfs-v3" ${c.nfsv3?'checked':''}><span>兼容 NFSv3（无强制加密，仅建议可信私网使用）</span></label><label>允许访问的私有网段（每行一个 CIDR，如 192.168.1.0/24）</label><textarea id="ge-ps-nfs-cidrs" rows="3" placeholder="192.168.1.0/24">${esc(cidrs)}</textarea><p class="sub">启用 NFSv3 时保存前会再次确认安全风险；所有网段必须为私有地址段。</p><div class="form-actions">${btn('保存 NFS 参数','geSaveProtoSettings(\'nfs\')','primary')}</div></div>`;
      }
      return `<div class="card" style="margin-bottom:10px"><h3>WebDAV 全局参数</h3><label class="check-line"><input type="checkbox" id="ge-ps-webdav-enabled" ${c.enabled!==false?'checked':''}><span>启用 WebDAV 协议</span></label><label class="check-line"><input type="checkbox" id="ge-ps-webdav-ro" ${c.read_only?'checked':''}><span>只读模式</span></label><div class="form-row"><div><label>请求体上限（MiB，1–20480）</label><input id="ge-ps-webdav-limit" type="number" min="1" max="20480" value="${Math.max(1,Math.round((c.request_body_limit_bytes??21474836480)/1048576))}"></div><div><label>空闲超时（秒，60–86400）</label><input id="ge-ps-webdav-idle" type="number" min="60" max="86400" value="${E(c.idle_timeout_seconds??3600)}"></div></div><p class="sub">WebDAV 强制仅通过 HTTPS 访问；请求体上限默认 20 GiB。</p><div class="form-actions">${btn('保存 WebDAV 参数','geSaveProtoSettings(\'webdav\')','primary')}</div></div>`;
    }).join('');
    const tgts=list(targets).map(t=>[esc(t.name),esc(t.iqn||t.id),t.enabled!==false?tag('启用','ok'):tag('停用','warn'),`<div class="row-actions">${btn(t.enabled!==false?'停用 Target':'启用 Target','geToggleTarget('+js(String(t.id))+','+(!(t.enabled!==false))+')')}${btn('存储与 CHAP','geShowTarget('+js(String(t.id))+','+js(String(t.name))+','+js(t)+')')}${btn('断开会话','geShowIscsiSessions('+js(String(t.id))+','+js(String(t.name))+')')}</div>`]);
    const html=section('文件协议服务启停',table(['协议','状态','版本','操作'],protoRows,'暂无协议状态'), 'proto-services')+
      section('协议全局参数',settingForms,'各协议参数分别保存，保存后自动重载对应服务配置', 'proto-services')+
      section('协议会话',table(['协议','客户端','用户','操作'],list(sessions).map(x=>[esc(x.protocol||'-'),esc(x.client||x.address||'-'),esc(x.user||'-'),btn('断开','geKickProtoSession('+js(String(x.id))+')','sm danger')]),'暂无活动协议会话'), 'proto-services')+
      section('iSCSI 服务与 Target',inputRow(`<span class="sub">服务状态：${iscsi.enabled?tag('已启用','ok'):tag('未启用','warn')}</span>`+btn(iscsi.enabled?'停用 iSCSI 服务':'启用 iSCSI 服务','geIscsiService('+(!iscsi.enabled)+')'))+table(['Target','IQN','状态','操作'],tgts,'暂无 iSCSI Target'), 'iscsi');
    $('#gap-body').innerHTML=html;
  }
  window.geProtoService = (p,action) => run(async()=>{ await api(`/shares/protocol/${encodeURIComponent(p)}/service`,{method:'POST',body:{action}}); toast('协议服务已更新','ok'); loadGapTab(); });
  window.geSaveProtoSettings = async p => {
    let body;
    if (p === 'smb') body = { enabled:chk('ge-ps-smb-enabled'), signing:val('ge-ps-smb-signing'), encryption:chk('ge-ps-smb-encryption'), multichannel:chk('ge-ps-smb-multichannel'), time_machine:chk('ge-ps-smb-timemachine'), network_discovery:chk('ge-ps-smb-discovery') };
    else if (p === 'nfs') {
      const nfsv3 = chk('ge-ps-nfs-v3'); const allowed_cidrs = ($('#ge-ps-nfs-cidrs').value||'').split(/\n/).map(x=>x.trim()).filter(Boolean);
      if (nfsv3) { const ok = await uiConfirm('NFSv3 不提供强制加密且仅依赖来源网段控制，存在数据被窃听或篡改的风险。确认仅在可信私网内启用 NFSv3？', { title:'NFSv3 安全确认', danger:true, okText:'确认启用' }); if (!ok) return; }
      body = { enabled:chk('ge-ps-nfs-enabled'), nfsv4_1:true, nfsv3, allowed_cidrs }; if (nfsv3) body.confirm_nfsv3 = true;
    } else {
      const limitMiB = Number(val('ge-ps-webdav-limit'));
      if (!Number.isInteger(limitMiB) || limitMiB < 1 || limitMiB > 20480) { toast('请求体上限必须为 1–20480 MiB 的整数','err'); return; }
      body = { enabled:chk('ge-ps-webdav-enabled'), read_only:chk('ge-ps-webdav-ro'), request_body_limit_bytes:limitMiB*1048576, idle_timeout_seconds:Number(val('ge-ps-webdav-idle')) };
    }
    run(async()=>{ await api(`/shares/protocol/${encodeURIComponent(p)}/settings`,{method:'PUT',body}); toast('协议全局参数已保存','ok'); loadGapTab(); });
  };
  window.geKickProtoSession = async id => { const c=await uiPrompt({title:'断开协议会话',label:'输入 DISCONNECT SESSION 确认断开该协议会话',placeholder:'DISCONNECT SESSION',hint:'确认文本必须与提示完全一致'}); if(c===null) return; if(c!=='DISCONNECT SESSION'){ toast('确认文本必须为 DISCONNECT SESSION','err'); return; } run(async()=>{ await api('/shares/protocol/sessions/'+encodeURIComponent(id)+'/disconnect',{method:'POST',body:{confirm:c}}); toast('会话已断开','ok'); loadGapTab(); }); };
  window.geIscsiService = en => run(async()=>{ await api('/iscsi/service',{method:'PUT',body:{enabled:en}}); toast('iSCSI 服务已更新','ok'); loadGapTab(); });
  window.geToggleTarget = (id,en) => run(async()=>{ await api(`/iscsi/targets/${encodeURIComponent(id)}`,{method:'PATCH',body:{enabled:en}}); toast('Target 已更新','ok'); loadGapTab(); });
  window.geShowTarget = (id,name,t) => {
    const luns=t.luns||[], inits=t.initiators||[];
    modal('iSCSI 存储与 CHAP · '+name,`<h3>LUN</h3>`+table(['LUN','名称','容量','操作'],luns.map(l=>[esc(l.lun),esc(l.name),fmtBytes(l.size_bytes),btn('扩容','geShowExpandLun('+js(String(id))+','+js(String(l.lun))+')')]),'暂无 LUN')+
      `<h3 style="margin-top:12px">Initiator 与 CHAP</h3>`+table(['Initiator','CHAP 用户','访问','状态','操作'],inits.map(i=>[esc(i.iqn),esc(i.chap_user||'-'),esc(i.access||'rw'),i.chap_enabled?tag('CHAP 已启用','ok'):tag('无 CHAP','warn'),`<div class="row-actions">${btn('编辑','geEditInit('+js(String(id))+','+js(i)+')')}${btn('删除','geDelInit('+js(String(id))+','+js(String(i.id))+')','sm danger')}</div>`]),'暂无 Initiator')+
      `<h3 style="margin-top:12px">添加 Initiator（可选 CHAP）</h3><div class="form-row"><div><label>Initiator IQN</label><input id="ge-in-iqn" placeholder="iqn.2025-01.com.example:client"></div><div><label>CHAP 用户</label><input id="ge-in-user" placeholder="可选"></div><div><label>CHAP 密码（≥8 位）</label><input id="ge-in-pass" type="password"></div></div><div class="form-row"><div><label>Mutual CHAP 用户</label><input id="ge-in-muser"></div><div><label>Mutual CHAP 密码</label><input id="ge-in-mpass" type="password"></div></div><div class="form-actions"><button class="btn primary" onclick="geAddInit(${js(id)})">添加 Initiator</button></div>`);
  };
  window.geAddInit = id => run(async()=>{ const u=val('ge-in-user')||null,p=val('ge-in-pass')||null,mu=val('ge-in-muser')||null,mp=val('ge-in-mpass')||null; await api(`/iscsi/targets/${encodeURIComponent(id)}/initiators`,{method:'POST',body:{iqn:val('ge-in-iqn'),chap_user:u,chap_password:p,mutual_user:mu,mutual_password:mp}}); toast('Initiator 已添加','ok'); loadGapTab(); });
  window.geDelInit = (id,iid) => run(async()=>{ await api(`/iscsi/targets/${encodeURIComponent(id)}/initiators/${encodeURIComponent(iid)}`,{method:'DELETE'}); toast('Initiator 已删除','ok'); loadGapTab(); });
  window.geEditInit = (id,i) => modal('编辑 Initiator · '+i.iqn,`<label>访问权限</label><select id="ge-ini-access"><option value="rw" ${i.access==='rw'?'selected':''}>读写</option><option value="ro" ${i.access==='ro'?'selected':''}>只读</option><option value="deny" ${i.access==='deny'?'selected':''}>拒绝</option></select><label>CHAP 模式</label><select id="ge-ini-mode"><option value="none">none</option><option value="single" ${i.chap_enabled?'selected':''}>single</option><option value="mutual" ${i.mutual_chap?'selected':''}>mutual</option></select><label>CHAP 用户名</label><input id="ge-ini-user" value="${esc(i.chap_user||'')}"><label>CHAP 密码（留空保持）</label><input id="ge-ini-pass" type="password"><label>Mutual 用户名</label><input id="ge-ini-muser" value="${esc(i.mutual_user||'')}"><label>Mutual 密码（留空保持）</label><input id="ge-ini-mpass" type="password"><div class="form-actions"><button class="btn primary" onclick="geSaveInit(${js(id)},${js(String(i.id))})">保存</button></div>`);
  window.geSaveInit = (id,iid) => run(async()=>{ const body={access:val('ge-ini-access'),chap_mode:val('ge-ini-mode'),chap_user:val('ge-ini-user')||null,chap_password:val('ge-ini-pass')||null,mutual_user:val('ge-ini-muser')||null,mutual_password:val('ge-ini-mpass')||null}; await api(`/iscsi/targets/${encodeURIComponent(id)}/initiators/${encodeURIComponent(iid)}`,{method:'PATCH',body}); closeModal(); toast('Initiator 已更新','ok'); loadGapTab(); });
  window.geShowExpandLun = (id,lunId) => modal('LUN 扩容',`<label>新容量（GB）</label><input id="ge-lun-gb" type="number" min="1" step="0.1" placeholder="扩大后的总容量 GB"><label>LUN ID</label><input id="ge-lun-id" value="${esc(lunId||'')}" placeholder="如 0"><div class="form-actions"><button class="btn primary" onclick="geExpandLun(${js(id)})">扩容</button></div>`);
  window.geExpandLun = id => run(async()=>{ await api(`/iscsi/targets/${encodeURIComponent(id)}/luns/${encodeURIComponent(val('ge-lun-id'))}/expand`,{method:'POST',body:{size_gb:num('ge-lun-gb')}}); closeModal(); toast('LUN 已扩容','ok'); loadGapTab(); });
  window.geShowIscsiSessions = (id,name) => run(async()=>{ const r=await api(`/iscsi/targets/${encodeURIComponent(id)}/sessions`); modal('Initiator 会话 · '+name,table(['会话 ID','Initiator','状态','操作'],list(r).map(s=>[esc(s.id||s.session_id||'-'),esc(s.initiator||s.initiator_name||'-'),esc(s.state||'-'),btn('断开','geDisconnectSession('+js(String(id))+','+js(String(s.id||s.session_id))+')','sm danger')]),'暂无活动会话')); });
  window.geDisconnectSession = async (id,sid) => { const c=await uiPrompt({title:'断开 iSCSI 会话',label:'输入 DISCONNECT 确认断开该 Initiator 会话',placeholder:'DISCONNECT'}); if(c===null) return; if(c!=='DISCONNECT'){ toast('确认文本必须为 DISCONNECT','err'); return; } run(async()=>{ await api(`/iscsi/targets/${encodeURIComponent(id)}/sessions/${encodeURIComponent(sid)}/disconnect`,{method:'POST',body:{confirm:c}}); toast('会话已断开','ok'); }); };

  // ---------- P1 search, upload, archives ----------
  async function renderSearchTab(){
    const [datasets,saved,stats,jobs] = await Promise.all([api('/files/datasets'),api('/files/search/saved').catch(()=>({items:[]})),api('/files/search/index/stats').catch(()=>({})),api('/files/search/index/jobs').catch(()=>({items:[]}))]);
    const opts=list(datasets).map(d=>`<option value="${esc(d.id)}">${esc(d.name)}</option>`).join('');
    const savedRows=list(saved).map(s=>[esc(s.name),esc(s.dataset_id),geQuerySummary(s.query),fmtDate(s.updated_at),btn('删除','geDelSaved('+js(String(s.id))+')','sm danger')]);
    const jobRows=list(jobs).map(j=>[esc(j.id),esc(j.dataset_id),stateTag(j.state),esc(j.scanned||0),fmtDate(j.created_at)]);
    const html=section('文件搜索（文件名 / 内容 / 筛选排序）',`<div class="toolbar"><select id="ge-s-ds">${opts}</select><input id="ge-s-q" placeholder="关键词，如 report 或 -tmp" style="min-width:220px"><select id="ge-s-mode"><option value="name">文件名</option><option value="content">内容搜索</option></select><select id="ge-s-sort"><option value="relevance">相关度</option><option value="modified">按修改时间</option><option value="size">按大小</option><option value="name">按名称</option></select><button class="btn sm primary" onclick="geSearch()">搜索</button><button class="btn sm" onclick="geRebuildIndex()">重建索引</button>${btn('保存当前搜索','geSaveSearch()')}</div><div id="ge-search-result"></div>`, 'file-search')+
      section('索引状态与任务',`<p class="sub">已索引条目：${esc(stats.entries??stats.indexed??0)} · 队列任务：${esc(stats.jobs??0)}</p>`+table(['任务 ID','数据集','状态','已扫描','创建时间'],jobRows,'暂无索引任务'), 'file-search')+
      section('已保存搜索',table(['名称','数据集','查询条件','更新时间','操作'],savedRows,'暂无保存搜索'), 'file-search');
    $('#gap-body').innerHTML=html;
  }
  window.geSearch = () => run(async()=>{ const qs=new URLSearchParams({dataset_id:val('ge-s-ds'),q:val('ge-s-q'),mode:val('ge-s-mode'),sort:val('ge-s-sort'),limit:'100'}); const r=await api('/files/search?'+qs.toString()); const items=r.items||[]; $('#ge-search-result').innerHTML=`${r.degraded?'<p class="sub">当前为实时扫描降级结果，重建索引后可获得完整内容搜索。</p>':''}`+table(['名称','路径','大小','匹配','摘要','操作'],items.map(f=>[`<b>${esc(f.name)}</b>`,esc(f.path),fmtBytes(f.size),tag(f.match||'-','info'),`<span class="sub">${esc((f.snippet||'').slice(0,120))}</span>`,`<a class="btn sm" target="_blank" href="/api/v1/files/content?dataset_id=${encodeURIComponent(val('ge-s-ds'))}&path=${encodeURIComponent(f.path)}">下载</a>`]),'未找到匹配文件'); });
  window.geSaveSearch = () => run(async()=>{ const name=await uiPrompt({title:'保存搜索',label:'搜索名称',placeholder:'例如：本月照片',maxlength:64}); if(name===null) return; await api('/files/search/saved',{method:'POST',body:{dataset_id:val('ge-s-ds'),name,query:{q:val('ge-s-q'),mode:val('ge-s-mode'),sort:val('ge-s-sort')}}}); toast('搜索已保存','ok'); loadGapTab(); });
  window.geDelSaved = id => run(async()=>{ await api('/files/search/saved/'+encodeURIComponent(id),{method:'DELETE'}); toast('已删除','ok'); loadGapTab(); });
  window.geRebuildIndex = () => run(async()=>{ await api('/files/search/index/rebuild',{method:'POST',body:{dataset_id:val('ge-s-ds')}}); toast('索引重建任务已创建','ok'); loadGapTab(); });
  // upload session + archives
  async function renderSearchTab2(){
    const ds=await dsOptions(); const html=`<div class="card" data-gap-key="upload-sessions" style="margin-top:14px"><div class="toolbar"><h3>分段上传会话</h3><span class="sub">大文件按 16 MiB 分片，支持断点续传会话</span></div><div class="toolbar"><select id="ge-up-ds">${ds}</select><input id="ge-up-path" placeholder="目标相对路径，如 uploads/demo.bin"><input id="ge-up-size" type="number" placeholder="文件大小（字节）" style="max-width:190px"><button class="btn sm primary" onclick="geCreateUpload()">创建上传会话</button></div><div id="ge-up-box" class="sub"></div></div>
      <div class="card" data-gap-key="archive-compress" style="margin-top:14px"><div class="toolbar"><h3>压缩</h3><span class="sub">支持 zip / tar.gz / 7z；密码压缩使用 7z 引擎，密码需两次确认</span></div>
        <div class="form-row">
          <div><label>数据集</label><select id="ge-ar-ds" onchange="geArchiveEstimate()">${ds}</select></div>
          <div style="grid-column:span 2"><label>源路径（每行一个，相对数据集根）</label><textarea id="ge-ar-paths" rows="3" placeholder="photos/2024&#10;docs/report.pdf" oninput="geArchiveName();geArchiveEstimate()"></textarea></div>
          <div><label>压缩格式</label><select id="ge-ar-fmt" onchange="geArchiveName();geArchivePwState()"><option value="zip">zip</option><option value="tar.gz">tar.gz</option><option value="7z">7z</option></select></div>
          <div style="grid-column:span 2"><label>目标归档路径（默认跟随首个源路径）</label><input id="ge-ar-dest" placeholder="photos/2024.zip" oninput="geArchiveAuto=null"></div>
          <div><label>压缩级别：<b id="ge-ar-level-val">6</b></label><input id="ge-ar-level" type="range" min="1" max="9" value="6" oninput="document.getElementById('ge-ar-level-val').textContent=this.value"></div>
          <div><label>密码（可选，8–128 字符）</label><input id="ge-ar-pass" type="password" autocomplete="new-password" oninput="geArchivePwState()"></div>
          <div><label>确认密码</label><input id="ge-ar-pass2" type="password" autocomplete="new-password" oninput="geArchivePwState()"></div>
        </div>
        <div id="ge-ar-est" class="sub" style="margin:8px 0"></div>
        <div id="ge-ar-pw-msg" class="sub"></div>
        <div class="form-actions"><button class="btn sm primary" onclick="geCompress()">${ico('i-archive')} 开始压缩</button></div>
      </div>
      <div class="card" data-gap-key="archive-extract" style="margin-top:14px"><div class="toolbar"><h3>解压</h3><span class="sub">先预览内容与安全性，再选择冲突策略解压</span></div>
        <div class="form-row">
          <div style="grid-column:span 2"><label>压缩包路径</label><input id="ge-ex-path" placeholder="archives/backup.zip" oninput="geArchiveExtractReset()"></div>
          <div><label>密码（加密包必填）</label><input id="ge-ex-pass" type="password" autocomplete="off"></div>
          <div><label>&nbsp;</label><button class="btn sm" onclick="gePreviewArchive()">${ico('i-file-search')} 预览压缩包</button></div>
        </div>
        <div id="ge-ar-preview"></div>
        <div id="ge-ex-form" class="hidden" style="margin-top:10px;border-top:1px solid var(--border-subtle);padding-top:10px">
          <div class="form-row">
            <div><label>解压目标目录（可选，默认数据集根）</label><input id="ge-ex-dest" placeholder="例如 restored"></div>
            <div><label>冲突时文件处理</label><select id="ge-ex-conflict"><option value="rename">重命名保留两份（推荐）</option><option value="skip">跳过已存在文件</option><option value="overwrite">覆盖已存在文件</option></select></div>
            <div><label>目录结构</label><label class="st-check-line"><input type="checkbox" id="ge-ex-sub" checked> 在目标下创建压缩包同名子目录</label></div>
          </div>
          <div class="form-actions"><button class="btn sm primary" id="ge-ex-confirm" onclick="geExtractArchive()">${ico('i-folder-open')} 确认解压</button></div>
        </div>
      </div>
      <div class="card" data-gap-key="archive-jobs" style="margin-top:14px"><div class="toolbar"><h3>压缩/解压任务</h3><button class="btn sm" onclick="geLoadArchiveJobs()">${ico('i-refresh')} 刷新</button></div><div id="ge-ar-jobs">加载中…</div></div>`;
    $('#gap-body').insertAdjacentHTML('beforeend',html);
    geArchiveName(); geArchivePwState(); geLoadArchiveJobs();
  }
  let geArchiveAuto=true;
  window.geArchiveName=()=>{
    const dest=$('#ge-ar-dest'); if(!dest) return;
    if(dest.value && !geArchiveAuto) return;
    const paths=($('#ge-ar-paths')?.value||'').split('\n').map(s=>s.trim()).filter(Boolean);
    const fmt=val('ge-ar-fmt')||'zip'; const ext=fmt==='tar.gz'?'tar.gz':fmt;
    if(!paths.length){ dest.value=''; return; }
    const first=paths[0].replace(/^\/+|\/+$/g,''); const parts=first.split('/'); const base=(parts.pop()||'archive'); const parent=parts.join('/');
    const stem=base.replace(/\.[^.]+$/,'')||'archive';
    const suffix=paths.length>1?`-等${paths.length}项`:'';
    dest.value=(parent?parent+'/':'')+stem+suffix+'.'+ext; geArchiveAuto=true;
  };
  window.geArchivePwState=()=>{
    const fmt=val('ge-ar-fmt'); const p=$('#ge-ar-pass'), p2=$('#ge-ar-pass2'), msg=$('#ge-ar-pw-msg'); if(!p) return;
    const tar=fmt==='tar.gz'; p.disabled=tar; p2.disabled=tar;
    if(tar){ msg.textContent='tar.gz 不支持内置密码，请选择 zip 或 7z'; return; }
    if(!p.value && !p2.value){ msg.textContent=''; return; }
    if(p.value.length<8){ msg.innerHTML='<span style="color:var(--danger)">密码至少 8 个字符</span>'; return; }
    if(p.value!==p2.value){ msg.innerHTML='<span style="color:var(--danger)">两次输入的密码不一致</span>'; return; }
    msg.innerHTML='<span style="color:var(--success)">两次密码一致</span>';
  };
  let geEstTimer=null;
  window.geArchiveEstimate=()=>{
    clearTimeout(geEstTimer); geEstTimer=setTimeout(async()=>{
      const out=$('#ge-ar-est'), ds=val('ge-ar-ds'); if(!out||!ds) return;
      const paths=($('#ge-ar-paths')?.value||'').split('\n').map(s=>s.trim()).filter(Boolean);
      if(!paths.length){ out.textContent='填写源路径后显示大小预估'; return; }
      try{ const r=await api('/files/archives/estimate',{method:'POST',body:{dataset_id:ds,paths}});
        const miss=(r.missing||[]).length;
        out.innerHTML=`包含 ${r.file_count} 个文件，源大小 ${fmtBytes(r.total_bytes)}；预估归档输出 ≤ ${fmtBytes(r.estimate_max_bytes)}（实际取决于内容可压缩性）`+(miss?`<span style="color:var(--danger)"> · ${miss} 个路径不存在</span>`:'');
      }catch(e){ out.textContent='大小预估失败：'+e.message; }
    },350);
  };
  window.geCompress = () => run(async()=>{
    const paths=($('#ge-ar-paths')?.value||'').split('\n').map(s=>s.trim()).filter(Boolean);
    if(!paths.length) return toast('请填写至少一个源路径','err');
    if(!val('ge-ar-dest')) return toast('请填写目标归档路径','err');
    const fmt=val('ge-ar-fmt'), pass=$('#ge-ar-pass')?.value||'', pass2=$('#ge-ar-pass2')?.value||'';
    if(fmt!=='tar.gz' && pass){ if(pass.length<8) return toast('密码至少 8 个字符','err'); if(pass!==pass2) return toast('两次输入的密码不一致','err'); }
    if(fmt!=='tar.gz' && pass2 && !pass) return toast('请输入密码','err');
    await api('/files/archives/compress',{method:'POST',body:{dataset_id:val('ge-ar-ds'),paths,dest_path:val('ge-ar-dest'),format:fmt,level:num('ge-ar-level')||6,password:(fmt!=='tar.gz'&&pass)?pass:null}});
    toast('压缩任务已创建','ok'); geArchiveAuto=true; geLoadArchiveJobs();
  });
  window.geArchiveExtractReset=()=>{ $('#ge-ex-form')?.classList.add('hidden'); $('#ge-ar-preview').innerHTML=''; };
  window.gePreviewArchive = () => run(async()=>{
    const path=val('ge-ex-path'); if(!path) return toast('请填写压缩包路径','err');
    const r=await api('/files/archives/preview',{method:'POST',body:{dataset_id:val('ge-ar-ds'),path,password:val('ge-ex-pass')||null}});
    const entries=list(r,'entries'); const unsafe=Number(r.unsafe_entries)||0; const trunc=!!r.truncated;
    const summary=`<div class="ge-arch-summary"><span>${ico('i-file-text')} 共 <b>${r.entry_count}</b> 个条目</span><span>解压后大小 <b>${fmtBytes(r.expanded_bytes)}</b></span>${r.password_used?'<span class="tag info">已使用密码</span>':''}${unsafe?`<span class="tag danger">${ico('i-alert-triangle')} ${unsafe} 个危险条目（路径穿越/符号链接），禁止解压</span>`:''}</div>`;
    const rows=entries.slice(0,300).map(e=>[esc(e.name)+(e.unsafe?' <span class="tag danger">危险</span>':''),e.is_dir?'目录':e.is_symlink?'符号链接':'文件',e.is_dir?'-':fmtBytes(e.size),e.compressed_size!=null?fmtBytes(e.compressed_size):'-']);
    $('#ge-ar-preview').innerHTML=summary+(trunc?`<p class="sub">仅展示前 ${entries.length} 个条目，压缩包共 ${r.entry_count} 个。</p>`:'')+table(['名称','类型','大小','压缩后'],rows,'压缩包为空');
    const form=$('#ge-ex-form'); if(form) form.classList.remove('hidden');
    const confirm=$('#ge-ex-confirm'); if(confirm){ confirm.disabled=unsafe>0; confirm.title=unsafe>0?'存在危险条目，禁止解压':''; }
  });
  window.geExtractArchive = () => run(async()=>{
    const path=val('ge-ex-path'); if(!path) return toast('请填写压缩包路径','err');
    const res=await api('/files/archives/extract',{method:'POST',body:{dataset_id:val('ge-ar-ds'),path,dest_path:val('ge-ex-dest')||null,password:val('ge-ex-pass')||null,conflict_policy:val('ge-ex-conflict')||'rename',create_subfolder:!!$('#ge-ex-sub')?.checked}});
    toast('解压任务已创建'+(res.subfolder?'，将解压到 '+res.subfolder+' 子目录':''),'ok'); geLoadArchiveJobs();
  });
  window.geCancelArchive = id => run(async()=>{ await api('/files/archives/'+encodeURIComponent(id)+'/cancel',{method:'POST',body:{}}); toast('任务已取消','ok'); geLoadArchiveJobs(); });
  window.geLoadArchiveJobs = async () => {
    const box=$('#ge-ar-jobs'); if(!box) return;
    try{
      const r=await api('/files/archives');
      const rows=list(r).map(j=>{
        const pct=Number(j.progress_pct)||0, total=Number(j.total_bytes)||0, done=Number(j.processed_bytes)||0, speed=Number(j.speed_bps)||0;
        const prog=['queued','running','cancelling'].includes(j.state)
          ? `<div class="ge-prog"><div class="ge-prog-track"><i style="width:${Math.max(0,Math.min(100,pct)).toFixed(1)}%"></i></div><span>${pct.toFixed(0)}%${total?` · ${fmtBytes(done)} / ${fmtBytes(total)}`:''}${speed>0?` · ${fmtBytes(speed)}/s`:''}</span></div>`
          : (j.output_path?`<span class="code">${esc(j.output_path)}</span>`:(j.error?`<span class="sub" style="color:var(--danger)">${esc(j.error)}</span>`:'-'));
        return [`<span class="code">${esc((j.id||'').slice(0,12))}</span>`,esc(j.action==='compress'?'压缩':j.action==='extract'?'解压':(j.action||'-')),esc(j.format||'-'),esc(j.dest_path||'-'),stateTag(j.state),prog,['queued','running','cancelling'].includes(j.state)?btn('取消','geCancelArchive('+js(String(j.id))+')','sm danger'):''];
      });
      box.innerHTML=table(['任务','动作','格式','路径','状态','进度/结果','操作'],rows,'暂无任务');
      if(list(r).some(j=>['queued','running','cancelling'].includes(j.state))) setTimeout(()=>{ if($('#ge-ar-jobs')) geLoadArchiveJobs(); },2000);
    }catch(e){ box.innerHTML=emptyBox(e.message); }
  }
  window.geCreateUpload = () => run(async()=>{ const r=await api('/files/uploads',{method:'POST',body:{dataset_id:val('ge-up-ds'),path:val('ge-up-path'),size_bytes:num('ge-up-size'),overwrite:true}}); $('#ge-up-box').innerHTML=`上传会话 <span class="code">${esc(r.upload_id)}</span> 已创建：分片 ${esc(r.part_size_bytes)} 字节 × ${esc(r.parts_total)} 片；<button class="btn sm" onclick="geUploadFile('${esc(r.upload_id)}')">选择文件并上传全部分片</button> <button class="btn sm" onclick="geCompleteUpload('${esc(r.upload_id)}')">完成会话</button> <button class="btn sm danger" onclick="geCancelUpload('${esc(r.upload_id)}')">取消</button>`; toast('上传会话已创建','ok'); });
  window.geUploadFile = async id => { const inp=document.createElement('input'); inp.type='file'; inp.onchange=async()=>{ const f=inp.files[0]; if(!f) return; try{ const sess=await api('/files/uploads/'+encodeURIComponent(id)); const ps=sess.part_size_bytes||16*1024*1024; const total=Math.ceil(f.size/ps); for(let i=0;i<total;i++){ const chunk=f.slice(i*ps,(i+1)*ps); const res=await fetch(`/api/v1/files/uploads/${encodeURIComponent(id)}/parts/${i+1}`,{method:'PUT',body:chunk,credentials:'same-origin'}); if(!res.ok){ const d=await res.json().catch(()=>({})); throw new Error(errText(d)); } toast(`已上传分片 ${i+1}/${total}`); } toast('全部分片已上传，请点击完成会话','ok'); }catch(e){showErr(e)} }; inp.click(); };
  window.geCompleteUpload = id => run(async()=>{ await api('/files/uploads/'+encodeURIComponent(id)+'/complete',{method:'POST',body:{}}); toast('上传已完成','ok'); });
  window.geCancelUpload = id => run(async()=>{ await api('/files/uploads/'+encodeURIComponent(id),{method:'DELETE'}); toast('上传会话已取消','ok'); });

  // ---------- A-56 GPU 与加速器 ----------
  async function renderAcceleratorsTab(){
    const data=await api('/hardware/accelerators');
    const devices=list(data), assignments=list(data,'assignments'), events=list(data,'events'), policy=data.policy||{};
    GE.accel = { devices, assignments, policy };
    let apps=[], vms=[];
    try{ apps=list(await api('/apps')); }catch(_){}
    try{ vms=list(await api('/vms')); }catch(_){}
    GE.accel.apps=apps; GE.accel.vms=vms;
    const caps=d=>{ const c=d.capabilities||{}; return [c.transcode&&'转码',c.encode&&'编码',c.ai&&'AI',c.passthrough&&'直通',c.unverified&&'未验证'].filter(Boolean).map(x=>tag(x,x==='未验证'?'warn':'info')).join(' ')||'<span class="sub">无已认证能力</span>'; };
    const stateText={ready:'可用',driver_error:'驱动异常',passthrough_only:'仅直通',unverified:'未验证'};
    const occ=d=>{ const o=d.occupancy||{}; if(!o.busy) return tag('空闲','ok'); const label=o.type==='transcode'?`媒体转码 ×${o.session_count||1}`:o.type==='app'?`应用 ${o.name}`:o.type==='vm'?`虚拟机 ${o.name}`:o.type; return tag('占用：'+label,o.type==='transcode'?'info':'warn'); };
    const devCards=devices.map(d=>{
      const st=d.selftest; const busy=!!(d.occupancy&&d.occupancy.busy); const exclusive=busy && (d.occupancy.type==='app'||d.occupancy.type==='vm');
      return `<div class="card accel-card"><div class="accel-head"><div><div class="eyebrow">${esc(d.vendor||'')} · ${esc(d.pci_address)}</div><h3>${esc(d.model||'加速设备')}</h3></div>${tag(stateText[d.state]||d.state||'未知',d.state==='ready'?'ok':(d.state==='driver_error'?'err':'warn'))}</div>
        <div class="accel-badges">${caps(d)}</div>
        <div class="accel-meta"><span>显存 ${d.vram_bytes?fmtBytes(d.vram_bytes):'-'}</span><span>驱动 ${esc(d.driver||'未加载')}</span><span>IOMMU 组 ${esc(d.iommu_group||'-')}</span><span>温度 ${d.temperature_c!=null?Number(d.temperature_c).toFixed(0)+' °C':'-'}</span><span>利用率 ${d.utilization_pct!=null?Number(d.utilization_pct).toFixed(0)+'%':'-'}</span></div>
        ${d.error?`<div class="accel-error">${ico('i-alert-triangle')} ${esc(d.error)}</div>`:''}
        ${st?`<div class="sub">自检：${st.ok?tag('通过','ok'):tag('未通过','warn')} · ${esc(st.detail||'')} · ${fmtDate(st.at)}</div>`:''}
        <div class="accel-state">${occ(d)}${(d.capabilities&&d.capabilities.unverified)?'<span class="sub">未验证设备，仅可直通，不提供转码加速</span>':''}</div>
        <div class="row-actions">${!exclusive?btn('分配','geAccelAssign('+js(String(d.pci_address))+')','sm primary'):''}${(d.capabilities&&d.capabilities.transcode)?btn('设为首选转码','geAccelPrefer('+js(String(d.pci_address))+')','sm'):''}${!exclusive&&d.driver_loaded?btn('运行自检','geAccelTest('+js(String(d.pci_address))+')','sm'):''}${busy&&d.occupancy.type==='transcode'?`<span class="sub">共享租约随播放结束自动释放</span>`:''}</div></div>`;
    }).join('');
    const empty=devices.length?'' : `<div class="empty">${data.items&&data.items.length===0?'未检测到 GPU 或驱动未加载':'未检测到 GPU 或驱动未加载'}</div>`;
    const asgRows=assignments.map(a=>[esc(a.assigned_type==='vm'?'虚拟机':a.assigned_type==='app'?'应用':a.assigned_type==='transcode'?'媒体转码':a.assigned_type),`<b>${esc(a.name||a.assigned_id)}</b>`,`<span class="code">${esc(a.pci_address)}</span>`,esc({exclusive:'独占',shared:'共享',session:'会话共享'}[a.mode]||a.mode),stateTag(a.status),fmtDate(a.started_at||a.created_at),a.assigned_type==='transcode'?'<span class="sub">会话结束自动释放</span>':btn('释放','geAccelRelease('+js(String(a.id))+','+js(String(a.pci_address))+')','sm danger')]);
    const evRows=events.map(e=>[fmtDate(e.created_at),stateTag(e.event_type==='assign'?'assigned':e.event_type==='release'?'released':e.event_type==='missing'?'missing':e.event_type),`<span class="code">${esc(e.pci_address||'-')}</span>`,esc(e.assigned_type||'-'),esc(e.assigned_id||'-'),`<span class="sub">${esc(e.detail||'')}</span>`]);
    const transDevs=devices.filter(d=>d.capabilities&&d.capabilities.transcode);
    const polHtml=`<div class="form-row"><div><label>自动选择空闲硬件</label><label class="st-check-line"><input type="checkbox" id="ge-gpu-auto" ${policy.auto_select!==false?'checked':''}> 自动选择空闲 GPU 转码（无空闲时按下方策略回退）</label></div><div><label>无硬件时回退 CPU（默认开）</label><label class="st-check-line"><input type="checkbox" id="ge-gpu-fallback" ${policy.cpu_fallback!==false?'checked':''}> 无空闲硬件时回退 CPU 转码</label></div><div><label>CPU 转码并发（1–4）</label><select id="ge-gpu-cpu">${[1,2,3,4].map(n=>`<option value="${n}" ${Number(policy.cpu_concurrency||2)===n?'selected':''}>${n} 路</option>`).join('')}</select></div><div><label>媒体转码优先设备</label><select id="ge-gpu-media"><option value="" ${!policy.media_gpu||policy.media_gpu==='auto'?'selected':''}>自动（空闲硬件）</option><option value="cpu" ${policy.media_gpu==='cpu'?'selected':''}>仅 CPU（不使用硬件）</option>${transDevs.map(d=>`<option value="${esc(d.pci_address)}" ${policy.media_gpu===d.pci_address?'selected':''}>${esc(d.model||d.pci_address)} · ${esc(d.pci_address)}</option>`).join('')}</select></div></div><div class="form-actions"><button class="btn sm primary" onclick="geAccelSavePolicy()">保存转码策略</button></div>`;
    const html=section('加速器概览',`<div class="accel-summary"><span>IOMMU：${data.iommu_enabled?tag('已启用','ok'):tag('未启用','warn')}</span><span>VFIO：${data.vfio_available?tag('可用','ok'):tag('不可用','warn')}</span><span>硬件转码会话：<b>${data.active_hw_sessions??0}</b></span><span>CPU 转码会话：<b>${data.cpu_active??0}</b> / ${Number(policy.cpu_concurrency||2)}</span></div><div class="row-actions"><button class="btn sm" onclick="geAccelProbe()">刷新探测</button><button class="btn sm" onclick="geAccelOpen('vms')">虚拟机 PCI 直通</button><button class="btn sm" onclick="geAccelOpen('apps')">应用 GPU 声明</button></div>` +
      `<div class="grid g2 accel-grid" style="margin-top:12px">${devCards||empty}</div>`, 'accel-devices')+
      section('转码策略', polHtml, 'GPU 转码会话按驱动能力共享；硬件编码失败自动回退 CPU', 'accel-policy')+
      section('设备分配', table(['负载类型','名称','设备 ID','分配方式','状态','开始时间','操作'],asgRows,'当前没有设备分配'), 'accel-assignments')+
      section('占用历史', table(['时间','事件','设备','负载类型','负载 ID','详情'],evRows,'暂无占用/释放记录'),'最近 200 次分配、释放、自检与掉线事件', 'accel-assignments');
    $('#gap-body').innerHTML=html;
  }
  window.geAccelOpen = t => { if(t==='vms'){ gapGo('vms'); return; } gapGo('apps'); };
  window.geAccelProbe = () => run(async()=>{ await api('/hardware/accelerators/probe',{method:'POST',body:{}}); toast('设备探测已完成','ok'); loadGapTab(); });
  window.geAccelSavePolicy = () => run(async()=>{ await api('/hardware/accelerators/policy',{method:'PUT',body:{auto_select:chk('ge-gpu-auto'),cpu_fallback:chk('ge-gpu-fallback'),cpu_concurrency:Number(val('ge-gpu-cpu')||2),media_gpu:val('ge-gpu-media')||''}}); toast('转码策略已保存','ok'); loadGapTab(); });
  window.geAccelPrefer = pci => run(async()=>{ const p=GE.accel?.policy||{}; await api('/hardware/accelerators/policy',{method:'PUT',body:{auto_select:p.auto_select!==false,cpu_fallback:p.cpu_fallback!==false,cpu_concurrency:Number(p.cpu_concurrency||2),media_gpu:pci}}); toast('已设为首选转码设备','ok'); loadGapTab(); });
  window.geAccelTest = pci => run(async()=>{ toast('正在运行自检（最多 8 秒）…','info',1200); const r=await api('/hardware/accelerators/selftest',{method:'POST',body:{pci_address:pci}}); const res=r.result||{}; toast((res.ok?'自检通过：':'自检未通过：')+(res.detail||'')+'（'+(res.duration_ms||0)+' ms）',res.ok?'ok':'warn',4500); loadGapTab(); });
  window.geAccelAssign = pci => {
    const apps=GE.accel?.apps||[], vms=GE.accel?.vms||[];
    if(!apps.length && !vms.length) return toast('没有可分配的应用或虚拟机','err');
    const opts=[...apps.map(a=>`<option value="app:${esc(a.id)}">应用 · ${esc(a.name)}</option>`),...vms.map(v=>`<option value="vm:${esc(v.id)}">虚拟机 · ${esc(v.name)}${v.state&&v.state!=='shutoff'?'（'+esc(v.state)+'）':''}</option>`)].join('');
    modal('分配加速设备 · '+pci,`<p class="sub">设备 <span class="code">${esc(pci)}</span> 将以独占租约分配给目标负载；同一设备不可同时分配给虚拟机、应用或硬件转码。</p><div class="form-row"><div><label>目标负载</label><select id="ge-gpu-target">${opts}</select></div></div><label class="st-check-line"><input type="checkbox" id="ge-gpu-decl" checked> 若目标为应用，自动写入 manifest：requires_gpu=true</label><p class="sub">分配给虚拟机要求虚拟机已停止且 IOMMU/VFIO 可用；分配应用会自动重建容器，失败自动回滚。</p><div class="form-actions"><button class="btn primary" onclick="geAccelAssignSubmit(${js(pci)})">确认分配</button><button class="btn" onclick="closeModal()">取消</button></div>`);
  };
  window.geAccelAssignSubmit = pci => run(async()=>{
    const raw=val('ge-gpu-target'); const i=raw.indexOf(':'); const type=raw.slice(0,i), id=raw.slice(i+1);
    if(type==='app' && chk('ge-gpu-decl')) await api('/apps/'+encodeURIComponent(id)+'/manifest',{method:'PUT',body:{requires_gpu:true}});
    await api('/hardware/accelerators/assign',{method:'POST',body:{pci_address:pci,target_type:type,target_id:id}});
    closeModal(); toast('设备已分配','ok'); loadGapTab();
  });
  window.geAccelRelease = (id,pci) => run(async()=>{ if(!await uiConfirm('释放设备 '+pci+' 的分配租约？请确认负载已停止。')) return; await api('/hardware/accelerators/release',{method:'POST',body:{assignment_id:id}}); toast('设备已释放','ok'); loadGapTab(); });

  // ---------- P2 config backup ----------
  async function renderCfgBackupTab(){
    const [backs,jobs,plans,reports] = await Promise.all([api('/backup/config').catch(()=>({items:[]})),api('/backup/config/restore-jobs').catch(()=>({items:[]})),api('/backup/verify-plans').catch(()=>({items:[]})),api('/backup/config/verify-reports').catch(()=>({reports:[],actions:[]}))]);
    const bRows=list(backs).map(b=>[esc(b.name),stateTag(b.status),fmtBytes(b.size_bytes),fmtDate(b.created_at),`<div class="row-actions"><a class="btn sm" href="/api/v1/backup/config/${encodeURIComponent(b.id)}/download">下载</a>${btn('校验','geVerifyBackup('+js(String(b.id))+')')}${btn('删除','geDelConfigBackup('+js(String(b.id))+')','sm danger')}</div>`]);
    const jState = j => {
      const p=j.preflight||{}, r=j.result||{};
      const deadline = j.confirm_deadline || (j.state==='awaiting_confirmation' ? r.confirm_deadline : null);
      const expire = j.expires_at || (j.state==='protection_pending' || j.state==='preflight' ? p.expires_at : null);
      switch(j.state){
        case 'preflight': return tag('预检查完成','info')+(expire?`<div class="sub" data-cfg-deadline="${esc(expire)}">预检查有效期计算中</div>`:'');
        case 'protection_pending': return tag('待释放保护','warn')+(expire?`<div class="sub" data-cfg-deadline="${esc(expire)}">预检查有效期计算中</div>`:'');
        case 'applying': return tag('应用中','info');
        case 'awaiting_confirmation': return tag('待确认保留','warn')+(deadline?`<div class="sub" data-cfg-deadline="${esc(deadline)}">自动回滚倒计时计算中</div>`:'');
        case 'rolled_back': return tag('已自动回滚','info')+`<div class="sub">${fmtDate(r.rolled_back_at)} 未确认已恢复原配置</div>`;
        case 'rollback_failed': return tag('回滚失败','err')+`<div class="sub">${esc(r.auto_rollback_error||'')}</div>`;
        case 'expired': return tag('检查已过期','warn');
        case 'completed': return tag('已保留新配置','ok');
        default: return stateTag(j.state);
      }
    };
    const jRows=list(jobs).map(j=>{
      const p=j.preflight||{}, r=j.result||{};
      const info = `${esc(p.source_system_version||'—')} · ${p.include_sensitive?'含敏感项':'不含敏感项'}`;
      let acts = '';
      if(j.state==='preflight' || j.state==='protection_pending') acts += btn('保护状态','geRestoreProtection('+js(String(j.id))+')');
      if(j.state==='protection_pending') acts += btn('应用恢复','geShowApplyRestore('+js(String(j.id))+')','sm primary');
      if(j.state==='awaiting_confirmation') acts += btn('保留新配置','geShowConfirmRestore('+js(String(j.id))+')','sm primary');
      if(['applying','awaiting_confirmation','rolled_back','rollback_failed','expired','completed'].includes(j.state)) acts += btn('详情','geShowCfgJob('+js(String(j.id))+')');
      return [`<span class="code">${esc((j.id||'').slice(0,12))}</span><div class="sub">${esc(j.backup_id||'')}</div>`, jState(j), info, fmtDate(j.created_at), `<div class="row-actions" style="flex-wrap:wrap">${acts}</div>`];
    });
    const pRows=list(plans).map(p=>[esc(p.name),esc(p.schedule),esc(p.target_id||'全局'),p.ignore_protection?tag('忽略保护','warn'):tag('保护','ok'),p.enabled?tag('启用','ok'):tag('停用','warn'),p.last_run_at?fmtDate(p.last_run_at):'从未',esc(p.last_status||'-'),`<div class="row-actions">${btn('立即校验','geRunPlan('+js(String(p.id))+')')}${btn('删除','geDelPlan('+js(String(p.id))+')','sm danger')}</div>`]);
    const rRows=list(reports,'reports').map(r=>[fmtDate(r.created_at),stateTag(r.status),esc(r.checked_objects),esc(r.summary)]);
    const html=section('系统配置备份',`<div class="toolbar"><input id="ge-cb-name" placeholder="备份名称"><label class="sub"><input id="ge-cb-sens" type="checkbox" style="width:auto"><span>包含敏感项（需 ≥12 位密码）</span></label><input id="ge-cb-pass" type="password" placeholder="敏感项加密密码"><input id="ge-cb-cur" type="password" placeholder="当前账户密码"><button class="btn sm primary" onclick="geExportConfig()">导出配置备份</button>${btn('导入前检查','geShowImportPreflight()')}<a class="btn sm" href="/api/v1/backup/health-report" target="_blank">健康报告 JSON</a><a class="btn sm" href="/api/v1/backup/health-report?format=html" target="_blank">HTML</a></div>`+table(['名称','状态','大小','创建时间','操作'],bRows,'暂无配置备份'), 'config-export')+
      section('配置恢复任务',table(['任务','状态','备份版本/敏感项','创建时间','操作'],jRows,'暂无恢复任务'),'应用恢复会重启系统并进入 10 分钟确认期：恢复后请在提示条点击“保留新配置”，超时将自动回滚到导入前配置并再次重启', 'config-restore')+
      section('完整性校验计划',`<div class="toolbar"><input id="ge-vp-name" placeholder="计划名称"><input id="ge-vp-sched" value="0 4 * * *" placeholder="Cron 5 段" style="max-width:150px"><label class="sub"><input id="ge-vp-ignore" type="checkbox" style="width:auto"><span>忽略保护标记</span></label><button class="btn sm primary" onclick="geCreatePlan()">新增计划</button></div>`+table(['名称','计划','目标','保护','状态','上次运行','结果','操作'],pRows,'暂无校验计划'), 'config-verify')+
      section('校验报告与完整性处置',`<h3>校验报告</h3>`+table(['时间','状态','检查项','摘要'],rRows,'暂无报告')+
      `<div class="toolbar" style="margin-top:10px"><select id="ge-int-act"><option value="mark_corrupt">标记损坏</option><option value="quarantine">隔离</option><option value="repair">修复</option><option value="restore_from_snapshot">从快照恢复</option></select><input id="ge-int-target" placeholder="目标配置备份 ID（可选）"><input id="ge-int-note" placeholder="备注"><button class="btn sm" onclick="geIntegrityAction()">记录完整性处置</button></div>`, 'config-verify');
    $('#gap-body').innerHTML=html;
    geCfgTick();
    clearInterval(window._GE_CFG_TIMER);
    if(document.querySelector('[data-cfg-deadline]')) window._GE_CFG_TIMER=setInterval(geCfgTick,1000);
  }
  function geCfgTick(){
    document.querySelectorAll('[data-cfg-deadline]').forEach(el=>{
      const t=Date.parse(el.getAttribute('data-cfg-deadline')); if(isNaN(t)){ el.textContent='有效期未记录'; return; }
      const left=Math.floor((t-Date.now())/1000);
      if(left<=0){ el.textContent = el.textContent.includes('自动回滚') ? '确认期已结束（等待系统执行自动回滚）' : '检查结果已过期，请重新上传并检查'; return; }
      const m=Math.floor(left/60), sec=left%60;
      const prefix = el.textContent.includes('自动回滚') ? '距离自动回滚 ' : '有效期剩余 ';
      el.textContent = prefix + `${m}:${String(sec).padStart(2,'0')}`;
    });
  }
  window.geExportConfig = () => run(async()=>{ await api('/backup/config/export',{method:'POST',body:{name:val('ge-cb-name'),include_sensitive:chk('ge-cb-sens'),passphrase:val('ge-cb-pass')||null,current_password:val('ge-cb-cur')}}); toast('配置备份已导出','ok'); loadGapTab(); });
  window.geVerifyBackup = id => run(async()=>{ await api(`/backup/config/${encodeURIComponent(id)}/verify`,{method:'POST',body:{}}); toast('校验完成','ok'); loadGapTab(); });
  window.geDelConfigBackup = id => run(async()=>{ await api('/backup/config/'+encodeURIComponent(id),{method:'DELETE'}); toast('已删除','ok'); loadGapTab(); });
  window.geShowImportPreflight = () => modal('导入配置前检查（仅 Owner）',`<label>备份文件（≤100 MiB，版本不得高于当前系统）</label><input id="ge-imp-file" type="file" accept=".json,.linasbackup,.linasconfig.enc,.enc"><label>备份密码（如导出时启用敏感项加密）</label><input id="ge-imp-pass" type="password"><label>MFA 二次验证：6 位动态码或当前账户密码（已启用 MFA 的 Owner 必填；未启用 MFA 可留空）</label><input id="ge-imp-code" type="password" autocomplete="off" placeholder="6 位动态码 / 当前账户密码"><p class="sub">预检查仅解密到内存并校验完整性，不写入任何配置；结果 10 分钟内有效。通过后需在恢复任务中释放保护并输入 RESTORE CONFIG + Owner 密码应用。</p><div class="form-actions"><button class="btn primary" onclick="geImportPreflight()">上传并检查</button></div>`);
  window.geImportPreflight = () => run(async()=>{ const f=$('#ge-imp-file')?.files?.[0]; if(!f) throw new Error('请选择备份文件'); if(f.size>100*1024*1024) throw new Error('备份文件超过 100 MiB'); const rv=val('ge-imp-code').trim(); if(rv){ await api('/auth/reverify',{method:'POST',body:/^\d{6}$/.test(rv)?{code:rv}:{password:rv}}); } const b64=await new Promise((res,rej)=>{ const fr=new FileReader(); fr.onload=()=>res(String(fr.result).split(',')[1]||''); fr.onerror=rej; fr.readAsDataURL(f); }); const r=await api('/backup/config/import/preflight',{method:'POST',body:{filename:f.name,content_base64:b64,passphrase:val('ge-imp-pass')||null}}); closeModal(); modal('检查结果',`<div class="kv"><div class="k">来源版本</div><div>${esc(r.preflight?.source_system_version||'—')}</div><div class="k">包含敏感项</div><div>${r.preflight?.include_sensitive?tag('是（将替换凭据与密钥）','warn'):tag('否','ok')}</div><div class="k">表数量</div><div>${(r.preflight?.tables||[]).length}</div><div class="k">有效期至</div><div data-cfg-deadline="${esc(r.expires_at||'')}">${fmtDate(r.expires_at)}</div></div><div class="sub" style="margin-top:8px">${esc((r.preflight?.warnings||[]).join('；'))}</div><pre class="code" style="white-space:pre-wrap;max-height:220px;overflow:auto;margin-top:8px">${geViz(r.preflight?.tables||[])}</pre><p class="sub">检查通过未写配置。请在配置恢复任务中释放保护，再点击应用恢复。</p><div class="form-actions"><button class="btn primary" onclick="closeModal();geCfgTick();loadGapTab()">知道了</button></div>`); loadGapTab(); });
  window.geRestoreProtection = id => run(async()=>{ const r=await api(`/backup/config/restore-jobs/${encodeURIComponent(id)}/protection`); modal('恢复前保护状态',`${geViz(r)}<label>当前账户密码</label><input id="ge-rp-pass" type="password"><label>确认文本（RELEASE PROTECTION）</label><input id="ge-rp-confirm"><div class="form-actions"><button class="btn danger" onclick="geReleaseProtection(${js(id)})">释放保护</button></div>`); });
  window.geReleaseProtection = id => run(async()=>{ await api(`/backup/config/restore-jobs/${encodeURIComponent(id)}/release-protection`,{method:'POST',body:{current_password:val('ge-rp-pass'),confirm:val('ge-rp-confirm')}}); closeModal(); toast('保护已释放','ok'); });
  window.geShowApplyRestore = id => modal('应用配置恢复',`<p class="sub">应用恢复前会创建当前系统配置加密快照；应用后系统会立即重启生效，并进入 <b>10 分钟确认期</b>：重启后请在配置恢复任务中点击“保留新配置”，超时未确认将自动回滚到导入前配置并重启。</p><label>Owner 当前账户密码</label><input id="ge-ap-pass" type="password" autocomplete="current-password"><label>确认文本（请输入 RESTORE CONFIG）</label><input id="ge-ap-confirm" placeholder="RESTORE CONFIG" autocomplete="off"><div class="form-actions"><button class="btn danger" onclick="geApplyRestore(${js(id)})">应用恢复并重启</button><button class="btn" onclick="closeModal()">取消</button></div>`);
  window.geApplyRestore = id => run(async()=>{ const body={current_password:val('ge-ap-pass'),confirm:val('ge-ap-confirm').trim()}; if(!body.current_password) throw new Error('请输入当前账户密码'); if(body.confirm!=='RESTORE CONFIG') throw new Error('确认文本必须为 RESTORE CONFIG'); const r=await api(`/backup/config/restore-jobs/${encodeURIComponent(id)}/apply`,{method:'POST',body}); closeModal(); modal('配置已应用，等待确认',`<p>${tag('已应用','ok')} 新配置已写入，系统${r.reboot_requested?'已请求重启':'重启请求未成功：'+esc(r.reboot_error||'未知原因')}。</p><p><b>确认截止：</b><span data-cfg-deadline="${esc(r.confirm_deadline||'')}">${fmtDate(r.confirm_deadline)}</span>（10 分钟内未点击“保留新配置”将自动回滚并重启）</p><p class="sub">若当前页面因重启断开：重新打开管理台并登录后，进入 控制台 → 系统/运维 → 配置备份 → 配置恢复任务，点击“保留新配置”（需要输入 KEEP NEW CONFIG 与账户密码）。</p><div class="form-actions"><button class="btn primary" onclick="closeModal();loadGapTab()">我知道了</button></div>`); clearInterval(window._GE_CFG_TIMER); window._GE_CFG_TIMER=setInterval(geCfgTick,1000); setTimeout(()=>run(async()=>{ const x=await api(`/backup/config/restore-jobs/${encodeURIComponent(id)}`); window._GE_PENDING_CONFIRM=x; if(x.state==='awaiting_confirmation'){ modal('需要确认保留新配置',`<p>系统重启后需在 10 分钟内确认保留新配置。剩余时间：<b data-cfg-deadline="${esc(x.confirm_deadline||'')}">${fmtDate(x.confirm_deadline)}</b></p><label>Owner 当前账户密码</label><input id="ge-cf-pass" type="password" autocomplete="current-password"><label>确认文本（请输入 KEEP NEW CONFIG）</label><input id="ge-cf-confirm" placeholder="KEEP NEW CONFIG" autocomplete="off"><div class="form-actions"><button class="btn primary" onclick="geConfirmRestore(${js(id)})">保留新配置</button><button class="btn" onclick="closeModal()">稍后处理</button></div>`); geCfgTick(); } }).catch(()=>{}), 1500); loadGapTab(); });
  window.geShowConfirmRestore = id => modal('保留新配置',`<p>确认保留本次恢复的系统配置并取消 10 分钟自动回滚。确认后在任务详情中可查看结果。</p><label>Owner 当前账户密码</label><input id="ge-cf-pass" type="password" autocomplete="current-password"><label>确认文本（请输入 KEEP NEW CONFIG）</label><input id="ge-cf-confirm" placeholder="KEEP NEW CONFIG" autocomplete="off"><div class="form-actions"><button class="btn primary" onclick="geConfirmRestore(${js(id)})">保留新配置</button><button class="btn" onclick="closeModal()">取消</button></div>`);
  window.geConfirmRestore = id => run(async()=>{ const body={current_password:val('ge-cf-pass'),confirm:val('ge-cf-confirm').trim()}; if(!body.current_password) throw new Error('请输入当前账户密码'); if(body.confirm!=='KEEP NEW CONFIG') throw new Error('确认文本必须为 KEEP NEW CONFIG'); await api(`/backup/config/restore-jobs/${encodeURIComponent(id)}/confirm`,{method:'POST',body}); closeModal(); toast('已确认保留新配置，自动回滚已取消','ok'); loadGapTab(); });
  window.geShowCfgJob = async id => run(async()=>{ const r=await api(`/backup/config/restore-jobs/${encodeURIComponent(id)}`); modal('配置恢复任务详情',`<div class="kv"><div class="k">状态</div><div>${stateTag(r.state||'')}</div><div class="k">来源版本</div><div>${esc(r.preflight?.source_system_version||'—')}</div><div class="k">创建时间</div><div>${fmtDate(r.created_at)}</div><div class="k">应用时间</div><div>${r.applied_at?fmtDate(r.applied_at):'—'}</div><div class="k">自动回滚截止</div><div>${r.confirm_deadline?fmtDate(r.confirm_deadline):'—'}</div><div class="k">回滚快照</div><div class="code">${esc(r.result?.pre_restore_snapshot||'—')}</div>${r.result?.error?`<div class="k">错误</div><div>${esc(r.result.error)}</div>`:''}${r.result?.auto_rollback_error?`<div class="k">回滚错误</div><div>${esc(r.result.auto_rollback_error)}</div>`:''}${r.blockers?.length?`<div class="k">阻塞项</div><div>${esc(r.blockers.join('；'))}</div>`:''}</div><div class="form-actions">${r.state==='awaiting_confirmation'?`<button class="btn primary" onclick="closeModal();geShowConfirmRestore(${js(id)})">保留新配置</button>`:''}<button class="btn" onclick="closeModal()">关闭</button></div>`); });
  window.geCreatePlan = () => run(async()=>{ await api('/backup/verify-plans',{method:'POST',body:{name:val('ge-vp-name'),schedule:val('ge-vp-sched'),ignore_protection:chk('ge-vp-ignore'),enabled:true}}); toast('校验计划已创建','ok'); loadGapTab(); });
  window.geRunPlan = id => run(async()=>{ await api(`/backup/verify-plans/${encodeURIComponent(id)}/run`,{method:'POST',body:{}}); toast('校验执行完成','ok'); loadGapTab(); });
  window.geDelPlan = id => run(async()=>{ await api('/backup/verify-plans/'+encodeURIComponent(id),{method:'DELETE'}); toast('计划已删除','ok'); loadGapTab(); });
  window.geIntegrityAction = () => run(async()=>{ await api('/backup/integrity-actions',{method:'POST',body:{action:val('ge-int-act'),target_id:val('ge-int-target')||null,note:val('ge-int-note')}}); toast('处置已记录','ok'); loadGapTab(); });

  // ---------- P3 security ----------
  async function renderSecurityTab(){
    const [base,ret,sftp,keys,rules,sess] = await Promise.all([api('/security/baseline').catch(()=>({checks:[]})),api('/audit/retention').catch(()=>({})),api('/security/sftp-groups').catch(()=>({items:[]})),api('/account/ssh-keys').catch(()=>({items:[]})),api('/security/ssh-access-rules').catch(()=>({items:[]})),api('/security/ssh-sessions').catch(()=>({items:[]}))]);
    const checks=list(base,'checks').length?list(base,'checks'):(Array.isArray(base)?base:[]);
    const fixable=new Set(['ssh_password','ssh_root_login','firewall','firewall_default_drop','auto_update','smb_min_protocol','smb_multichannel']);
    const bRows=checks.map(c=>[esc(c.title||c.id),c.passed||c.status===true||c.status==='pass'?tag('通过','ok'):tag('未通过','err'),esc(c.detail||''),fixable.has(c.id)?btn('一键修复','geBaselineFix('+js(c.id)+')'):'<span class="sub">需在对应模块处理</span>']);
    const sRows=list(sftp).map(x=>[esc(x.group_name),esc(x.path),x.chroot?tag('chroot','info'):'-',x.writable?tag('可写','warn'):'只读',x.enabled?tag('启用','ok'):tag('停用','warn'),`<div class="row-actions">${btn('编辑','geEditSftp('+js(String(x.id))+','+js(x)+')')}${btn('删除','geDelSftp('+js(String(x.id))+')','sm danger')}</div>`]);
    const kRows=list(keys).map(k=>[esc(k.name),esc(k.type||'-'),`<span class="code">${esc(k.fingerprint||'')}</span>`,fmtDate(k.created_at),btn('删除','geDelSshKey('+js(String(k.id))+')','sm danger')]);
    const rRows=list(rules).map(r=>[esc(r.kind),esc(r.value),esc(r.note||''),btn('删除','geDelSshRule('+js(String(r.id))+')','sm danger')]);
    const seRows=list(sess).map(s=>[esc(s.peer||'-'),esc(s.local||'-'),esc(s.process||'-'),esc(s.protocol||'ssh'),btn('断开','geKickSsh('+js(String(s.id))+')','sm danger')]);
    const html=section('安全基线（A-82）',`<div class="toolbar">${btn('重新检查','geRunBaseline()')}<a class="btn sm" href="/api/v1/security/baseline/export" target="_blank">导出 JSON</a><a class="btn sm" href="/api/v1/security/baseline/export?format=csv" target="_blank">导出 CSV</a></div>`+table(['检查项','结果','详情','操作'],bRows,'暂无基线结果'), 'security-baseline')+
      section('审计导出与保留（A-83）',`<div class="toolbar"><input id="ge-au-action" placeholder="动作筛选，如 auth"><select id="ge-au-outcome"><option value="">全部结果</option><option value="success">success</option><option value="failure">failure</option><option value="denied">denied</option></select><button class="btn sm" onclick="geExportAudit('csv')">导出 CSV</button><button class="btn sm" onclick="geExportAudit('jsonl')">导出 JSONL</button></div><div class="toolbar"><label class="sub">在线保留天数</label><input id="ge-au-days" type="number" min="30" max="3650" value="${esc(ret.online_days||ret.retention?.online_days||365)}" style="max-width:120px"><button class="btn sm primary" onclick="geSaveRetention()">保存保留期限</button></div>`, 'audit-retention')+
      section('SFTP 组策略（A-84）',`<div class="toolbar"><input id="ge-sg-group" placeholder="组名"><input id="ge-sg-path" value="/mnt" placeholder="/mnt 或 /homes 下路径"><label class="sub"><input id="ge-sg-chroot" type="checkbox" style="width:auto" checked><span>chroot</span></label><label class="sub"><input id="ge-sg-write" type="checkbox" style="width:auto"><span>可写</span></label><button class="btn sm primary" onclick="geAddSftp()">添加组策略</button></div>`+table(['组','路径','chroot','权限','状态','操作'],sRows,'暂无 SFTP 组策略'), 'sftp-groups')+
      section('个人 SSH 公钥',`<div class="toolbar"><input id="ge-key-name" placeholder="名称"><textarea id="ge-key-pub" rows="2" placeholder="ssh-ed25519 AAAA... comment"></textarea><button class="btn sm primary" onclick="geAddSshKey()">添加公钥</button></div>`+table(['名称','类型','指纹','添加时间','操作'],kRows,'暂无 SSH 公钥'), 'ssh-keys')+
      section('SSH 访问控制与会话',`<div class="toolbar"><select id="ge-rule-kind"><option value="allow">允许</option><option value="deny">拒绝</option></select><input id="ge-rule-value" placeholder="用户名、user@host 或 group:组名"><input id="ge-rule-note" placeholder="备注"><button class="btn sm primary" onclick="geAddSshRule()">添加规则</button></div>`+table(['类型','值','备注','操作'],rRows,'暂无 SSH 访问规则')+`<h3 style="margin-top:12px">活动会话</h3>`+table(['远端地址','本地地址','进程','协议','操作'],seRows,'暂无 SSH 会话'), 'ssh-access');
    $('#gap-body').innerHTML=html;
  }
  window.geRunBaseline = () => run(async()=>{ await api('/security/baseline'); toast('基线检查已刷新','ok'); loadGapTab(); });
  window.geBaselineFix = async id => { const need=['ssh_password','ssh_root_login'].includes(id); const expect='FIX '+id.toUpperCase(); let confirm=null; if(need){ confirm=await uiPrompt({title:'安全基线修复确认',label:'请输入 '+expect+' 确认修复 '+id,placeholder:expect}); if(confirm===null) return; if(confirm!==expect){ toast('确认文本必须为 '+expect,'err'); return; } } run(async()=>{ const r=await api('/security/baseline/fix',{method:'POST',body:{check_id:id,confirm:confirm||undefined}}); toast(r.message||'修复完成','ok'); loadGapTab(); }); };
  window.geExportAudit = fmt => run(async()=>{ const qs=new URLSearchParams({format:fmt,limit:'100000'}); if(val('ge-au-action')) qs.set('action',val('ge-au-action')); if(val('ge-au-outcome')) qs.set('outcome',val('ge-au-outcome')); const res=await fetch('/api/v1/audit/export?'+qs.toString(),{credentials:'same-origin'}); if(!res.ok){ const d=await res.json().catch(()=>({})); throw new Error(errText(d)); } const blob=await res.blob(); const a=document.createElement('a'); a.href=URL.createObjectURL(blob); a.download='linas-audit.'+fmt; a.click(); setTimeout(()=>URL.revokeObjectURL(a.href),1500); toast('审计日志已导出','ok'); });
  window.geSaveRetention = () => run(async()=>{ await api('/audit/retention',{method:'PUT',body:{online_days:num('ge-au-days')}}); toast('保留期限已保存','ok'); });
  window.geAddSftp = () => run(async()=>{ await api('/security/sftp-groups',{method:'POST',body:{group_name:val('ge-sg-group'),path:val('ge-sg-path'),chroot:chk('ge-sg-chroot'),writable:chk('ge-sg-write'),enabled:true}}); toast('SFTP 组策略已添加','ok'); loadGapTab(); });
  window.geEditSftp = (id,x) => modal('编辑 SFTP 组策略',`<label>组名</label><input id="ge-sge-group" value="${esc(x.group_name||'')}"><label>路径（/mnt 或 /homes 下）</label><input id="ge-sge-path" value="${esc(x.path||'')}"><label>chroot</label><select id="ge-sge-chroot"><option value="true" ${x.chroot?'selected':''}>开启</option><option value="false" ${!x.chroot?'selected':''}>关闭</option></select><label>可写</label><select id="ge-sge-write"><option value="true" ${x.writable?'selected':''}>可写</option><option value="false" ${!x.writable?'selected':''}>只读</option></select><label>启用</label><select id="ge-sge-en"><option value="true" ${x.enabled?'selected':''}>启用</option><option value="false" ${!x.enabled?'selected':''}>停用</option></select><div class="form-actions"><button class="btn primary" onclick="geSaveSftpEdit(${js(id)})">保存</button></div>`);
  window.geSaveSftpEdit = id => run(async()=>{ await api('/security/sftp-groups/'+encodeURIComponent(id),{method:'PUT',body:{group_name:val('ge-sge-group'),path:val('ge-sge-path'),chroot:val('ge-sge-chroot')==='true',writable:val('ge-sge-write')==='true',enabled:val('ge-sge-en')==='true'}}); closeModal(); toast('SFTP 组策略已更新','ok'); loadGapTab(); });
  window.geDelSftp = id => run(async()=>{ await api('/security/sftp-groups/'+encodeURIComponent(id),{method:'DELETE'}); toast('已删除','ok'); loadGapTab(); });
  window.geAddSshKey = () => run(async()=>{ await api('/account/ssh-keys',{method:'POST',body:{name:val('ge-key-name'),public_key:val('ge-key-pub')}}); toast('公钥已添加','ok'); loadGapTab(); });
  window.geDelSshKey = id => run(async()=>{ await api('/account/ssh-keys/'+encodeURIComponent(id),{method:'DELETE'}); toast('已删除','ok'); loadGapTab(); });
  window.geAddSshRule = () => run(async()=>{ await api('/security/ssh-access-rules',{method:'POST',body:{kind:val('ge-rule-kind'),value:val('ge-rule-value'),note:val('ge-rule-note')}}); toast('规则已添加','ok'); loadGapTab(); });
  window.geDelSshRule = id => run(async()=>{ await api('/security/ssh-access-rules/'+encodeURIComponent(id),{method:'DELETE'}); toast('已删除','ok'); loadGapTab(); });
  window.geKickSsh = async sid => { const c=await uiPrompt({title:'断开 SSH 会话',label:'输入 DISCONNECT SESSION 确认断开 SSH 会话',placeholder:'DISCONNECT SESSION'}); if(c===null) return; if(c!=='DISCONNECT SESSION'){ toast('确认文本必须为 DISCONNECT SESSION','err'); return; } run(async()=>{ await api('/security/ssh-sessions/'+encodeURIComponent(sid)+'/disconnect',{method:'POST',body:{confirm:c}}); toast('会话已断开','ok'); loadGapTab(); }); };

  // ---------- P0/P3 network ----------
  async function renderNetworkTab(){
    const [routing,fw,proxies] = await Promise.all([api('/network/routing'),api('/network/firewall').catch(()=>({items:[]})),api('/network/proxies').catch(()=>({items:[]}))]);
    const routes=list(routing,'static_routes').map(r=>[esc(r.destination),esc(r.gateway),esc(r.interface),esc(r.metric),r.enabled?tag('启用','ok'):tag('停用','warn'),`<div class="row-actions">${btn(r.enabled?'停用':'启用','geToggleRoute('+js(String(r.id))+','+(!r.enabled)+')')}${btn('删除','geDelRoute('+js(String(r.id))+')','sm danger')}</div>`]);
    window._GE_FW=list(fw);
    const fwRows=window._GE_FW.map(x=>[esc(x.priority??'-'),esc(x.name),esc(x.action==='accept'?'允许':'拒绝'),esc(x.protocol),`${x.port_start||''}${x.port_end?'-'+x.port_end:''}`,esc(x.source||'任意'),x.enabled?tag('启用','ok'):tag('停用','warn'),`<div class="row-actions">${btn('上移','geReorderFw('+js(String(x.id))+',-1)')}${btn('下移','geReorderFw('+js(String(x.id))+',1)')}${btn('编辑','geEditFw('+js(String(x.id))+','+js(x)+')')}${btn(x.enabled?'停用':'启用','geToggleFw('+js(String(x.id))+','+(!x.enabled)+')')}${btn('删除','geDelFw('+js(String(x.id))+')','sm danger')}</div>`]);
    const pxRows=list(proxies).map(x=>[esc(x.hostname),`<span class="code">${esc(x.upstream)}</span>`,x.tls?tag('HTTPS','ok'):tag('HTTP','warn'),x.active?tag('激活','ok'):x.enabled?tag('启用','warn'):tag('停用','warn'),esc((x.access_cidrs||[]).join(', ')||'不限')+`<div class="sub">${esc(Object.entries(x.custom_headers||{}).map(([k,v])=>k+': '+v).join(' · ')||'无自定义请求头')}</div>`,`<div class="row-actions">${btn('测试','geTestProxy('+js(String(x.id))+')')}${btn('编辑','geEditProxy('+js(String(x.id))+','+js(x)+')')}${btn(x.active?'停用':'激活','geProxyAct('+js(String(x.id))+','+(x.active?'deactivate':'activate')+')')}${btn('删除','geDelProxy('+js(String(x.id))+')','sm danger')}</div>`]);
    const pending=routing.pending_change;
    const html=section('主机、DNS 与静态路由（A-35）',`<div class="form-row"><div><label>主机名</label><input id="ge-host" value="${esc(routing.hostname||'')}"><button class="btn sm" style="margin-top:6px" onclick="geSaveHost()">保存主机名</button></div><div><label>DNS 服务器（逗号分隔）</label><input id="ge-dns" value="${esc((routing.dns?.servers||[]).join(', '))}"><label>搜索域（逗号分隔）</label><input id="ge-searchdom" value="${esc((routing.dns?.search_domains||[]).join(', '))}"><button class="btn sm" style="margin-top:6px" onclick="geSaveDns()">保存 DNS</button></div></div>${pending?`<div class="card" style="margin-top:10px">${tag('待确认网络变更','warn')} ${esc(pending.kind)} · 到期 ${fmtDate(pending.expires_at)} ${btn('提交','geCommitChange('+js(String(pending.trial_token))+')')} ${btn('回滚','geRollbackChange('+js(String(pending.trial_token))+')','sm danger')}</div>`:''}<div class="toolbar" style="margin-top:10px"><input id="ge-rt-dest" placeholder="目标网段，如 10.20.0.0/24"><input id="ge-rt-gw" placeholder="网关"><input id="ge-rt-if" placeholder="接口，如 eth0"><input id="ge-rt-metric" type="number" value="100" style="max-width:100px"><button class="btn sm primary" onclick="geAddRoute()">添加静态路由</button></div>`+table(['目标','网关','接口','度量','状态','操作'],routes,'暂无静态路由'),routing.pending_change?'存在待确认变更，需在超时前提交或回滚':'', 'network-core')+
      section('防火墙规则编辑、排序与启停（A-36）',`<div class="toolbar"><input id="ge-fw-name" placeholder="规则名称"><select id="ge-fw-action"><option value="accept">允许</option><option value="drop">拒绝</option></select><select id="ge-fw-proto"><option value="tcp">TCP</option><option value="udp">UDP</option><option value="any">任意</option></select><input id="ge-fw-p1" placeholder="起始端口" style="max-width:110px"><input id="ge-fw-p2" placeholder="结束端口" style="max-width:110px"><input id="ge-fw-src" placeholder="来源 CIDR（可选）"><button class="btn sm primary" onclick="geAddFw()">添加规则</button><button class="btn sm" onclick="geTestFirewall()">测试配置（nft -c）</button></div>`+table(['优先级','名称','动作','协议','端口','来源','状态','操作'],fwRows,'暂无防火墙规则'), 'firewall')+
      section('反向代理测试、激活与访问控制（A-38）',`<div class="toolbar"><input id="ge-px-host" placeholder="域名"><input id="ge-px-up" placeholder="上游 http://IP:端口"><button class="btn sm primary" onclick="geAddProxy()">创建反向代理</button></div>`+table(['域名','上游','TLS','状态','访问控制','操作'],pxRows,'暂无反向代理'), 'reverse-proxy');
    $('#gap-body').innerHTML=html;
  }
  window.geSaveHost = () => run(async()=>{ const r=await api('/network/hostname',{method:'PUT',body:{hostname:val('ge-host')}}); toast('主机名已更新','ok'); loadGapTab(); });
  window.geSaveDns = () => run(async()=>{ const r=await api('/network/dns',{method:'PUT',body:{servers:val('ge-dns').split(',').map(s=>s.trim()).filter(Boolean),search_domains:val('ge-searchdom').split(',').map(s=>s.trim()).filter(Boolean)}}); toast('DNS 已暂存，请确认变更','ok'); loadGapTab(); });
  window.geCommitChange = id => run(async()=>{ await api('/network/changes/'+encodeURIComponent(id)+'/commit',{method:'POST',body:{}}); toast('变更已提交','ok'); loadGapTab(); });
  window.geRollbackChange = id => run(async()=>{ await api('/network/changes/'+encodeURIComponent(id)+'/rollback',{method:'POST',body:{}}); toast('变更已回滚','ok'); loadGapTab(); });
  window.geAddRoute = () => run(async()=>{ await api('/network/static-routes',{method:'POST',body:{destination:val('ge-rt-dest'),gateway:val('ge-rt-gw'),interface:val('ge-rt-if'),metric:num('ge-rt-metric')||100,enabled:true}}); toast('静态路由已添加并暂存','ok'); loadGapTab(); });
  window.geToggleRoute = (id,en) => run(async()=>{ await api('/network/static-routes/'+encodeURIComponent(id),{method:'PATCH',body:{enabled:en}}); toast('路由状态已更新','ok'); loadGapTab(); });
  window.geDelRoute = id => run(async()=>{ await api('/network/static-routes/'+encodeURIComponent(id),{method:'DELETE'}); toast('路由已删除','ok'); loadGapTab(); });
  window.geTestFirewall = () => run(async()=>{ const r=await api('/network/firewall/test',{method:'POST',body:{}}); geResult('防火墙测试结果', r); });
  window.geAddFw = () => run(async()=>{ await api('/network/firewall',{method:'POST',body:{name:val('ge-fw-name'),action:val('ge-fw-action'),protocol:val('ge-fw-proto'),port_start:val('ge-fw-p1')?num('ge-fw-p1'):null,port_end:val('ge-fw-p2')?num('ge-fw-p2'):null,source:val('ge-fw-src')||'',enabled:true}}); toast('规则已添加并应用','ok'); loadGapTab(); });
  window.geEditFw = (id,x) => modal('编辑防火墙规则',`<label>名称</label><input id="ge-fwe-name" value="${esc(x.name||'')}"><label>动作</label><select id="ge-fwe-action"><option value="accept" ${x.action==='accept'?'selected':''}>允许</option><option value="drop" ${x.action==='drop'?'selected':''}>拒绝</option></select><label>协议</label><select id="ge-fwe-proto"><option value="tcp" ${x.protocol==='tcp'?'selected':''}>tcp</option><option value="udp" ${x.protocol==='udp'?'selected':''}>udp</option><option value="any" ${x.protocol==='any'?'selected':''}>any</option></select><label>端口</label><input id="ge-fwe-p1" value="${esc(x.port_start??'')}"><label>结束端口</label><input id="ge-fwe-p2" value="${esc(x.port_end??'')}"><label>来源 CIDR</label><input id="ge-fwe-src" value="${esc(x.source||'')}"><div class="form-actions"><button class="btn primary" onclick="geSaveFwEdit(${js(id)})">保存</button></div>`);
  window.geSaveFwEdit = id => run(async()=>{ await api('/network/firewall/'+encodeURIComponent(id),{method:'PATCH',body:{name:val('ge-fwe-name'),action:val('ge-fwe-action'),protocol:val('ge-fwe-proto'),port_start:val('ge-fwe-p1')?num('ge-fwe-p1'):null,port_end:val('ge-fwe-p2')?num('ge-fwe-p2'):null,source:val('ge-fwe-src')||''}}); closeModal(); toast('规则已更新','ok'); loadGapTab(); });
  window.geReorderFw = (id,dir) => run(async()=>{ const ids=window._GE_FW.map(x=>String(x.id)); const i=ids.indexOf(String(id)); const j=i+dir; if(i<0||j<0||j>=ids.length) return; [ids[i],ids[j]]=[ids[j],ids[i]]; await api('/network/firewall/reorder',{method:'POST',body:{ids}}); toast('规则顺序已更新','ok'); loadGapTab(); });
  window.geEditProxy = (id,x) => modal('编辑反向代理',`<label>域名</label><input id="ge-pxe-host" value="${esc(x.hostname||'')}"><label>上游</label><input id="ge-pxe-up" value="${esc(x.upstream||'')}"><label>TLS</label><select id="ge-pxe-tls"><option value="true" ${x.tls?'selected':''}>启用</option><option value="false" ${!x.tls?'selected':''}>关闭</option></select><label>启用</label><select id="ge-pxe-en"><option value="true" ${x.enabled?'selected':''}>启用</option><option value="false" ${!x.enabled?'selected':''}>停用</option></select><label>允许访问 CIDR（逗号分隔，留空不限）</label><input id="ge-pxe-cidrs" value="${esc((x.access_cidrs||[]).join(', '))}"><label>自定义请求头（最多 32 项，名称仅允许字母数字和 -）</label><div id="ge-pxe-headers">${uiKvHtml(x.custom_headers||{})}</div><button class="btn sm" type="button" onclick="uiKvAdd('ge-pxe-headers')">添加请求头</button><p class="sub">禁止设置 Host、Content-Length、Transfer-Encoding、Connection、Upgrade 等由代理自动维护的请求头；每条值最长 1024 字符。</p><div class="form-actions"><button class="btn primary" onclick="geSaveProxyEdit(${js(id)})">保存</button></div>`);
  window.geSaveProxyEdit = id => run(async()=>{ const headers=uiKvRead('ge-pxe-headers'); if(Object.keys(headers).length>32) throw new Error('自定义请求头最多 32 项'); for(const k of Object.keys(headers)){ if(!/^[A-Za-z0-9-]+$/.test(k)) throw new Error('请求头名称非法：'+k); if(['host','content-length','transfer-encoding','connection','upgrade'].includes(k.toLowerCase())) throw new Error('不允许自定义请求头：'+k); if(headers[k].length>1024) throw new Error('请求头值过长：'+k); } const cidrs=val('ge-pxe-cidrs').split(',').map(s=>s.trim()).filter(Boolean); await api('/network/proxies/'+encodeURIComponent(id),{method:'PUT',body:{hostname:val('ge-pxe-host'),upstream:val('ge-pxe-up'),tls:val('ge-pxe-tls')==='true',enabled:val('ge-pxe-en')==='true',access_cidrs:cidrs,custom_headers:headers}}); closeModal(); toast('反向代理已更新','ok'); loadGapTab(); });
  window.geToggleFw = (id,en) => run(async()=>{ await api('/network/firewall/'+encodeURIComponent(id),{method:'PATCH',body:{enabled:en}}); toast('规则已更新','ok'); loadGapTab(); });
  window.geDelFw = id => run(async()=>{ await api('/network/firewall/'+encodeURIComponent(id),{method:'DELETE'}); toast('规则已删除','ok'); loadGapTab(); });
  window.geAddProxy = () => run(async()=>{ await api('/network/proxies',{method:'POST',body:{hostname:val('ge-px-host'),upstream:val('ge-px-up'),tls:true,enabled:true}}); toast('反向代理已创建','ok'); loadGapTab(); });
  window.geTestProxy = id => run(async()=>{ const r=await api('/network/proxies/'+encodeURIComponent(id)+'/test',{method:'POST',body:{}}); toast(r&&r.ok!==false?'测试通过':'测试失败：'+(r&&(r.error||r.message)||'未知错误'), r&&r.ok!==false?'ok':'err'); loadGapTab(); });
  window.geProxyAct = (id,act) => run(async()=>{ await api('/network/proxies/'+encodeURIComponent(id)+'/'+act,{method:'POST',body:{}}); toast('代理状态已更新','ok'); loadGapTab(); });
  window.geDelProxy = id => run(async()=>{ await api('/network/proxies/'+encodeURIComponent(id),{method:'DELETE'}); toast('已删除','ok'); loadGapTab(); });

  // ---------- P4 apps / containers / registries ----------
  const GE_DL_PROTOCOLS = [['http','HTTP'],['https','HTTPS'],['magnet','磁力链接'],['bit_torrent','BitTorrent'],['dht','DHT 网络'],['pex','PEX 节点交换'],['private_torrent_no_dht','私有种子禁用 DHT']];
  function geDlFormHtml(d, datasets) {
    d = d || {}; const pro = d.protocols || {};
    const dsOpts = ['<option value="">不设置默认数据集</option>'].concat((datasets || []).filter(x => !x.readonly || String(x.id)===String(d.default_dataset_id||'')).map(x => `<option value="${esc(x.id)}" ${String(d.default_dataset_id||'')===String(x.id)?'selected':''}>${esc(x.name||x.id)}${x.readonly?'（只读，请更换）':''}</option>`)).join('');
    const cb = (id, v, text) => `<label class="check-line"><input type="checkbox" id="${id}" ${v?'checked':''}><span>${esc(text)}</span></label>`;
    const giB = Math.max(1, Math.round((d.max_task_bytes ?? 549755813888) / 1073741824));
    return `<h3 style="margin-top:10px">下载服务</h3>${cb('ge-dl-enabled', d.enabled, '启用下载服务（aria2）')}
      <label>允许的下载协议</label><div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:4px">${GE_DL_PROTOCOLS.map(([k,label])=>`<label class="check-line"><input type="checkbox" id="ge-dl-proto-${k}" ${pro[k]!==false?'checked':''}><span>${esc(label)}</span></label>`).join('')}</div>
      <div class="form-row"><div><label>最大活动任务（1–30）</label><input id="ge-dl-max-active" type="number" min="1" max="30" value="${E(d.max_active??5)}"></div><div><label>最大做种任务（10–200）</label><input id="ge-dl-max-seeding" type="number" min="10" max="200" value="${E(d.max_seeding??20)}"></div><div><label>全局连接数（50–2000）</label><input id="ge-dl-max-conn" type="number" min="50" max="2000" value="${E(d.max_global_connections??200)}"></div><div><label>单任务连接数（20–200）</label><input id="ge-dl-per-task" type="number" min="20" max="200" value="${E(d.max_conn_per_task??60)}"></div></div>
      <div class="form-row"><div><label>全局下载限速（KiB/s，0 不限）</label><input id="ge-dl-down-limit" type="number" min="0" max="1000000" value="${E(d.global_download_limit_kib??0)}"></div><div><label>全局上传限速（KiB/s，0 不限）</label><input id="ge-dl-up-limit" type="number" min="0" max="1000000" value="${E(d.global_upload_limit_kib??0)}"></div></div>
      <div class="form-row"><div><label>默认下载数据集（不可为只读）</label><select id="ge-dl-dataset">${dsOpts}</select></div><div><label>默认子目录（可空）</label><input id="ge-dl-subpath" value="${esc(d.default_subpath||'')}" placeholder="downloads"></div></div>
      <div class="form-row"><div><label>单任务最大大小（GiB，1–10240）</label><input id="ge-dl-max-gib" type="number" min="1" max="10240" value="${giB}"></div><div><label>做种分享率上限（0 不限）</label><input id="ge-dl-seed-ratio" type="number" min="0" step="0.1" value="${E(d.seed_ratio_limit??0)}"></div><div><label>做种时长上限（分钟，0 不限）</label><input id="ge-dl-seed-minutes" type="number" min="0" value="${E(d.seed_time_limit_minutes??0)}"></div></div>
      <div class="form-row"><div><label>允许使用的用户组（逗号分隔）</label><input id="ge-dl-groups" value="${esc((d.allowed_groups||[]).join(', '))}" placeholder="administrators, operators"></div><div><label>完成后保留天数（0 表示不自动清理）</label><input id="ge-dl-retention" type="number" min="0" value="${E(d.completed_retention_days??30)}"></div></div>
      ${cb('ge-dl-notice', d.compliance_notice!==false, '要求用户确认下载合规提示')}`;
  }
  window.geReadDownloadsForm = () => {
    const int = (id, label, min, max) => { const v = Number(val(id)); if (!Number.isInteger(v) || v < min || v > max) throw new Error(`${label}必须为 ${min}–${max} 的整数`); return v; };
    const limit = (id, label) => { const v = Number(val(id)); if (!Number.isInteger(v) || (v !== 0 && (v < 1 || v > 1000000))) throw new Error(`${label}允许 0（不限）或 1–1000000 KiB/s`); return v; };
    const protocols = {}; GE_DL_PROTOCOLS.forEach(([k]) => protocols[k] = chk('ge-dl-proto-'+k));
    const seedRatio = Number(val('ge-dl-seed-ratio')); if (!Number.isFinite(seedRatio) || seedRatio < 0) throw new Error('做种分享率上限必须为不小于 0 的数字');
    const maxTaskBytes = int('ge-dl-max-gib', '单任务最大大小', 1, 10240) * 1073741824;
    const allowed_groups = val('ge-dl-groups').split(/[\s,，]+/).map(x => x.trim()).filter(Boolean);
    return { enabled:chk('ge-dl-enabled'), protocols, max_active:int('ge-dl-max-active','最大活动任务',1,30), max_seeding:int('ge-dl-max-seeding','最大做种任务',10,200), max_global_connections:int('ge-dl-max-conn','全局连接数',50,2000), max_conn_per_task:int('ge-dl-per-task','单任务连接数',20,200), global_download_limit_kib:limit('ge-dl-down-limit','全局下载限速'), global_upload_limit_kib:limit('ge-dl-up-limit','全局上传限速'), default_dataset_id:val('ge-dl-dataset'), default_subpath:val('ge-dl-subpath'), max_task_bytes:maxTaskBytes, seed_ratio_limit:seedRatio, seed_time_limit_minutes:int('ge-dl-seed-minutes','做种时长上限',0,5256000), allowed_groups, compliance_notice:chk('ge-dl-notice'), completed_retention_days:int('ge-dl-retention','完成后保留天数',0,36500) };
  };
  function geGovSummary(p) {
    p = p || {}; const dirs = Array.isArray(p.directories) ? p.directories.length : 0;
    const ports = Array.isArray(p.ports) ? p.ports.map(x => `${x.host}:${x.container}/${x.protocol || 'tcp'}`).join('、') : '';
    const extra = [p.host_network ? '主机网络' : '', p.privileged ? '特权模式' : ''].filter(Boolean).join('、');
    return `目录 ${dirs} 项 · 端口 ${ports || '无'}${extra ? ' · ' + extra : ''}`;
  }
  async function renderAppsTab(){
    const [pol,gov,upj,runtime,raw,regs,dl] = await Promise.all([api('/apps/policy').catch(()=>({})),api('/apps/governance').catch(()=>({items:[]})),api('/apps/upgrades/jobs').catch(()=>({items:[]})),api('/containers/runtime').catch(()=>({})),api('/containers/raw').catch(()=>({items:[]})),api('/registries').catch(()=>({items:[]})),api('/downloads/policy').catch(()=>({}))]);
    const polv=pol.policy||pol||{}; const dlv=dl.downloads||dl.policy||dl||{};
    const govRows=list(gov).map(a=>[esc(a.name||a.id),esc(a.image||'-'),a.pinned_version?tag('固定 '+a.pinned_version,'warn'):'最新',a.auto_update?tag('自动更新','ok'):'手动',esc(geGovSummary(a.permissions)),`<div class="row-actions">${btn('治理设置','geShowGov('+js(String(a.id))+','+js(a.name||a.id)+')')}</div>`]);
    const jobRows=list(upj).map(j=>[esc(j.id),esc(j.app_id||'-'),stateTag(j.state||j.status),fmtDate(j.created_at),['queued','running'].includes(j.state||j.status)?btn('取消','geCancelUpgrade('+js(String(j.id))+')','sm danger'):esc(j.error||'')]);
    const regRows=list(regs).map(r=>[esc(r.registry),esc(r.username),fmtDate(r.created_at),`<div class="row-actions">${btn('测试','geTestRegistry('+js(String(r.id))+')')}${btn('删除','geDelRegistry('+js(String(r.id))+')','sm danger')}</div>`]);
    const rawRows=list(raw).map(c=>[esc(c.name),esc(c.image),stateTag(c.state||'created'),esc(c.id||'')]);
    const rt=runtime.runtime||runtime.config||runtime||{}; const rtMirrors=Array.isArray(rt.registry_mirrors)?rt.registry_mirrors.length:0;
    const dlDs=dlv.default_dataset_id||'';
    const html=section('应用升级治理（A-51 / A-52）',`<p class="sub">全局策略：默认${polv.auto_update_default?'自动更新':'手动更新'} · 检查时间 ${esc(polv.check_time||'04:00')} · 维护窗口 ${esc(polv.window_start||'02:00')}–${esc(polv.window_end||'06:00')} · 自动快照${polv.auto_snapshot?'开启':'关闭'} · 失败重试 ${esc(polv.max_retries??0)} 次</p><div class="toolbar"><button class="btn sm" onclick="geEditAppPolicy()">编辑全局策略</button><button class="btn sm" onclick="geCheckUpgrades()">检查升级</button><button class="btn sm" onclick="geBatchUpgrade()">批量升级</button></div>`+table(['应用','镜像','版本策略','更新','权限策略','操作'],govRows,'暂无受管应用')+`<h3 style="margin-top:12px">升级任务</h3>`+table(['任务','应用','状态','创建时间','操作'],jobRows,'暂无升级任务'), 'app-upgrades')+
      section('容器运行时治理（A-53）',`<p class="sub">Docker ${runtime.available?'可用':'不可用'}${runtime.version?' · 版本 '+esc(runtime.version):''} · 应用容器 ${esc(runtime.app_containers??0)} 个 · 镜像 ${esc(runtime.image_count??0)} 个 · 镜像加速 ${rtMirrors} 个 · 原始容器 ${rt.raw_container_allowed===false?'禁止':'允许'} · live-restore ${rt.live_restore===false?'关闭':'开启'}</p><div class="toolbar">${btn('配置 runtime','geShowRuntimeCfg()','primary')}${btn('重启 Docker','geRestartDocker()','danger')}${btn('清理容器/悬空镜像','geCleanupRuntime()')}${btn('查看事件','geRuntimeEvents()')}</div><h3 style="margin-top:10px">原始容器（受控）</h3><div class="toolbar"><input id="ge-raw-name" placeholder="名称（自动加 raw- 前缀）"><input id="ge-raw-img" placeholder="镜像"><input id="ge-raw-cmd" placeholder="命令（空格分隔，可选）"><button class="btn sm primary" onclick="geCreateRaw()">创建原始容器</button></div>`+table(['名称','镜像','状态','ID'],rawRows,'暂无原始容器'), 'container-runtime')+
      section('镜像仓库凭据与镜像清理（F-65）',`<div class="toolbar"><input id="ge-reg-host" placeholder="registry.example.com"><input id="ge-reg-user" placeholder="用户名"><input id="ge-reg-pass" type="password" placeholder="密码/令牌"><label class="sub"><input id="ge-reg-http" type="checkbox" style="width:auto"><span>允许私网 HTTP</span></label><button class="btn sm primary" onclick="geAddRegistry()">添加凭据</button></div>`+table(['仓库','用户名','创建时间','操作'],regRows,'暂无仓库凭据')+`<div class="toolbar" style="margin-top:10px"><input id="ge-retag-from" placeholder="源镜像:标签"><input id="ge-retag-to" placeholder="目标镜像:标签"><button class="btn sm" onclick="geRetag()">重打标签</button><button class="btn sm" onclick="geDangling(true)">扫描悬空镜像</button><button class="btn sm danger" onclick="geDangling(false)">清理悬空镜像</button></div>`, 'registries') +
      section('下载服务治理（A-57）',`<p class="sub">当前策略：${dlv.enabled?tag('已启用','ok'):tag('未启用','warn')} · 最大活动任务 ${esc(dlv.max_active??5)} · 最大做种 ${esc(dlv.max_seeding??20)} · 全局连接 ${esc(dlv.max_global_connections??200)} · 默认数据集 ${dlDs?'已设置':'未设置'} · 单任务上限 ${Math.round((dlv.max_task_bytes??549755813888)/1073741824)} GiB</p><div class="toolbar">${btn('编辑下载策略','geEditDlPolicy()','primary')}${btn('启动下载服务','geDlService("start")')}${btn('停止下载服务','geDlService("stop")','danger')}</div>`, 'downloads-policy');
    $('#gap-body').innerHTML=html;
  }
  window.geEditAppPolicy = () => run(async()=>{
    const [r, ds] = await Promise.all([api('/apps/policy'), api('/files/datasets').catch(()=>({items:[]}))]);
    const p=r.policy||r||{}; const perm=p.permissions||{}; const rt=p.runtime||{}; const cb=(id,v,text)=>`<label class="check-line"><input type="checkbox" id="${id}" ${v?'checked':''}><span>${esc(text)}</span></label>`;
    const driverOpts=['json-file','local','journald'].map(v=>`<option value="${v}" ${String(rt.log_driver||'json-file')===v?'selected':''}>${v}</option>`).join('');
    const restartOpts=['unless-stopped','always','on-failure','no'].map(v=>`<option value="${v}" ${String(rt.restart_policy||'unless-stopped')===v?'selected':''}>${v}</option>`).join('');
    modal('应用升级全局策略', `<h3>升级策略</h3>${cb('ge-pol-auto-update',p.auto_update_default,'默认自动更新应用')}<div class="form-row"><div><label>检查更新时间</label><input id="ge-pol-check-time" type="time" value="${esc(p.check_time||'04:00')}"></div><div><label>维护窗口开始</label><input id="ge-pol-win-start" type="time" value="${esc(p.window_start||'02:00')}"></div><div><label>维护窗口结束（窗口持续 1–6 小时）</label><input id="ge-pol-win-end" type="time" value="${esc(p.window_end||'06:00')}"></div></div><div class="form-row"><div><label>失败重试次数（0–5）</label><input id="ge-pol-retries" type="number" min="0" max="5" value="${E(p.max_retries??2)}"></div><div><label>重试间隔（分钟）</label><input id="ge-pol-interval" type="number" min="1" value="${E(p.retry_interval_minutes??30)}"></div></div>${cb('ge-pol-auto-snapshot',p.auto_snapshot!==false,'升级前自动创建快照')}${cb('ge-pol-breaking',p.allow_breaking_auto,'允许自动执行不兼容升级（breaking）')}
      <h3 style="margin-top:10px">权限基线</h3><label>禁止授权给应用的宿主机目录（每行一个绝对路径）</label><textarea id="ge-pol-denied" rows="3">${esc((perm.denied_roots||[]).join('\n'))}</textarea>${cb('ge-pol-root-exc',perm.allow_root_exception,'允许 Owner 例外授权根目录 /')}<div class="form-row"><div><label>单日志文件上限（MiB）</label><input id="ge-pol-logmb" type="number" min="1" value="${E(perm.log_max_size_mb??10)}"></div><div><label>日志文件保留个数</label><input id="ge-pol-logfiles" type="number" min="1" value="${E(perm.log_max_files??3)}"></div><div><label>容器默认用户</label><input id="ge-pol-user" value="${esc(perm.container_user||'image_default')}"></div></div><div class="form-row"><div><label>CPU 超卖系数（1.0–1.5）</label><input id="ge-pol-cpu-oversell" type="number" min="1" max="1.5" step="0.1" value="${E(perm.cpu_oversell_max??1.5)}"></div><div><label>内存可分配比例（10–80%）</label><input id="ge-pol-mem-reserve" type="number" min="10" max="80" value="${E(perm.memory_reserve_percent??80)}"></div></div>${cb('ge-pol-priv',perm.allow_privileged,'允许应用使用特权模式（privileged）')}
      <h3 style="margin-top:10px">运行时基线</h3><label>镜像加速站（每行一个 HTTPS URL，最多 3 个）</label><textarea id="ge-pol-mirrors" rows="2">${esc((rt.registry_mirrors||[]).join('\n'))}</textarea>${cb('ge-pol-raw',rt.raw_container_allowed!==false,'允许创建原始容器')}${cb('ge-pol-live',rt.live_restore!==false,'Docker 启用 live-restore')}<div class="form-row"><div><label>日志驱动</label><select id="ge-pol-logdriver">${driverOpts}</select></div><div><label>容器重启策略</label><select id="ge-pol-restart">${restartOpts}</select></div></div>
      ${geDlFormHtml(p.downloads||{}, list(ds))}<div class="form-actions"><button class="btn primary" onclick="geSaveAppPolicy()">保存策略</button></div>`);
  });
  window.geSaveAppPolicy = () => run(async()=>{
    const intv=(id,label,min,max=1000000)=>{const v=Number(val(id)); if(!Number.isInteger(v)||v<min||v>max) throw new Error(`${label}必须为 ${min}–${max} 的整数`); return v;};
    const windowStart=val('ge-pol-win-start'), windowEnd=val('ge-pol-win-end');
    const mirrors=($('#ge-pol-mirrors').value||'').split(/\n/).map(x=>x.trim()).filter(Boolean);
    if(mirrors.length>3) throw new Error('镜像加速地址最多 3 个');
    const p={ auto_update_default:chk('ge-pol-auto-update'), check_time:val('ge-pol-check-time')||'04:00', window_start:windowStart, window_end:windowEnd, max_retries:intv('ge-pol-retries','失败重试次数',0,5), retry_interval_minutes:intv('ge-pol-interval','重试间隔',1,1440), auto_snapshot:chk('ge-pol-auto-snapshot'), allow_breaking_auto:chk('ge-pol-breaking'),
      permissions:{ denied_roots:($('#ge-pol-denied').value||'').split(/\n/).map(x=>x.trim()).filter(Boolean), allow_root_exception:chk('ge-pol-root-exc'), log_max_size_mb:intv('ge-pol-logmb','单日志文件上限',1,10240), log_max_files:intv('ge-pol-logfiles','日志文件保留个数',1,100), container_user:val('ge-pol-user')||'image_default', cpu_oversell_max:Number(val('ge-pol-cpu-oversell')), memory_reserve_percent:intv('ge-pol-mem-reserve','内存可分配比例',10,80), allow_privileged:chk('ge-pol-priv') },
      runtime:{ registry_mirrors:mirrors, raw_container_allowed:chk('ge-pol-raw'), live_restore:chk('ge-pol-live'), log_driver:val('ge-pol-logdriver'), restart_policy:val('ge-pol-restart') },
      downloads:geReadDownloadsForm() };
    await api('/apps/policy',{method:'PUT',body:p}); closeModal(); toast('全局策略已保存','ok'); loadGapTab();
  });
  window.geShowGov = (id,name) => run(async()=>{
    const r=await api('/apps/governance'); const a=list(r).find(x=>String(x.id)===String(id))||{};
    const perm=a.permissions||{}; window._geGovRuntime=a.runtime||{}; window._geGovPermBase=perm; window._geGovWindow=a.upgrade_window||{}; window._geGovSource=a.source_kind||'container';
    const dirs=(perm.directories||[]).map(d=>`${d.path||''}${d.readonly?'|ro':''}`).join('\n');
    const ports=(perm.ports||[]).map(p=>`${p.host}:${p.container}/${p.protocol||'tcp'}`).join('\n');
    const res=perm.resources||{}; const win=window._geGovWindow||{};
    modal('应用治理 · '+name, `<div class="form-row"><div><label>固定版本（留空表示跟随最新）</label><input id="ge-gov-pin" maxlength="128" value="${esc(a.pinned_version||'')}"></div><div><label>自动更新</label><select id="ge-gov-auto"><option value="false" ${!a.auto_update?'selected':''}>关闭</option><option value="true" ${a.auto_update?'selected':''}>开启</option></select></div></div>
      <h3 style="margin-top:10px">目录与网络授权</h3><label>授权目录（每行一个，绝对路径；只读目录在末尾加 |ro）</label><textarea id="ge-gov-dirs" rows="3" placeholder="/mnt/pool/appdata|ro&#10;/mnt/pool/uploads">${esc(dirs)}</textarea><label>端口发布（每行一个，格式 宿主端口:容器端口/协议，最多 8 项；宿主端口 1024–65535）</label><textarea id="ge-gov-ports" rows="3" placeholder="8080:80/tcp&#10;8443:443/tcp">${esc(ports)}</textarea><label class="check-line"><input type="checkbox" id="ge-gov-hostnet" ${perm.host_network?'checked':''}><span>使用主机网络模式（仅 Owner；启用后不能同时发布端口）</span></label><label class="check-line"><input type="checkbox" id="ge-gov-priv" ${perm.privileged?'checked':''}><span>允许特权模式（仅 Owner 且全局策略允许）</span></label>
      <h3 style="margin-top:10px">资源与入口</h3><div class="form-row"><div><label>内存限额（MiB，0 不限，最大 262144）</label><input id="ge-gov-mem" type="number" min="0" max="262144" value="${E(res.memory_mb??0)}"></div><div><label>CPU 限额（核心，0 不限，最大 64）</label><input id="ge-gov-cpu" type="number" min="0" max="64" step="0.1" value="${E(res.cpu??0)}"></div></div><label>入口主机名（可空；不能与现有反向代理规则冲突）</label><input id="ge-gov-ingress" value="${esc(perm.ingress_host||'')}" placeholder="app.example.com">
      <h3 style="margin-top:10px">升级窗口</h3><div class="form-row"><div><label>开始时间（可空）</label><input id="ge-gov-win-start" type="time" value="${esc(win.start||'')}"></div><div><label>结束时间（可空）</label><input id="ge-gov-win-end" type="time" value="${esc(win.end||'')}"></div></div><p class="sub">运行时高级参数保留现有配置；权限与资源限制以本表单为准，保存后应用会重建容器。</p><div class="form-actions"><button class="btn primary" onclick="geSaveGov(${js(id)})">保存治理设置</button></div>`);
  });
  window.geSaveGov = id => run(async()=>{
    const dirs=(($('#ge-gov-dirs').value||'').split(/\n/).map(x=>x.trim()).filter(Boolean)).map(line=>{ const parts=line.split('|'); const path=parts[0].trim(); const ro=(parts[1]||'').trim().toLowerCase(); if(!path.startsWith('/')||path.includes('..')) throw new Error('授权目录必须为合法绝对路径：'+line); if(ro && ro!=='ro' && ro!=='readonly') throw new Error('只读标记仅支持 |ro：'+line); return {path, readonly:!!ro}; });
    if(dirs.length>32) throw new Error('目录授权最多 32 项');
    const ports=(($('#ge-gov-ports').value||'').split(/\n/).map(x=>x.trim()).filter(Boolean)).map(line=>{ const m=line.match(/^(\d+):(\d+)(?:\/(tcp|udp))?$/i); if(!m) throw new Error('端口格式错误：'+line); const host=Number(m[1]), container=Number(m[2]), protocol=(m[3]||'tcp').toLowerCase(); if(host<1024||host>65535) throw new Error('宿主端口必须为 1024–65535：'+line); if(container<1||container>65535) throw new Error('容器端口必须为 1–65535：'+line); if(!['tcp','udp'].includes(protocol)) throw new Error('协议仅支持 tcp 或 udp：'+line); return {host,container,protocol}; });
    if(ports.length>8) throw new Error('端口发布最多 8 项'); const seen=new Set(); ports.forEach(p=>{ const key=p.host+'/'+p.protocol; if(seen.has(key)) throw new Error(`端口重复：${p.host}/${p.protocol}`); seen.add(key); });
    const hostNet=chk('ge-gov-hostnet'); if(hostNet && ports.length) throw new Error('主机网络模式不能同时发布端口');
    const mem=Number(val('ge-gov-mem')), cpu=Number(val('ge-gov-cpu')); if(!Number.isInteger(mem)||mem<0||mem>262144) throw new Error('内存限额必须为 0–262144 MiB 的整数'); if(!Number.isFinite(cpu)||cpu<0||cpu>64) throw new Error('CPU 限额必须为 0–64');
    const ws=val('ge-gov-win-start'), we=val('ge-gov-win-end'); if(!!ws!==!!we) throw new Error('升级窗口开始和结束时间需同时填写或同时留空');
    const permissions={...window._geGovPermBase, directories:dirs, ports, host_network:hostNet, privileged:chk('ge-gov-priv'), resources:{memory_mb:mem,cpu}, ingress_host:val('ge-gov-ingress')};
    const upgrade_window=(ws&&we)?{start:ws,end:we}:{};
    await api(`/apps/${encodeURIComponent(id)}/governance`,{method:'PUT',body:{pinned_version:val('ge-gov-pin')||null,auto_update:val('ge-gov-auto')==='true',permissions,runtime:window._geGovRuntime||{},upgrade_window,source_kind:window._geGovSource||'container'}}); closeModal(); toast('应用治理设置已保存','ok'); loadGapTab();
  });
  window.geCheckUpgrades = () => run(async()=>{ const r=await api('/apps/upgrades'); modal('应用升级检查',table(['应用','当前','最新','breaking','操作'],list(r).map(a=>[esc(a.name||a.app_id),esc(a.current_image||a.image||'-'),esc(a.new_version||'-'),a.breaking?tag('不兼容','err'):'-',a.breaking?btn('确认升级','geUpgradeOne('+js(String(a.app_id||a.id))+','+js(a.name||'')+',true)'):btn('升级','geUpgradeOne('+js(String(a.app_id||a.id))+','+js(a.name||'')+',false)')]),'暂无可升级应用')); });
  window.geUpgradeOne = async (id,name,breaking) => { let confirmName=null; if(breaking){ confirmName=await uiPrompt({title:'不兼容升级确认',label:'该升级为 breaking 变更，请输入精确应用名：'+name,placeholder:name,hint:'应用名必须完全一致，区分大小写'}); if(confirmName===null) return; if(confirmName!==name){ toast('应用名不匹配，已取消升级','err'); return; } } run(async()=>{ await api('/apps/upgrades/batch',{method:'POST',body:{app_ids:[id],confirm_breaking:breaking,confirm_app_name:confirmName,take_snapshot:true}}); closeModal(); toast('升级任务已排队','ok'); loadGapTab(); }); };
  window.geBatchUpgrade = () => modal('批量升级',`<label>应用 ID（逗号分隔）</label><input id="ge-batch-ids" placeholder="app1,app2"><label class="sub"><input id="ge-batch-break" type="checkbox" style="width:auto"><span>允许 breaking 升级（需逐应用精确确认，建议先用单应用入口）</span></label><label class="sub"><input id="ge-batch-snap" type="checkbox" style="width:auto" checked><span>升级前创建快照</span></label><div class="form-actions"><button class="btn primary" onclick="geDoBatchUpgrade()">开始批量升级</button></div>`);
  window.geDoBatchUpgrade = () => run(async()=>{ const ids=val('ge-batch-ids').split(',').map(s=>s.trim()).filter(Boolean); if(!ids.length) throw new Error('请输入应用 ID'); await api('/apps/upgrades/batch',{method:'POST',body:{app_ids:ids,confirm_breaking:false,take_snapshot:chk('ge-batch-snap')}}); closeModal(); toast('批量升级已排队','ok'); loadGapTab(); });
  window.geCancelUpgrade = id => run(async()=>{ await api('/apps/upgrades/jobs/'+encodeURIComponent(id)+'/cancel',{method:'POST',body:{}}); toast('任务已取消','ok'); loadGapTab(); });
  window.geShowRuntimeCfg = () => run(async()=>{ const r=await api('/containers/runtime'); const c=r.runtime||r.config||r||{}; modal('容器运行时配置',`<label>镜像加速站（每行一个）</label><textarea id="ge-rt-mirrors" rows="3">${esc((c.registry_mirrors||c.mirrors||[]).join('\n'))}</textarea><label>允许原始容器</label><select id="ge-rt-rawoff"><option value="false" ${!c.raw_container_allowed?'selected':''}>禁止</option><option value="true" ${c.raw_container_allowed?'selected':''}>允许</option></select><label>live-restore</label><select id="ge-rt-live"><option value="false" ${!c.live_restore?'selected':''}>关闭</option><option value="true" ${c.live_restore?'selected':''}>开启</option></select><div class="form-actions"><button class="btn primary" onclick="geSaveRuntimeCfg()">保存配置</button></div>`); });
  window.geSaveRuntimeCfg = () => run(async()=>{ await api('/containers/runtime/config',{method:'PUT',body:{registry_mirrors:$('#ge-rt-mirrors').value.split('\n').map(s=>s.trim()).filter(Boolean),raw_container_allowed:val('ge-rt-rawoff')==='true',live_restore:val('ge-rt-live')==='true'}}); closeModal(); toast('runtime 配置已保存','ok'); loadGapTab(); });
  window.geRestartDocker = async () => { const c=await uiPrompt({title:'重启 Docker',label:'重启将中断所有容器，输入 RESTART DOCKER 确认',placeholder:'RESTART DOCKER'}); if(c===null) return; if(c!=='RESTART DOCKER'){ toast('确认文本必须为 RESTART DOCKER','err'); return; } run(async()=>{ await api('/containers/runtime/restart',{method:'POST',body:{confirm:c}}); toast('Docker 已重启','ok'); loadGapTab(); }); };
  window.geCleanupRuntime = () => modal('清理容器运行时',`<label>清理项</label><select id="ge-clean-targets" multiple size="4" style="height:auto"><option>containers</option><option>dangling_images</option><option>build_cache</option><option>networks</option></select><label>确认文本（输入 CLEANUP）</label><input id="ge-clean-confirm"><div class="form-actions"><button class="btn danger" onclick="geDoCleanup()">执行清理</button></div>`);
  window.geDoCleanup = () => run(async()=>{ const targets=[...($('#ge-clean-targets')?.selectedOptions||[])].map(o=>o.value); await api('/containers/runtime/cleanup',{method:'POST',body:{targets,confirm:val('ge-clean-confirm')}}); closeModal(); toast('清理完成','ok'); loadGapTab(); });
  window.geRuntimeEvents = () => run(async()=>{ const r=await api('/containers/runtime/events'); geResult('Docker 事件', r); });
  window.geCreateRaw = () => run(async()=>{ const cmd=val('ge-raw-cmd'); await api('/containers/raw',{method:'POST',body:{name:val('ge-raw-name'),image:val('ge-raw-img'),command:cmd?cmd.split(/\s+/):[],env:{},ports:[]}}); toast('原始容器已创建','ok'); loadGapTab(); });
  window.geAddRegistry = () => run(async()=>{ await api('/registries',{method:'POST',body:{registry:val('ge-reg-host'),username:val('ge-reg-user'),password:val('ge-reg-pass'),insecure_http_lan:chk('ge-reg-http')}}); toast('仓库凭据已添加并登录','ok'); loadGapTab(); });
  window.geTestRegistry = id => run(async()=>{ const r=await api(`/registries/${encodeURIComponent(id)}/test`,{method:'POST',body:{}}); toast(r&&r.ok!==false?'仓库凭据验证通过':'验证失败：'+(r&&(r.error||r.message)||'未知错误'), r&&r.ok!==false?'ok':'err'); loadGapTab(); });
  window.geDelRegistry = id => run(async()=>{ await api('/registries/'+encodeURIComponent(id),{method:'DELETE'}); toast('凭据已删除并登出','ok'); loadGapTab(); });
  window.geRetag = () => run(async()=>{ await api('/images/retag',{method:'POST',body:{from:val('ge-retag-from'),to:val('ge-retag-to')}}); toast('镜像已重打标签','ok'); });
  window.geDangling = dry => run(async()=>{ const r=await api('/images/dangling',{method:dry?'GET':'POST',body:dry?undefined:{dry_run:false}}); geResult(dry?'悬空镜像筛查':'清理结果', r); if(!dry) loadGapTab(); });
  window.geEditDlPolicy = () => run(async()=>{ const [r, ds] = await Promise.all([api('/downloads/policy'), api('/files/datasets').catch(()=>({items:[]}))]); const d=r.downloads||r.policy||r||{}; modal('下载服务策略', `${geDlFormHtml(d, list(ds))}<div class="form-actions"><button class="btn primary" onclick="geSaveDlPolicy()">保存策略</button></div>`); });
  window.geSaveDlPolicy = () => run(async()=>{ const d=geReadDownloadsForm(); await api('/downloads/policy',{method:'PUT',body:d}); closeModal(); toast('下载策略已保存','ok'); loadGapTab(); });
  window.geDlService = act => run(async()=>{ await api('/downloads/service',{method:'POST',body:{confirm:act}}); toast('下载服务已更新','ok'); loadGapTab(); });

  // ---------- P4 media ----------
  async function renderMediaTab(){
    const [models,ai,subs,renders,casts,dlna] = await Promise.all([api('/media/models').catch(()=>({items:[]})),api('/media/ai/index').catch(()=>({})),api('/media/subtitles').catch(()=>({items:[]})),api('/media/dlna/renderers').catch(()=>({items:[]})),api('/media/dlna/casts').catch(()=>({items:[]})),api('/media/dlna').catch(()=>({config:{},service_state:'unknown'}))]);
    const mRows=list(models).map(m=>[esc(m.name),esc(m.version),esc(m.task),esc(m.format),fmtBytes(m.size_bytes),m.active?tag('激活','ok'):'-',m.status||'ready',`<div class="row-actions">${m.active?'':btn('选为激活','geSelectModel('+js(String(m.id))+')')}${btn('删除','geDelModel('+js(String(m.id))+')','sm danger')}</div>`]);
    const sRows=list(subs).map(s=>[esc(s.media_path),esc(s.language),esc(s.label||''),esc(s.format||''),`<div class="row-actions"><a class="btn sm" href="/api/v1/media/subtitles/${encodeURIComponent(s.id)}/vtt" target="_blank">VTT</a>${btn('删除','geDelSub('+js(String(s.id))+')','sm danger')}</div>`]);
    const rRows=list(renders).map(r=>[esc(r.name),esc(r.model||''),esc(r.location||''),r.online?tag('在线','ok'):tag('离线','warn'),btn('投送媒体','geShowCast('+js(String(r.id))+','+js(r.name||'')+')')]);
    const cRows=list(casts).map(c=>[esc(c.renderer_name||c.renderer_id),esc(c.media_path),stateTag(c.state)+(c.failures?` <span class="sub">失败 ${esc(c.failures)}/3</span>`:''),`${esc(c.position_seconds??0)}s / ${esc(c.duration_seconds??0)}s`,`<div class="row-actions">${btn('状态','geCastAct('+js(String(c.id))+',"status")')}${btn('播放','geCastAct('+js(String(c.id))+',"play")')}${btn('暂停','geCastAct('+js(String(c.id))+',"pause")')}${btn('停止','geCastAct('+js(String(c.id))+',"stop")','sm danger')}</div>`]);
    const aiPaused=!!(ai.paused??ai.index_paused); const dc=dlna.config||{}; const dlEnabled=!!dc.enabled; const dlibs=(dlna.libraries||[]);
    const html=section('模型包与 AI 索引（F-42）',`<p class="sub">当前激活模型：${esc(ai.active_model_id||'未选择')} · 索引状态：${aiPaused?tag('已暂停（当前图片完成后停止）','warn'):tag('运行中','ok')} · 已索引 ${esc(ai.indexed??0)}/${esc(ai.total??0)} · 待处理 ${esc(ai.pending??Math.max(0,(ai.total??0)-(ai.indexed??0)))}</p>${ai.photos_app?.available?`<p class="sub">控制面库：${esc(ai.host?.indexed??0)}/${esc(ai.host?.total??0)} · 照片应用库：${esc(ai.photos_app.indexed??0)}/${esc(ai.photos_app.total??0)}（待处理 ${esc(ai.photos_app.pending??0)}）</p>`:''}<div class="toolbar"><button class="btn sm" onclick="gePauseIndex(${!aiPaused})">${aiPaused?'恢复索引':'暂停索引'}</button><button class="btn sm" onclick="geRunAiIndex()">立即执行索引</button></div><div class="toolbar"><input id="ge-md-name" placeholder="模型名"><input id="ge-md-path" placeholder="/system-data/models/xxx.gguf"><select id="ge-md-task"><option value="vision">vision</option><option value="embedding">embedding</option><option value="llm">llm</option></select><button class="btn sm primary" onclick="geRegisterModel()">注册模型包</button></div>`+table(['名称','版本','任务','格式','大小','激活','状态','操作'],mRows,'暂无模型包'), 'media-models')+
      section('字幕管理（F-45）',`<div class="toolbar"><input id="ge-sub-path" placeholder="媒体路径" style="min-width:240px"><input id="ge-sub-lang" value="zh" placeholder="语言"><input id="ge-sub-label" placeholder="标签"><select id="ge-sub-fmt"><option value="srt">SRT</option><option value="vtt">VTT</option></select><textarea id="ge-sub-content" rows="3" placeholder="SRT 或 VTT 文本（≤5 MiB）"></textarea><button class="btn sm primary" onclick="geUploadSub()">上传字幕</button></div>`+table(['媒体路径','语言','标签','格式','操作'],sRows,'暂无字幕'), 'subtitles')+
      section('歌词管理（F-47）',`<div class="toolbar"><input id="ge-ly-path" placeholder="音频媒体路径" style="min-width:240px"><input id="ge-ly-lang" value="zh" placeholder="语言"></div><textarea id="ge-ly-content" rows="5" placeholder="LRC 歌词，如 [00:12.00]歌词"></textarea><div class="form-actions"><button class="btn sm" onclick="geLoadLyrics()">读取现有歌词</button><button class="btn sm primary" onclick="geSaveLyrics()">保存歌词</button></div>`, 'lyrics')+
      section('DLNA 服务与暴露范围（F-48）',`<p class="sub">服务名：<b>${esc(dlna.service_name||'LINAS Media')}</b> · 服务状态：${stateTag(dlna.service_state||'unknown')} · 启用状态：${dlEnabled?tag('已启用','ok'):tag('未启用','warn')} · 暴露媒体库 ${esc(dlibs.length||(dc.library_ids||[]).length)} 个（${esc(dlibs.map(x=>x.name).join('、')||'未配置')}） · 用户组 ${esc((dc.user_groups||[]).length)} 个 · 客户端白名单 ${esc((dc.allowed_clients||[]).length?((dc.allowed_clients||[]).join('、')):'默认局域网')}</p><div class="toolbar"><button class="btn sm primary" onclick="geEditDlna()">配置 DLNA 与媒体库范围</button></div>`, 'dlna-service')+
      section('DLNA 渲染器发现与投送（F-48）',`<div class="toolbar">${btn('SSDP 发现渲染器（5 秒）','geDiscoverDlna()','primary')}</div>`+table(['渲染器','型号','地址','状态','操作'],rRows,'暂无渲染器')+`<h3 style="margin-top:12px">投送会话</h3>`+table(['渲染器','媒体','状态','进度','操作'],cRows,'暂无投送会话'), 'dlna-cast');
    $('#gap-body').innerHTML=html;
  }
  window.geRegisterModel = () => run(async()=>{ await api('/media/models',{method:'POST',body:{name:val('ge-md-name'),path:val('ge-md-path'),task:val('ge-md-task')}}); toast('模型已注册并计算 SHA-256','ok'); loadGapTab(); });
  window.geSelectModel = id => run(async()=>{ await api(`/media/models/${encodeURIComponent(id)}/select`,{method:'POST',body:{}}); toast('已切换激活模型','ok'); loadGapTab(); });
  window.geDelModel = id => run(async()=>{ await api('/media/models/'+encodeURIComponent(id),{method:'DELETE'}); toast('模型已删除','ok'); loadGapTab(); });
  window.gePauseIndex = flag => run(async()=>{ await api('/media/ai/index/pause',{method:'POST',body:{confirm:flag?'pause':'resume'}}); toast(flag?'AI 索引已暂停':'AI 索引已恢复','ok'); loadGapTab(); });
  window.geRunAiIndex = () => run(async()=>{ const r=await api('/media/photos/ai-index',{method:'POST',body:{}}); if(r.paused) toast(`AI 索引已暂停，已处理 ${r.semantic_indexed??r.indexed??0} 张，剩余 ${r.remaining??0} 张待恢复后继续`,'warn'); else toast(`AI 索引完成：已索引 ${r.indexed??0} 张`,'ok'); loadGapTab(); });
  window.geUploadSub = () => run(async()=>{ const path=val('ge-sub-path'); await api('/media/subtitles',{method:'POST',body:{media_path:path,content:$('#ge-sub-content').value,language:val('ge-sub-lang')||'zh',label:val('ge-sub-label'),format:val('ge-sub-fmt')}}); toast('字幕已保存','ok'); loadGapTab(); });
  window.geDelSub = id => run(async()=>{ await api('/media/subtitles/'+encodeURIComponent(id),{method:'DELETE'}); toast('字幕已删除','ok'); loadGapTab(); });
  window.geLoadLyrics = () => run(async()=>{ const r=await api(`/media/lyrics?media_path=${encodeURIComponent(val('ge-ly-path'))}&language=${encodeURIComponent(val('ge-ly-lang')||'zh')}`); $('#ge-ly-content').value=r.content||r.lrc||''; toast('已读取现有歌词','ok'); });
  window.geSaveLyrics = () => run(async()=>{ await api('/media/lyrics',{method:'PUT',body:{media_path:val('ge-ly-path'),content:$('#ge-ly-content').value,language:val('ge-ly-lang')||'zh'}}); toast('歌词已保存','ok'); loadGapTab(); });
  window.geEditDlna = () => run(async()=>{ const [d,libs,groups]=await Promise.all([api('/media/dlna'),api('/media/libraries'),api('/groups')]); const c=d.config||{}; const gl=list(groups); const items=list(libs); modal('配置 DLNA',`<p class="sub">服务名固定为 <b>${esc(d.service_name||'LINAS Media')}</b>。外部 DLNA 客户端只能浏览这里勾选的媒体库；未勾选的媒体库不会写入 minidlna.conf。</p><label class="check-line"><input type="checkbox" id="ge-dl-enabled" ${c.enabled?'checked':''}><span>启用 DLNA 服务</span></label><label>端口（1–65535）</label><input id="ge-dl-port" type="number" min="1" max="65535" value="${esc(c.port||8200)}"><span class="vinfo-label">暴露给 DLNA 客户端的媒体库</span><div class="check-grid" id="ge-dl-libs">${items.map(l=>`<label class="check-line"><input type="checkbox" value="${esc(l.id)}" ${(c.library_ids||[]).includes(l.id)?'checked':''}><span>${esc(l.name)}${l.enabled===0?'（已停用）':''}</span></label>`).join('')||'<span class="sub">暂无媒体库，请先在影视应用创建</span>'}</div><span class="vinfo-label">允许访问的用户组</span><div class="check-grid" id="ge-dl-groups">${gl.map(g=>`<label class="check-line"><input type="checkbox" value="${esc(g.id)}" ${((c.user_groups||[]).includes(g.id)||(c.user_groups||[]).includes(g.name))?'checked':''}><span>${esc(g.name)}</span></label>`).join('')||'<span class="sub">暂无用户组</span>'}</div><label>允许访问的客户端 IP / CIDR（每行一个；留空默认仅局域网私网段，禁止 0 前缀）</label><textarea id="ge-dl-clients" rows="3" placeholder="192.168.1.0/24&#10;10.0.0.0/8">${esc((c.allowed_clients||[]).join('\n'))}</textarea><p class="sub">启用前必须至少选择一个媒体库和一个用户组。外部客户端由 nftables 按白名单过滤 DLNA/SSDP 端口；应用内投送仍按用户组校验。</p><div class="form-actions"><button class="btn primary" onclick="geSaveDlna()">保存并应用</button></div>`); });
  window.geSaveDlna = () => run(async()=>{ const enabled=!!$('#ge-dl-enabled')?.checked; const port=Number(val('ge-dl-port')||8200); const library_ids=[...document.querySelectorAll('#ge-dl-libs input:checked')].map(x=>x.value); const user_groups=[...document.querySelectorAll('#ge-dl-groups input:checked')].map(x=>x.value); const allowed_clients=($('#ge-dl-clients')?.value||'').split(/\n|,/).map(x=>x.trim()).filter(Boolean); if(enabled&&(!library_ids.length||!user_groups.length)) throw new Error('启用 DLNA 前至少选择一个媒体库和一个用户组'); await api('/media/dlna',{method:'PUT',body:{enabled,port,library_ids,user_groups,allowed_clients}}); closeModal(); toast('DLNA 配置已保存并应用','ok'); loadGapTab(); });
  window.geDiscoverDlna = () => run(async()=>{ const r=await api('/media/dlna/discover',{method:'POST',body:{refresh:true}}); const n=(r.renderers||r.items||[]).length; toast(`SSDP 发现完成（5 秒）：${n} 台渲染器`,'ok'); loadGapTab(); });
  window.geShowCast = (id,name) => modal('投送媒体 · '+name,`<label>媒体文件绝对路径</label><input id="ge-cast-path" placeholder="/mnt/.../movie.mp4"><div class="form-actions"><button class="btn primary" onclick="geStartCast(${js(id)})">开始投送</button></div>`);
  window.geStartCast = id => run(async()=>{ await api('/media/dlna/casts',{method:'POST',body:{renderer_id:id,media_path:val('ge-cast-path')}}); closeModal(); toast('已开始投送','ok'); loadGapTab(); });
  window.geCastAct = (id,action) => run(async()=>{ await api(`/media/dlna/casts/${encodeURIComponent(id)}/control`,{method:'POST',body:{action}}); toast('投送控制已发送','ok'); loadGapTab(); });

  // ---------- P4 VM config ----------
  async function renderVmsTab(){
    const [vms,bridges,pci] = await Promise.all([api('/vms').catch(()=>({items:[]})),api('/vms/host/bridges').catch(()=>({items:[]})),api('/vms/host/pci').catch(()=>({items:[]}))]);
    const vRows=list(vms).map(v=>[esc(v.name),esc(v.state),`<div class="row-actions">${btn('硬件/网络/直通配置','geShowVmCfg('+js(String(v.id))+','+js(v.name||'')+')')}</div>`]);
    const html=section('虚拟机硬件、网络与直通配置（F-67）',table(['虚拟机','状态','操作'],vRows,'暂无虚拟机'), 'vm-config')+
      section('宿主网络桥',table(['名称','类型','状态'],list(bridges).map(b=>[esc(b.name||b.interface||b),esc(b.kind||b.type||'bridge'),b.up===false?tag('未连通','warn'):tag('可用','ok')]),'暂无网络桥'), 'vm-bridges')+
      section('PCI 直通设备',table(['IOMMU 组','地址','设备','驱动'],list(pci).map(p=>[esc(p.iommu_group??p.group??'-'),esc(p.address||p.pci||'-'),esc(p.description||p.device||p.vendor||'-'),esc(p.driver||'-')]),'未发现 PCI 设备'), 'vm-pci');
    $('#gap-body').innerHTML=html;
  }
  window.geVmNicRow = (n={}) => { const kind=n.kind||'bridge', model=n.model||'virtio'; const sel=(v,cur)=>v===cur?' selected':''; const bridges=window._geVmBridges||[]; const curBridge=n.bridge||''; const opts=['<option value="">选择宿主桥</option>'].concat(bridges.map(b=>`<option value="${esc(b)}"${b===curBridge?' selected':''}>${esc(b)}</option>`)); if(curBridge&&!bridges.includes(curBridge)) opts.push(`<option value="${esc(curBridge)}" selected>${esc(curBridge)}（当前，宿主未发现）</option>`); return `<div class="ge-vm-nic-row" style="border:1px solid var(--line);border-radius:8px;padding:8px;margin:6px 0"><div class="form-row"><div><label>连接方式</label><select class="ge-vm-nic-kind"><option value="bridge"${sel('bridge',kind)}>桥接</option><option value="nat"${sel('nat',kind)}>NAT</option></select></div><div><label>网卡型号</label><select class="ge-vm-nic-model"><option value="virtio"${sel('virtio',model)}>virtio</option><option value="e1000"${sel('e1000',model)}>e1000</option><option value="e1000e"${sel('e1000e',model)}>e1000e</option><option value="rtl8139"${sel('rtl8139',model)}>rtl8139</option></select></div><div><label>宿主桥（桥接时必选）</label><select class="ge-vm-nic-bridge">${opts.join('')}</select></div><div><label>MAC（留空自动生成）</label><input class="ge-vm-nic-mac" value="${esc(n.mac||'')}" placeholder="留空自动生成"></div></div><label class="check-line"><input type="checkbox" class="ge-vm-nic-enabled" ${n.enabled!==false?'checked':''}><span>启用该网卡</span></label><div class="row-actions"><button class="btn sm danger" type="button" onclick="this.closest('.ge-vm-nic-row').remove()">移除此网卡</button></div></div>`; };
  window.geVmNicAdd = () => { const box=$('#ge-vm-nics'); if(!box) return; if(box.querySelectorAll('.ge-vm-nic-row').length>=8){ toast('网卡最多 8 个','warn'); return; } box.insertAdjacentHTML('beforeend', geVmNicRow({kind:'nat',model:'virtio',enabled:true})); };
  window.geVmDiskRow = (d={}, isRoot=false) => { const bus=d.bus||'virtio', fmt=d.format||'qcow2'; const sel=(v,cur)=>v===cur?' selected':''; return `<div class="ge-vm-disk-row" style="border:1px solid var(--line);border-radius:8px;padding:8px;margin:6px 0"><div class="form-row"><div><label>目标名（小写字母数字，如 vda/vdb）</label><input class="ge-vm-disk-target" value="${esc(d.target||'vda')}" maxlength="16"></div><div><label>总线</label><select class="ge-vm-disk-bus"><option value="virtio"${sel('virtio',bus)}>virtio</option><option value="sata"${sel('sata',bus)}>sata</option><option value="scsi"${sel('scsi',bus)}>scsi</option></select></div><div><label>格式</label><select class="ge-vm-disk-format"><option value="qcow2"${sel('qcow2',fmt)}>qcow2</option><option value="raw"${sel('raw',fmt)}>raw</option></select></div><div><label>新建容量（GiB，0 表示使用现有磁盘）</label><input class="ge-vm-disk-size" type="number" min="0" max="65536" value="${d.size_gb??0}"></div></div><label>磁盘文件路径（必须位于 /var/lib/libvirt/images/ 下）</label><input class="ge-vm-disk-path" value="${esc(d.path||'')}" placeholder="/var/lib/libvirt/images/vm.qcow2"><label class="check-line"><input type="checkbox" class="ge-vm-disk-ro" ${d.readonly?'checked':''}><span>只读挂载${isRoot?'（系统盘通常保持读写）':''}</span></label>${isRoot?'<p class="sub">第 1 块为系统盘，一般只调整路径以外的配置；路径请谨慎修改。</p>':''}<div class="row-actions"><button class="btn sm danger" type="button" onclick="this.closest('.ge-vm-disk-row').remove()">移除此磁盘</button></div></div>`; };
  window.geVmDiskAdd = () => { const box=$('#ge-vm-disks'); if(!box) return; if(box.querySelectorAll('.ge-vm-disk-row').length>=8){ toast('磁盘最多 8 个','warn'); return; } box.insertAdjacentHTML('beforeend', geVmDiskRow({target:'',bus:'virtio',format:'qcow2',path:'',size_gb:10,readonly:false},false)); };
  window.geVmPciRow = (p={}) => { const devs=window._geVmPciDevices||[]; const cur=p.address||''; const opts=['<option value="">选择 PCI 设备</option>'].concat(devs.map(x=>{ const addr=x.address||''; const label=`${addr} · ${x.description||x.device||'设备'}${x.iommu_group!=null?' · IOMMU '+x.iommu_group:''}`; return `<option value="${esc(addr)}"${addr===cur?' selected':''}>${esc(label)}</option>`; })); if(cur&&!devs.some(x=>(x.address||'')===cur)) opts.push(`<option value="${esc(cur)}" selected>${esc(cur)}（当前，宿主未发现）</option>`); return `<div class="ge-vm-pci-row" style="border:1px solid var(--line);border-radius:8px;padding:8px;margin:6px 0"><label>PCI 设备地址</label><select class="ge-vm-pci-address">${opts.join('')}</select><label class="check-line"><input type="checkbox" class="ge-vm-pci-enabled" ${p.enabled!==false?'checked':''}><span>启用直通</span></label><div class="row-actions"><button class="btn sm danger" type="button" onclick="this.closest('.ge-vm-pci-row').remove()">移除直通设备</button></div></div>`; };
  window.geVmPciAdd = () => { const box=$('#ge-vm-passthrough'); if(!box) return; box.insertAdjacentHTML('beforeend', geVmPciRow({})); };
  window.geShowVmCfg = (id,name) => run(async()=>{
    const [raw,bridges,pci,caps]=await Promise.all([api(`/vms/${encodeURIComponent(id)}/config`).catch(()=>({})),api('/vms/host/bridges').catch(()=>({items:[]})),api('/vms/host/pci').catch(()=>({items:[]})),api('/vms/host/capabilities').catch(()=>({}))]);
    const cfg=raw.config||raw||{}; const c=cfg;
    window._geVmBridges=(Array.isArray(bridges.bridges)?bridges.bridges:list(bridges)).map(b=>String(b&&typeof b==='object'?(b.name||b.interface||''):b)).filter(Boolean);
    window._geVmPciDevices=list(pci);
    const running=raw.vm && ['running','paused'].includes(raw.vm.state);
    const sel=(v,cur)=>v===cur?' selected':'';
    const nicRows=(Array.isArray(c.nics)&&c.nics.length?c.nics:[{idx:0,kind:'bridge',model:'virtio',bridge:(window._geVmBridges[0]||''),enabled:true}]).map(n=>geVmNicRow(n)).join('');
    const diskRows=(Array.isArray(c.disks)?c.disks:[]).map((d,i)=>geVmDiskRow(d,i===0)).join('');
    const pciRows=(Array.isArray(c.passthrough)?c.passthrough:[]).map(p=>geVmPciRow(p)).join('');
    modal('虚拟机扩展配置 · '+name, `<div class="grid g2"><div><label>机型</label><select id="ge-vm-machine"><option value="q35"${sel('q35',c.machine||'q35')}>q35</option><option value="i440fx"${sel('i440fx',c.machine)}>i440fx</option></select><label>固件</label><select id="ge-vm-fw"><option value="uefi"${sel('uefi',c.firmware||'uefi')}>UEFI</option><option value="bios"${sel('bios',c.firmware)}>BIOS</option></select><label>CPU 模式</label><select id="ge-vm-cpu"><option value="host-model"${sel('host-model',c.cpu_mode||'host-model')}>host-model</option><option value="host-passthrough"${sel('host-passthrough',c.cpu_mode)}>host-passthrough</option></select></div><div><label class="check-line"><input type="checkbox" id="ge-vm-tpm" ${c.tpm?'checked':''} ${(!caps.tpm2&&!c.tpm)?'disabled':''}><span>可选：TPM 2.0 模拟器（tpm-crb，默认关闭）${(!caps.tpm2&&!c.tpm)?' · 宿主机缺少 swtpm':''}</span></label><label class="check-line"><input type="checkbox" id="ge-vm-auto" ${c.autostart?'checked':''}><span>宿主机启动后自动启动虚拟机</span></label><label class="check-line"><input type="checkbox" id="ge-vm-recreate" ${running?'':'disabled'}><span>${running?'运行中重建确认（虚拟机正在运行，保存将重启虚拟机）':'运行中重建确认（当前未运行，无需勾选）'}</span></label><p class="sub">固件切换会重建 libvirt 域定义：UEFI 使用 libvirt 自动固件，BIOS 移除 firmware/loader 设置。TPM 2.0 为可选项，不启用不影响虚拟机运行。</p></div></div>
      <h3 style="margin-top:10px">网卡</h3><div id="ge-vm-nics">${nicRows}</div><button class="btn sm" type="button" onclick="geVmNicAdd()">添加网卡</button>
      <h3 style="margin-top:10px">磁盘</h3><p class="sub">第 1 块为系统盘；新磁盘需填写不存在的 /var/lib/libvirt/images/ 下路径与大于 0 的容量（GiB）。</p><div id="ge-vm-disks">${diskRows}</div><button class="btn sm" type="button" onclick="geVmDiskAdd()">添加数据盘</button>
      <h3 style="margin-top:10px">PCI 直通</h3><p class="sub">同一 IOMMU 组只能直通一个设备；需宿主机启用 IOMMU。</p><div id="ge-vm-passthrough">${pciRows}</div><button class="btn sm" type="button" onclick="geVmPciAdd()">添加直通设备</button>
      <div class="form-actions"><button class="btn primary" onclick="geSaveVmCfg(${js(id)})">保存配置并重建域</button></div>`);
  });
  window.geSaveVmCfg = id => run(async()=>{
    const nics=[...document.querySelectorAll('#ge-vm-nics .ge-vm-nic-row')].map(row=>{ const kind=row.querySelector('.ge-vm-nic-kind').value, model=row.querySelector('.ge-vm-nic-model').value, bridge=row.querySelector('.ge-vm-nic-bridge').value, mac=row.querySelector('.ge-vm-nic-mac').value.trim(), enabled=row.querySelector('.ge-vm-nic-enabled').checked; if(kind==='bridge'&&!bridge) throw new Error('桥接网卡必须选择宿主桥'); return {kind,model,bridge:kind==='bridge'?bridge:'',mac,enabled}; });
    if(nics.length>8) throw new Error('网卡最多 8 个');
    const disks=[...document.querySelectorAll('#ge-vm-disks .ge-vm-disk-row')].map(row=>{ const target=row.querySelector('.ge-vm-disk-target').value.trim(), bus=row.querySelector('.ge-vm-disk-bus').value, format=row.querySelector('.ge-vm-disk-format').value, path=row.querySelector('.ge-vm-disk-path').value.trim(), size_gb=Number(row.querySelector('.ge-vm-disk-size').value||0), readonly=row.querySelector('.ge-vm-disk-ro').checked; if(!target) throw new Error('磁盘目标名不能为空'); if(!path.startsWith('/var/lib/libvirt/images/')) throw new Error('磁盘路径必须在 /var/lib/libvirt/images/ 下'); if(!Number.isInteger(size_gb)||size_gb<0||size_gb>65536) throw new Error('磁盘容量必须为 0–65536 GiB'); return {target,bus,format,path,size_gb,readonly}; });
    if(disks.length>8) throw new Error('磁盘最多 8 个');
    const passthrough=[...document.querySelectorAll('#ge-vm-passthrough .ge-vm-pci-row')].map(row=>{ const address=row.querySelector('.ge-vm-pci-address').value; const enabled=row.querySelector('.ge-vm-pci-enabled').checked; if(!address) throw new Error('请选择 PCI 直通设备'); return {address,enabled}; });
    const recreate=chk('ge-vm-recreate');
    await api(`/vms/${encodeURIComponent(id)}/config`,{method:'PUT',body:{machine:val('ge-vm-machine'),firmware:val('ge-vm-fw'),cpu_mode:val('ge-vm-cpu'),tpm:chk('ge-vm-tpm'),autostart:chk('ge-vm-auto'),nics,disks,passthrough,confirm_recreate:recreate}}); closeModal(); toast('虚拟机扩展配置已保存并应用','ok'); loadGapTab();
  });

  // ---------- P5 monitor ----------
  async function renderMonitorTab(){
    const [rules,chans,logs,ret,mw] = await Promise.all([api('/alerts/rules').catch(()=>({items:[]})),api('/notifications').catch(()=>({items:[],events:[]})),api('/notifications/deliveries').catch(()=>({items:[]})),api('/monitor/metrics/retention').catch(()=>({retention:{}})),api('/system/maintenance/windows').catch(()=>({items:[],active:null}))]);
    const rRows=list(rules).map(r=>[esc(r.name||r.id)+(r.builtin?` ${tag(r.enforce_enabled?'内置强制':'内置','info')}`:''),esc(r.metric),esc(r.operator),`${esc(r.threshold)}${r.builtin&&r.threshold_min!=null?` <span class="sub">(${esc(r.threshold_min)}–${esc(r.threshold_max)})</span>`:''}`,r.enabled?tag('启用','ok'):tag('停用','warn'),r.muted_until?tag('静音至 '+fmtDate(r.muted_until),'warn'):'-',`<div class="row-actions">${btn('编辑','geEditRule('+js(String(r.id))+','+js(r)+')')}${r.enforce_enabled?tag('不可停用','warn'):btn(r.enabled?'停用':'启用','geToggleRule('+js(String(r.id))+','+(!r.enabled)+')')}${btn('静音 60 分钟','geMuteRule('+js(String(r.id))+',60)')}${r.builtin?'':btn('删除','geDelRule('+js(String(r.id))+','+js(String(r.name||r.id))+')','sm danger')}</div>`]);
    const cRows=list(chans).map(c=>{
      const tested = c.last_test_at ? `${c.last_test_ok?tag('通过','ok'):tag('失败','err')}${c.last_test_ms!=null?` <span class="sub">${c.last_test_ms} ms</span>`:''}<div class="sub">${fmtDate(c.last_test_at)}</div>${!c.last_test_ok&&c.last_test_error?`<div class="sub">${esc(c.last_test_error)}</div>`:''}` : tag('未测试','warn');
      const acts = btn('测试','geTestChan('+js(String(c.id))+','+js(String(c.name))+')') + btn('编辑','geEditChan('+js(String(c.id))+','+js(c)+')') + (c.deletable?btn('删除','geDelChan('+js(String(c.id))+','+js(String(c.name))+')','sm danger'):'');
      const kn={inapp:'站内通知',webhook:'Webhook',email:'邮件 SMTP',wecom:'企业微信机器人',dingtalk:'钉钉机器人',feishu:'飞书机器人',bark:'Bark',serverchan:'Server 酱'}; return [esc(c.name)+(c.kind==='inapp'?` ${tag('固定内置','info')}`:''),esc(kn[c.kind]||c.kind),esc(c.min_severity||''),tested,c.enabled?tag('启用','ok'):tag('停用','warn'),`<div class="row-actions" style="flex-wrap:wrap">${acts}</div>`];
    });
    const lRows=list(logs).map(l=>[fmtDate(l.created_at),esc(l.severity),esc(l.title),esc(l.status)+(l.retry_count?` <span class="sub">重试 ${l.retry_count} 次</span>`:''),esc((l.error||'').slice(0,100))]);
    const wins=mw.items||[];
    const wRows=wins.map(w=>{ const st=w.state==='active'?tag('生效中','warn'):w.state==='upcoming'?tag('即将开始','info'):w.state==='cancelled'?tag('已取消','info'):tag('已结束','ok'); return [esc(w.name)+(w.emergency?` ${tag('紧急静音','err')}`:''),esc(w.scope||'all'),`${fmtDate(w.start_at)}<div class="sub">至 ${fmtDate(w.end_at)}</div>`,st,esc(w.reason||'-'),w.state==='active'||w.state==='upcoming'?btn('取消','geCancelWindow('+js(String(w.id))+','+js(w.name)+')','sm danger'):'']; });
    const rr=ret.retention||{};
    const html=section('实时监控与指标（A-90 / A-91）',`<div class="toolbar"><span id="ge-ws-state" class="sub">WebSocket 未连接</span><button class="btn sm" onclick="geStartWs()">连接实时监控</button><button class="btn sm" onclick="geStopWs()">断开</button><button class="btn sm" onclick="geExportMetrics('csv')">导出 CSV</button><button class="btn sm" onclick="geExportMetrics('json')">导出 JSON</button><button class="btn sm" onclick="geDownsample()">手动降采样（近 30 天）</button></div><div id="ge-ws-box" class="card" style="margin-top:8px">尚未连接</div><div class="toolbar"><label class="sub">原始样本保留天数</label><input id="ge-mr-raw" type="number" min="1" max="3650" value="${esc(rr.raw_days??7)}" style="max-width:120px"><label class="sub">聚合保留天数</label><input id="ge-mr-roll" type="number" min="7" max="3650" value="${esc(rr.rollup_days??90)}" style="max-width:120px"><button class="btn sm primary" onclick="geSaveMetricsRetention()">保存保留策略</button></div>`, 'realtime-monitor')+
      section('告警规则编辑与静音（A-92）',`<div class="toolbar"><button class="btn sm primary" onclick="geShowCreateRule()">新增自定义规则</button><span class="sub">内置规则仅阈值可调、不可删除；内置强制规则（SMART 失败、存储池故障等）不可停用；自定义规则最多 50 条</span></div>`+table(['名称','指标','比较','阈值','状态','静音','操作'],rRows,'暂无告警规则'), 'alert-rules')+
      section('通知渠道、测试、限频与清理（A-93）',`<div class="toolbar"><button class="btn sm primary" onclick="geShowCreateChan()">新增通知渠道</button><button class="btn sm" onclick="geCleanupNotifs()">立即清理通知与投递日志</button><span class="sub">桌面与站内通知为固定内置渠道不可删除；同渠道同级别每小时最多 30 条，超出合并为摘要，critical 不限；测试同一渠道 1 分钟一次</span></div>`+table(['名称','类型','最低级别','最近测试','启用','操作'],cRows,'暂无通知渠道'),'清理策略：已读超过 30 天或任意超过 180 天的站内通知，以及 30 天前投递日志；每日 04:10 自动执行，也可管理员手动触发', 'notification-channels')+
      section('通知投递日志',table(['时间','级别','标题','状态 / 重试','错误'],lRows,'暂无投递日志'),'保留 30 天；同一渠道首次失败 30 秒后自动重试 1 次', 'notification-logs')+
      section('维护窗口与紧急静音（A-93）',`<div class="toolbar"><input id="ge-mw-name" placeholder="窗口名称"><label class="sub">开始</label><input id="ge-mw-start" type="datetime-local"><label class="sub">结束</label><input id="ge-mw-end" type="datetime-local"><select id="ge-mw-scope"><option value="all">全部免打扰</option><option value="storage">仅存储</option><option value="backup">仅备份</option></select><input id="ge-mw-reason" placeholder="维护原因（可选）"><button class="btn sm primary" onclick="geCreateWindow()">新建窗口</button><button class="btn sm danger" onclick="geEmergencyMute()">紧急静音 60 分钟</button></div>`+table(['名称','范围','时间','状态','原因','操作'],wRows,'暂无维护窗口')+`<p class="sub">窗口生效期间静音常规告警（安全事件与 UPS 低电量穿透）；窗口结束自动发送静音期间汇总（最多 50 条）；取消窗口会立即恢复通知且不补发旧告警。</p>`, mw.active?'当前存在生效中的免打扰窗口':'当前无生效中的免打扰窗口', 'maintenance');
    $('#gap-body').innerHTML=html;
    const now=new Date(), st=new Date(now.getTime()+5*60000), en=new Date(now.getTime()+65*60000); const loc=d=>new Date(d.getTime()-d.getTimezoneOffset()*60000).toISOString().slice(0,16);
    if($('#ge-mw-start')&&!$('#ge-mw-start').value){ $('#ge-mw-start').value=loc(st); $('#ge-mw-end').value=loc(en); }
  }
  window._geChanMode = 'create';
  window.geChanFieldHTML = (kind, c={}) => {
    const v = k => E(c[k] == null ? '' : String(c[k]));
    const url = c.url || ''; const hook = c.webhook_url || '';
    const lan = `<label class="check-line"><input type="checkbox" id="ge-chf-lan" ${c.allow_lan_http?'checked':''}><span>允许局域网明文 HTTP（仅 RFC1918 地址，且需显式勾选）</span></label>`;
    if (kind === 'email') {
      const enc = c.encryption || 'starttls'; const ports = c.smtp_port || c.port || 465;
      const to = Array.isArray(c.to) ? c.to.join(', ') : (c.to || '');
      return `<p class="sub">邮件通过 SMTP 经 TLS 加密发送，收件人 1–10 个。</p><div class="form-row"><div><label>SMTP 主机</label><input id="ge-chf-host" value="${v('smtp_host')}" placeholder="smtp.example.com"></div><div><label>端口</label><input id="ge-chf-port" type="number" value="${E(ports)}"></div><div><label>加密方式</label><select id="ge-chf-enc"><option value="starttls"${enc==='starttls'?' selected':''}>STARTTLS（通常 587）</option><option value="tls"${enc==='tls'?' selected':''}>TLS（通常 465）</option><option value="tlsx"${enc==='tlsx'?' selected':''}>TLS 强制证书校验（465）</option></select></div></div><div class="form-row"><div><label>发件地址</label><input id="ge-chf-from" value="${v('from')}" placeholder="nas@example.com"></div><div><label>SMTP 用户名</label><input id="ge-chf-user" value="${v('username')}" placeholder="通常与发件地址相同"></div></div><label>收件地址（多个用逗号或换行分隔）</label><textarea id="ge-chf-to" rows="2" placeholder="admin@example.com">${E(to)}</textarea><label>主题前缀（可选）</label><input id="ge-chf-prefix" value="${v('subject_prefix')}" placeholder="[LINAS]"><label>SMTP 密码（${window._geChanMode==='edit'?'留空保持':'必填或留空由服务端校验'}）</label><input id="ge-chf-secret" type="password" autocomplete="new-password">${window._geChanMode==='edit'?'<label class="check-line"><input type="checkbox" id="ge-chf-clear"><span>清除已保存密码</span></label>':''}`;
    }
    if (kind === 'webhook') {
      return `<label>Webhook URL</label><input id="ge-chf-url" value="${E(url)}" placeholder="https://hooks.example.com/linas">${lan}<label>签名密钥（${window._geChanMode==='edit'?'留空保持':'可选；留空由系统生成 whsec_ 密钥'}）</label><input id="ge-chf-secret" type="password" autocomplete="new-password">${window._geChanMode==='edit'?'<label class="check-line"><input type="checkbox" id="ge-chf-clear"><span>清除已保存签名密钥</span></label>':''}<p class="sub">发送 JSON 事件，带 X-Linas-Signature: sha256=... 签名头。</p>`;
    }
    if (kind === 'wecom') return `<label>企业微信群机器人 Webhook</label><input id="ge-chf-hook" value="${E(hook)}" placeholder="https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...">${lan}<p class="sub">群聊 → 添加群机器人 → 复制 Webhook 地址；默认仅支持 HTTPS，局域网中继需勾选允许明文 HTTP。</p>`;
    if (kind === 'dingtalk') return `<label>钉钉群机器人 Webhook</label><input id="ge-chf-hook" value="${E(hook)}" placeholder="https://oapi.dingtalk.com/robot/send?access_token=...">${lan}<p class="sub">如机器人安全设置启用了“加签”，请同时填写加签密钥。</p><label>加签密钥（${window._geChanMode==='edit'?'留空保持':'可选'}）</label><input id="ge-chf-secret" type="password" autocomplete="new-password">${window._geChanMode==='edit'?'<label class="check-line"><input type="checkbox" id="ge-chf-clear"><span>清除已保存加签密钥</span></label>':''}`;
    if (kind === 'feishu') return `<label>飞书群机器人 Webhook</label><input id="ge-chf-hook" value="${E(hook)}" placeholder="https://open.feishu.cn/open-apis/bot/v2/hook/...">${lan}<p class="sub">在群设置 → 群机器人中添加自定义机器人并复制 Webhook。</p>`;
    if (kind === 'bark') return `<label>Bark 服务器地址（可选）</label><input id="ge-chf-server" value="${v('server_url')}" placeholder="留空使用 https://api.day.app"><label>Bark 设备 Key（必填${window._geChanMode==='edit'?'；留空保持已保存 Key':''}）</label><input id="ge-chf-secret" type="password" autocomplete="new-password">${lan}<p class="sub">自建 Bark 服务且使用 HTTP 时需勾选允许局域网明文 HTTP。</p>`;
    if (kind === 'serverchan') return `<label>Server 酱 SendKey（必填${window._geChanMode==='edit'?'；留空保持已保存 Key':''}）</label><input id="ge-chf-secret" type="password" autocomplete="new-password"><p class="sub">在 sct.ftqq.com 获取 SendKey，消息推送到微信。</p>`;
    return '<p class="sub">该渠道为固定内置渠道，无额外配置。</p>';
  };
  window.geChanKindChange = (kind, c={}) => {
    const k=kind||val('ge-ch-kind')||'webhook';
    $('#ge-ch-kind').value=k;
    $('#ge-ch-fields').innerHTML=geChanFieldHTML(k, c||{});
  };
  window.geChanRead = kind => {
    let cfg={};
    if (kind==='inapp' || !$('#ge-ch-fields')) return {config:cfg,secret:null,clear_secret:false};
    if (kind==='email') { cfg={smtp_host:val('ge-chf-host'),smtp_port:Number(val('ge-chf-port')||465),encryption:val('ge-chf-enc')||'starttls',from:val('ge-chf-from'),username:val('ge-chf-user'),to:($('#ge-chf-to')?.value||'').split(/[\n,，;]+/).map(x=>x.trim()).filter(Boolean),subject_prefix:val('ge-chf-prefix')||'[LINAS]'}; }
    else if (kind==='webhook') { cfg={url:val('ge-chf-url'),allow_lan_http:chk('ge-chf-lan')}; }
    else if (kind==='wecom'||kind==='dingtalk'||kind==='feishu') { cfg={webhook_url:val('ge-chf-hook'),allow_lan_http:chk('ge-chf-lan')}; }
    else if (kind==='bark') { cfg={server_url:val('ge-chf-server'),allow_lan_http:chk('ge-chf-lan')}; }
    return {config:cfg,secret:val('ge-chf-secret')||null,clear_secret:chk('ge-chf-clear')};
  };
  window.geShowCreateChan = () => {
    window._geChanMode='create';
    modal('新增通知渠道',`<label>类型</label><select id="ge-ch-kind" onchange="geChanKindChange(this.value,{})"><option value="wecom">企业微信群机器人</option><option value="dingtalk">钉钉群机器人</option><option value="feishu">飞书群机器人</option><option value="bark">Bark（iOS 推送）</option><option value="serverchan">Server 酱（微信推送）</option><option value="webhook">Webhook</option><option value="email">邮件 SMTP</option></select><label>名称</label><input id="ge-ch-new-name" placeholder="运维告警群"><label>最低级别</label><select id="ge-ch-new-sev"><option value="info">info</option><option value="warning" selected>warning</option><option value="critical">critical</option></select><div id="ge-ch-fields"></div><label class="check-line"><input type="checkbox" id="ge-ch-new-en" checked><span>保存后测试成功才启用</span></label><div class="form-actions"><button class="btn primary" onclick="geCreateChan()">保存并测试</button><button class="btn" onclick="closeModal()">取消</button></div>`);
    geChanKindChange('wecom',{});
  };
  window.geCreateChan = () => run(async()=>{ const kind=val('ge-ch-kind'); const got=geChanRead(kind); const r=await api('/notifications',{method:'POST',body:{kind:kind,name:val('ge-ch-new-name'),config:got.config,secret:got.secret,min_severity:val('ge-ch-new-sev'),enabled:chk('ge-ch-new-en')}}); closeModal(); modal('通知渠道测试结果',`<p>${r.test_ok?tag('测试通过','ok'):tag('测试失败','err')} ${r.test_ok?`耗时 ${r.test_ms} ms，渠道${r.enabled?'已启用':'未启用（未勾选保存后启用）'}`:`耗时 ${r.test_ms??'-'} ms，渠道已保存为停用：${esc(r.test_error||'未知错误')}`}</p>${r.webhook_secret_once?`<p>${tag('签名密钥仅显示一次','warn')} 请立即保存：</p><pre class="code" style="white-space:pre-wrap">${esc(r.webhook_secret_once)}</pre>`:''}<div class="form-actions"><button class="btn primary" onclick="closeModal();loadGapTab()">知道了</button></div>`); });
  window.geTestChan = (id,name) => run(async()=>{ const r=await api('/notifications/'+encodeURIComponent(id)+'/test',{method:'POST',body:{}}); modal('渠道测试 · '+name,`<p>${r.ok?tag('通过','ok'):tag('失败','err')} 耗时 ${r.test_ms} ms · ${fmtDate(r.tested_at)}</p>${r.ok?'':`<p class="sub">${esc(r.error||'')}</p>`}<div class="form-actions"><button class="btn primary" onclick="closeModal();loadGapTab()">完成</button></div>`); });
  window.geDelChan = (id,name) => run(async()=>{ if(!await uiConfirm('删除通知渠道“'+name+'”？历史投递日志保留。')) return; await api('/notifications/'+encodeURIComponent(id),{method:'DELETE'}); toast('通知渠道已删除','ok'); loadGapTab(); });
  window.geCleanupNotifs = () => run(async()=>{ if(!await uiConfirm('清理已读>30 天或任意>180 天的站内通知，以及 30 天前的投递日志？此操作不可恢复。')) return; const r=await api('/notifications/cleanup',{method:'POST',body:{}}); modal('通知清理完成',`<div class="kv"><div class="k">已清理站内通知</div><div>${r.deleted_notifications} 条</div><div class="k">已清理投递日志</div><div>${r.deleted_events} 条</div><div class="k">已清理限频队列</div><div>${r.deleted_queue} 条</div></div><p class="sub">${esc(r.policy||'')}</p><div class="form-actions"><button class="btn primary" onclick="closeModal();loadGapTab()">完成</button></div>`); });
  window.geCreateWindow = () => run(async()=>{ const start=new Date(val('ge-mw-start')), end=new Date(val('ge-mw-end')); if(isNaN(start)||isNaN(end)) throw new Error('请填写开始与结束时间'); const r=await api('/system/maintenance/windows',{method:'POST',body:{name:val('ge-mw-name'),start_at:start.toISOString(),end_at:end.toISOString(),scope:val('ge-mw-scope'),reason:val('ge-mw-reason')}}); toast('维护窗口已创建'+(r.warnings?.length?'（'+r.warnings.join('；')+'）':''),'ok'); loadGapTab(); });
  window.geCancelWindow = (id,name) => run(async()=>{ if(!await uiConfirm('取消维护窗口“'+name+'”？外部通知立即恢复，静音期间旧告警不补发。')) return; await api('/system/maintenance/windows/'+encodeURIComponent(id),{method:'DELETE'}); toast('维护窗口已取消','ok'); loadGapTab(); });
  window.geEmergencyMute = async () => { const reason=await uiPrompt({title:'紧急静音',label:'静音原因（1–128 字符）',placeholder:'例如：机柜维护',maxlength:128,hint:'将静音全部常规告警 60 分钟，到期自动恢复'}); if(reason===null) return; run(async()=>{ await api('/system/maintenance/emergency-mute',{method:'POST',body:{reason}}); toast('已紧急静音 60 分钟','ok'); loadGapTab(); }); };
  window.geStartWs = () => { try{ if(window._geWs) window._geWs.close(); const proto=location.protocol==='https:'?'wss://':'ws://'; const ws=new WebSocket(proto+location.host+'/api/v1/ws/monitor'); window._geWs=ws; const st=$('#ge-ws-state'); if(st) st.textContent='WebSocket 连接中…'; ws.onopen=()=>{ if(st) st.textContent='WebSocket 已连接（实时推送，2 秒间隔）'; }; ws.onmessage=ev=>{ try{ const d=JSON.parse(ev.data); const box=$('#ge-ws-box'); if(box) box.innerHTML=`<div class="kv"><div class="k">时间</div><div>${fmtDate(d.at||new Date().toISOString())}</div><div class="k">负载</div><div>${geLoadText(d.load)}</div><div class="k">内存</div><div>${geMemText(d.memory||d.mem)}</div><div class="k">运行时间</div><div>${fmtUptime(d.uptime_seconds||d.uptime||0)}</div><div class="k">活动告警</div><div>${esc(d.active_alerts??'-')}</div></div>`; }catch(_){ const box=$('#ge-ws-box'); if(box) box.textContent=ev.data; } }; ws.onerror=()=>{ if(st) st.textContent='WebSocket 连接失败，已启用 10 秒轮询回退'; geWsPollFallback(); }; ws.onclose=()=>{ if(st&&st.textContent.includes('已连接')) st.textContent='WebSocket 已断开'; }; }catch(e){ showErr(e); } };
  window.geStopWs = () => { if(window._geWs){ window._geWs.close(); window._geWs=null; } if(window._geWsTimer){ clearInterval(window._geWsTimer); window._geWsTimer=null; } const st=$('#ge-ws-state'); if(st) st.textContent='WebSocket 已断开'; };
  window.geWsPollFallback = () => { if(window._geWsTimer) clearInterval(window._geWsTimer); const tick=async()=>{ try{ const d=await api('/dashboard/overview'); const box=$('#ge-ws-box'); if(box) box.innerHTML=`<div class="sub">轮询回退数据（${fmtDate(new Date().toISOString())}）</div>${geViz(d)}`; }catch(_){} }; tick(); window._geWsTimer=setInterval(tick,10000); };
  window.geExportMetrics = fmt => run(async()=>{ const res=await fetch(`/api/v1/monitor/metrics/export?format=${encodeURIComponent(fmt)}&hours=24`,{credentials:'same-origin'}); if(!res.ok){ const d=await res.json().catch(()=>({})); throw new Error(errText(d)); } const blob=await res.blob(); const a=document.createElement('a'); a.href=URL.createObjectURL(blob); a.download='linas-metrics.'+fmt; a.click(); setTimeout(()=>URL.revokeObjectURL(a.href),1500); toast('指标已导出','ok'); });
  window.geDownsample = () => run(async()=>{ const r=await api('/monitor/metrics/downsample',{method:'POST',body:{}}); toast('降采样完成' + (r&&r.removed!=null?'（清理 '+r.removed+' 条）':''),'ok'); });
  window.geSaveMetricsRetention = () => run(async()=>{ await api('/monitor/metrics/retention',{method:'PUT',body:{raw_days:num('ge-mr-raw'),rollup_days:num('ge-mr-roll')}}); toast('保留策略已保存','ok'); loadGapTab(); });
  window._geEditBuiltin = null;
  window.geEditRule = (id,r) => {
    window._geEditBuiltin = r.builtin ? r : null;
    const ro = r.builtin ? ' disabled' : '';
    const noThr = r.builtin && r.threshold_min==null && r.threshold_max==null;
    const hint = r.builtin ? `<p class="sub">${esc(r.description||'内置规则')}${r.enforce_enabled?'；强制规则不可停用':''}</p>` : '';
    modal('编辑告警规则',`${hint}<label>名称</label><input id="ge-ar-name" value="${esc(r.name||'')}"${ro}><label>指标</label><input id="ge-ar-metric" value="${esc(r.metric||'')}"${ro}><label>比较</label><input id="ge-ar-op" value="${esc(r.operator||'>')}"${ro}><label>阈值</label><input id="ge-ar-thr" type="number" value="${esc(r.threshold??0)}"${noThr?' disabled':''}>${r.builtin&&r.threshold_min!=null?`<p class="sub">允许范围 ${esc(r.threshold_min)}–${esc(r.threshold_max)}</p>`:''}<label>持续时间（秒）</label><input id="ge-ar-dur" type="number" value="${esc(r.duration_seconds??60)}"><label>级别</label><select id="ge-ar-sev"${ro}><option value="warning"${r.severity==='warning'?' selected':''}>warning</option><option value="critical"${r.severity==='critical'?' selected':''}>critical</option></select><div class="form-actions"><button class="btn primary" onclick="geSaveRule(${js(id)})">保存</button></div>`);
  };
  window.geSaveRule = id => run(async()=>{ const b=window._geEditBuiltin; const body=b?{threshold:(b.threshold_min!=null||b.threshold_max!=null)?num('ge-ar-thr'):undefined,duration_seconds:num('ge-ar-dur')||0}:{name:val('ge-ar-name')||null,metric:val('ge-ar-metric')||null,operator:val('ge-ar-op')||null,threshold:num('ge-ar-thr'),duration_seconds:num('ge-ar-dur')||60,severity:val('ge-ar-sev')}; await api('/alerts/rules/'+encodeURIComponent(id),{method:'PUT',body}); closeModal(); toast('规则已更新','ok'); loadGapTab(); });
  window.geShowCreateRule = () => modal('新增自定义告警规则',`<label>名称（1–64 字符）</label><input id="ge-nr-name" placeholder="例如：高负载提醒"><label>指标</label><select id="ge-nr-metric"><option value="cpu_pct">cpu_pct（CPU 使用率 %）</option><option value="mem_pct">mem_pct（内存使用率 %）</option><option value="disk_pct">disk_pct（系统盘使用率 %）</option><option value="load1">load1（1 分钟负载）</option><option value="temperature_c">temperature_c（温度 °C）</option><option value="uptime_secs">uptime_secs（运行秒数）</option></select><label>比较</label><select id="ge-nr-op"><option value=">">&gt;</option><option value=">=">&gt;=</option><option value="<">&lt;</option><option value="<=">&lt;=</option></select><label>阈值</label><input id="ge-nr-thr" type="number" value="80"><label>持续时间（秒）</label><input id="ge-nr-dur" type="number" value="60"><label>级别</label><select id="ge-nr-sev"><option value="warning">warning</option><option value="critical">critical</option></select><div class="form-actions"><button class="btn primary" onclick="geCreateRule()">创建</button></div>`);
  window.geCreateRule = () => run(async()=>{ await api('/alerts/rules',{method:'POST',body:{name:val('ge-nr-name'),metric:val('ge-nr-metric'),operator:val('ge-nr-op'),threshold:num('ge-nr-thr'),duration_seconds:num('ge-nr-dur')||0,severity:val('ge-nr-sev')}}); closeModal(); toast('规则已创建','ok'); loadGapTab(); });
  window.geToggleRule = (id,en) => run(async()=>{ await api('/alerts/rules/'+encodeURIComponent(id),{method:'PUT',body:{enabled:en}}); toast('规则已更新','ok'); loadGapTab(); });
  window.geDelRule = (id,name) => run(async()=>{ if(!await uiConfirm('删除自定义告警规则“'+name+'”？现有告警将自动解决。')) return; await api('/alerts/rules/'+encodeURIComponent(id),{method:'DELETE'}); toast('规则已删除','ok'); loadGapTab(); });
  window.geMuteRule = (id,mins) => run(async()=>{ await api('/alerts/rules/'+encodeURIComponent(id)+'/mute',{method:'POST',body:{minutes:mins}}); toast('规则已静音','ok'); loadGapTab(); });
  window.geEditChan = (id,c) => {
    window._geChanMode='edit'; window._geChanEdit=c||{};
    const allKinds=[['wecom','企业微信群机器人'],['dingtalk','钉钉群机器人'],['feishu','飞书群机器人'],['bark','Bark（iOS 推送）'],['serverchan','Server 酱（微信推送）'],['webhook','Webhook'],['email','邮件 SMTP']];
    const kinds=c.kind==='inapp' ? [['inapp','站内通知（固定内置）']] : allKinds;
    const sev=c.min_severity||'warning';
    modal('编辑通知渠道',`<label>名称</label><input id="ge-ch-name" value="${esc(c.name||'')}"><label>类型</label><select id="ge-ch-kind" onchange="geChanKindChange(this.value,{})" ${c.kind==='inapp'?'disabled':''}>${kinds.map(k=>`<option value="${k[0]}" ${c.kind===k[0]?'selected':''}>${k[1]}</option>`).join('')}</select><div id="ge-ch-fields"></div><label>最低级别</label><select id="ge-ch-sev"><option value="info" ${sev==='info'?'selected':''}>info</option><option value="warning" ${sev==='warning'?'selected':''}>warning</option><option value="critical" ${sev==='critical'?'selected':''}>critical</option></select><label>启用</label><select id="ge-ch-en"><option value="true" ${c.enabled?'selected':''}>启用</option><option value="false" ${!c.enabled?'selected':''}>停用</option></select><div class="form-actions"><button class="btn primary" onclick="geSaveChan(${js(id)})">保存</button></div>`);
    geChanKindChange(c.kind||'webhook', c.config||{});
  };
  window.geSaveChan = id => run(async()=>{ const kind=val('ge-ch-kind'); const got=geChanRead(kind); const body={name:val('ge-ch-name'),kind:kind,config:got.config,secret:got.secret,min_severity:val('ge-ch-sev'),enabled:val('ge-ch-en')==='true'}; if(got.clear_secret) body.clear_secret=true; await api('/notifications/'+encodeURIComponent(id),{method:'PUT',body}); closeModal(); toast('通知渠道已更新','ok'); loadGapTab(); });

  // ---------- P5 tasks, fans ----------
  async function renderTasksTab(){
    const [tasks,fans] = await Promise.all([api('/system/tasks').catch(()=>({items:[]})),api('/system/fans/policies').catch(()=>({fans:[]}))]);
    const tRows=list(tasks).map(t=>[esc(t.name||t.id),esc(t.action||'-'),`<span class="code">${esc(t.schedule||t.cron||'-')}</span>`,t.enabled?tag('启用','ok'):tag('停用','warn'),fmtDate(t.last_run_at||t.last_run),`<div class="row-actions">${btn('编辑','geEditTask('+js(String(t.id))+','+js(t)+')')}${btn('复制','geCopyTask('+js(String(t.id))+')')}${(t.action==='shell')?btn('立即运行','geRunShellTask('+js(String(t.id))+')'):''}${btn('运行历史','geTaskRuns('+js(String(t.id))+','+js(t.name||'')+')')}${btn('清理输出','geCleanupOutputs('+js(String(t.id))+')')}</div>`]);
    window._geFans=fans.fans||[];
    const fanRows=(fans.fans||[]).map(f=>{ const p=f.policy||{}; const st=f.test?tag('测试中 '+Math.round((f.test.pwm||0)*100/255)+'%','warn'):(p.applied_status==='failed'?tag('写入失败','err'):(p.mode?tag('已应用','ok'):tag('固件自动','warn'))); return [esc(f.chip),esc(f.fan),p.mode?esc(p.mode):'auto',esc(p.preset||'-'),`${f.rpm??'-'} RPM / PWM ${f.pwm??'-'}`,st,`<div class="row-actions">${f.controllable?btn('策略','geEditFan('+js(String(f.chip))+','+js(String(f.fan))+')'):'<span class="sub">不可控</span>'}</div>`]; });
    const html=section('计划任务扩展：Shell、编辑、复制、取消与输出清理（A-94）',`<div class="toolbar"><button class="btn sm primary" onclick="geShowShellTask()">新建 Shell 任务</button></div>`+table(['名称','类型','计划','状态','最近运行','操作'],tRows,'暂无计划任务'), 'shell-tasks')+
      section('风扇策略与手动测试（A-96）',`<div class="toolbar"><span class="sub">总开关：${fans.control_enabled?tag('已接管','ok'):tag('固件自动','warn')}${fans.safe_mode?' / '+tag('安全模式（最低 50%，60°C 起线性升至 100%）','warn'):''}${fans.safety_forced?' / '+tag('安全保护已强制 100%','err'):''}</span>${btn('开启手动控制','geToggleFan(true)')}${btn('关闭并恢复固件自动','geToggleFan(false)','danger')}${btn('安静预设','geFanPreset("silent")')}${btn('均衡预设','geFanPreset("balanced")')}${btn('性能预设','geFanPreset("performance")')}</div><div class="kv" style="margin-bottom:10px"><div class="k">CPU 温度</div><div>${fans.cpu_temp_c!=null?esc(fans.cpu_temp_c)+' °C':'—（未暴露传感器）'}</div><div class="k">硬盘最高温度</div><div>${fans.disk_temp_c!=null?esc(fans.disk_temp_c)+' °C':'—（未暴露传感器）'}</div><div class="k">安全阈值</div><div>CPU ≥ 85°C 或硬盘 ≥ 60°C 强制 100%；传感器失效 10 秒回退 100% 并告警；风扇停转持续 10 秒告警</div></div>`+table(['芯片','风扇','模式','预设','转速/占空比','状态','操作'],fanRows,'未检测到可控风扇'), 'fan-policy');
    $('#gap-body').innerHTML=html;
  }
  window.geShowShellTask = () => modal('新建 Shell 任务（仅所有者）',`<label>名称</label><input id="ge-st-name" placeholder="check-disk"><label>Cron 计划（5 段）</label><input id="ge-st-sched" placeholder="*/10 * * * *"><label>执行身份</label><select id="ge-st-runas"><option value="owner">owner</option><option value="root">root</option></select><label>超时（秒）</label><input id="ge-st-timeout" type="number" value="300"><label>命令</label><textarea id="ge-st-cmd" rows="5" placeholder="/usr/local/bin/check.sh"></textarea><label>环境变量（每行 KEY=VALUE，可选）</label><textarea id="ge-st-env" rows="2"></textarea><div class="form-actions"><button class="btn primary" onclick="geCreateShellTask()">创建任务</button></div>`);
  window.geCreateShellTask = () => run(async()=>{ const env={}; $('#ge-st-env').value.split('\n').map(s=>s.trim()).filter(Boolean).forEach(s=>{ const i=s.indexOf('='); if(i>0) env[s.slice(0,i)]=s.slice(i+1); }); await api('/system/tasks/shell',{method:'POST',body:{name:val('ge-st-name'),command:$('#ge-st-cmd').value,schedule:val('ge-st-sched'),run_as:val('ge-st-runas'),timeout_seconds:num('ge-st-timeout')||300,env,keep_runs:20,enabled:true}}); closeModal(); toast('Shell 任务已创建','ok'); loadGapTab(); });
  window.geEditTask = (id,t) => { const cmd=(t.payload&&t.payload.command)||t.command||''; modal('编辑任务',`<label>名称</label><input id="ge-tk-name" value="${esc(t.name||'')}"><label>Cron 计划</label><input id="ge-tk-sched" value="${esc(t.schedule||t.cron||'')}"><label>启用</label><select id="ge-tk-en"><option value="true" ${t.enabled?'selected':''}>启用</option><option value="false" ${!t.enabled?'selected':''}>停用</option></select>${t.action==='shell'?`<label>命令（仅所有者可改）</label><textarea id="ge-tk-cmd" rows="4">${esc(cmd)}</textarea>`:''}<div class="form-actions"><button class="btn primary" onclick="geSaveTask(${js(id)},${js(t.action==='shell')})">保存</button></div>`); };
  window.geSaveTask = (id,isShell) => run(async()=>{ const body={name:val('ge-tk-name'),schedule:val('ge-tk-sched'),enabled:val('ge-tk-en')==='true'}; if(isShell) body.command=($('#ge-tk-cmd')?.value||''); await api('/system/tasks/'+encodeURIComponent(id),{method:'PUT',body}); closeModal(); toast('任务已更新','ok'); loadGapTab(); });
  window.geCopyTask = id => run(async()=>{ await api(`/system/tasks/${encodeURIComponent(id)}/copy`,{method:'POST',body:{}}); toast('已复制任务（默认停用）','ok'); loadGapTab(); });
  window.geRunShellTask = id => run(async()=>{ const r=await api(`/system/tasks/${encodeURIComponent(id)}/shell-run`,{method:'POST',body:{}}); toast('任务已启动，运行 ID：'+r.run_id,'ok'); loadGapTab(); });
  window.geTaskRuns = (id,name) => run(async()=>{ const r=await api(`/system/tasks/${encodeURIComponent(id)}/runs`); modal('运行历史 · '+name,table(['运行 ID','状态','开始','结束','输出','操作'],list(r).map(x=>[`<span class="code">${esc((x.id||'').slice(0,12))}</span>`,stateTag(x.state),fmtDate(x.started_at),x.finished_at?fmtDate(x.finished_at):'-',`<pre class="code" style="white-space:pre-wrap;max-height:120px;overflow:auto">${esc((x.output||'').slice(-800))}</pre>`,['running','queued'].includes(x.state)?btn('取消','geCancelRun('+js(String(id))+','+js(String(x.id))+')','sm danger'):'']),'暂无运行记录')); });
  window.geCancelRun = (taskId,runId) => run(async()=>{ await api(`/system/tasks/${encodeURIComponent(taskId)}/runs/${encodeURIComponent(runId)}/cancel`,{method:'POST',body:{}}); toast('运行已取消','ok'); });
  window.geCleanupOutputs = id => run(async()=>{ const r=await api(`/system/tasks/${encodeURIComponent(id)}/outputs/cleanup`,{method:'POST',body:{confirm:'CLEANUP'}}); toast('已清理输出' + (r&&r.removed!=null?'（'+r.removed+' 项）':''),'ok'); loadGapTab(); });
  window.geToggleFan = async en => { const c=await uiPrompt({title:en?'开启手动风扇控制':'关闭手动风扇控制',label:'输入 FAN CONTROL 确认',placeholder:'FAN CONTROL'}); if(c===null) return; if(c!=='FAN CONTROL'){ toast('确认文本必须为 FAN CONTROL','err'); return; } run(async()=>{ await api('/system/fans/control',{method:'POST',body:{enabled:en,confirm:c}}); toast('风扇控制状态已更新','ok'); loadGapTab(); }); };
  window.geFanCurveRow = (temp=30, duty=20) => `<div class="toolbar ge-fan-row" style="margin:4px 0"><label style="margin:0;min-width:90px">温度 °C</label><input class="ge-fan-temp" type="number" min="30" max="90" value="${E(temp)}" style="max-width:110px"><label style="margin:0;min-width:90px">占空比 %</label><input class="ge-fan-duty" type="number" min="20" max="100" value="${E(duty)}" style="max-width:110px"><button class="btn sm danger" type="button" onclick="this.closest('.ge-fan-row').remove()">移除</button></div>`;
  window.geFanCurveAdd = (temp, duty) => { const box=$('#ge-fan-curve-rows'); if(!box) return; if(box.querySelectorAll('.ge-fan-row').length>=6){ toast('自定义曲线最多 6 个点','warn'); return; } box.insertAdjacentHTML('beforeend', geFanCurveRow(temp??60, duty??70)); };
  window.geFanCurveRead = () => {
    const rows=[...document.querySelectorAll('#ge-fan-curve-rows .ge-fan-row')];
    if(rows.length<2||rows.length>6) throw new Error('自定义曲线必须包含 2–6 个点');
    let prevT=-1, prevD=-1;
    return rows.map((row,i)=>{ const t=Number(row.querySelector('.ge-fan-temp')?.value), d=Number(row.querySelector('.ge-fan-duty')?.value); if(!Number.isInteger(t)||t<30||t>90) throw new Error(`第 ${i+1} 个曲线点温度必须为 30–90°C 的整数`); if(!Number.isInteger(d)||d<20||d>100) throw new Error(`第 ${i+1} 个曲线点占空比必须为 20–100% 的整数`); if(t<=prevT) throw new Error('曲线温度必须严格递增'); if(d<prevD) throw new Error('曲线占空比必须随温度单调不减'); prevT=t; prevD=d; return {temp_c:t,duty_pct:d}; });
  };
  window.geEditFan = (chip,fan) => {
    const f=(window._geFans||[]).find(x=>x.chip===chip&&x.fan===fan)||{}; const p=f.policy||{};
    const defaultPts=[{temp_c:30,pwm:80},{temp_c:60,pwm:160},{temp_c:85,pwm:255}];
    const pts=(Array.isArray(p.curve)&&p.curve.length>=2?p.curve:defaultPts).map(pt=>({temp:pt.temp_c??pt.temp??30, duty:pt.duty_pct??Math.max(20,Math.round((pt.pwm??128)*100/255))}));
    const sel=(v,cur)=>v===cur?' selected':''; const curveRows=pts.map(pt=>geFanCurveRow(pt.temp,pt.duty)).join('');
    modal('风扇策略 · '+chip+'/'+fan, `<label>模式</label><select id="ge-fan-mode"><option value="auto"${sel('auto',p.mode||'auto')}>auto（固件自动）</option><option value="manual"${sel('manual',p.mode)}>manual（手动占空比）</option><option value="curve"${sel('curve',p.mode)}>curve（自定义曲线）</option></select><label>预设</label><select id="ge-fan-preset"><option value="silent"${sel('silent',p.preset||'balanced')}>silent（安静）</option><option value="balanced"${sel('balanced',p.preset||'balanced')}>balanced（均衡）</option><option value="performance"${sel('performance',p.preset)}>performance（性能）</option><option value="custom"${sel('custom',p.preset)}>custom（自定义）</option></select><div class="form-row"><div><label>最低 PWM（0–255，默认 51）</label><input id="ge-fan-min" type="number" min="0" max="255" value="${E(p.min_pwm??51)}"></div><div><label>最高 PWM（0–255，默认 255）</label><input id="ge-fan-max" type="number" min="0" max="255" value="${E(p.max_pwm??255)}"></div><div><label>迟滞（2–10°C）</label><input id="ge-fan-hyst" type="number" min="2" max="10" value="${E(p.hysteresis_c??3)}"></div></div><div class="form-row"><div><label>温度告警阈值（40–90°C）</label><input id="ge-fan-temp" type="number" min="40" max="90" value="${E(p.temp_threshold_c??75)}"></div><div><label>手动占空比 PWM（20–255，仅 manual 模式）</label><input id="ge-fan-manual" type="number" min="20" max="255" value="${E(p.manual_pwm??140)}"></div><div><label>手动模式确认文本（需填写 FAN PWM）</label><input id="ge-fan-confirm" placeholder="FAN PWM"></div></div><label>自定义温度曲线（仅 curve 模式生效；温度 30–90°C 严格递增，占空比 20–100% 单调不减）</label><div id="ge-fan-curve-rows">${curveRows}</div><button class="btn sm" type="button" onclick="geFanCurveAdd()">添加曲线点</button><div class="form-actions"><button class="btn primary" onclick="geSaveFan(${js(chip)},${js(fan)})">保存并应用</button><button class="btn" onclick="geTestFan(${js(chip)},${js(fan)})">手动测试</button></div>`);
  };
  window.geSaveFan = (chip,fan) => run(async()=>{
    const mode=val('ge-fan-mode'), preset=val('ge-fan-preset');
    const numVal=(id,label)=>{ const v=Number(val(id)); if(!Number.isInteger(v)) throw new Error(`${label}必须为整数`); return v; };
    const minPwm=numVal('ge-fan-min','最低 PWM'), maxPwm=numVal('ge-fan-max','最高 PWM'), hyst=numVal('ge-fan-hyst','迟滞'), threshold=numVal('ge-fan-temp','温度阈值'), manual=numVal('ge-fan-manual','手动占空比');
    if(minPwm<0||minPwm>255||maxPwm<0||maxPwm>255||minPwm>maxPwm) throw new Error('PWM 上下限非法（0–255 且最低不大于最高）');
    if(hyst<2||hyst>10) throw new Error('迟滞允许 2–10°C'); if(threshold<40||threshold>90) throw new Error('温度阈值允许 40–90°C');
    if(manual<20||manual>255) throw new Error('手动占空比允许 20–255（约 8%–100%）');
    const body={mode,preset,min_pwm:minPwm,max_pwm:maxPwm,hysteresis_c:hyst,manual_pwm:manual,temp_threshold_c:threshold};
    if(mode==='curve') body.curve=geFanCurveRead();
    if(mode==='manual'){ const cf=val('ge-fan-confirm'); if(cf!=='FAN PWM') throw new Error('手动模式需要输入 FAN PWM 确认'); body.confirm=cf; }
    await api(`/system/fans/policies/${encodeURIComponent(chip)}/${encodeURIComponent(fan)}`,{method:'PUT',body}); closeModal(); toast('风扇策略已保存并应用','ok'); loadGapTab();
  });
  window.geFanPreset = preset => run(async()=>{ const r=await api('/system/fans/preset',{method:'POST',body:{preset}}); toast(`预设 ${preset} 已应用到 ${ (r.applied||[]).length } 个通道`,'ok'); loadGapTab(); });
  window.geTestFan = (chip,fan) => run(async()=>{ const d=await uiPrompt({title:'风扇手动测试',label:'测试占空比（30–100%）',type:'number',value:'60',min:30,max:100,hint:'必须开启总开关，同一时间仅允许一个测试'}); if(d===null) return; const duty=Number(d); if(!Number.isInteger(duty)||duty<30||duty>100) throw new Error('测试占空比必须为 30–100 的整数'); const sec=await uiPrompt({title:'风扇手动测试',label:'持续时间（5–30 秒）',type:'number',value:'10',min:5,max:30}); if(sec===null) return; const seconds=Number(sec); if(!Number.isInteger(seconds)||seconds<5||seconds>30) throw new Error('持续时间必须为 5–30 的整数'); const c=await uiPrompt({title:'风扇手动测试',label:'输入 FAN TEST 确认',value:'',placeholder:'FAN TEST'}); if(c===null) return; if(c!=='FAN TEST') throw new Error('确认文本必须为 FAN TEST'); const r=await api(`/system/fans/policies/${encodeURIComponent(chip)}/${encodeURIComponent(fan)}/test`,{method:'POST',body:{duty_pct:duty,seconds,confirm:c}}); toast(`测试中：PWM ${r.pwm}，实测 ${r.rpm} RPM，${r.restores_after_seconds} 秒后恢复原策略`,'ok'); });

  // ---------- P5 lifecycle & privacy ----------
  async function renderLifecycleTab(){
    const [scheds,out,map,off] = await Promise.all([api('/updates/install-schedules').catch(()=>({items:[]})),api('/system/privacy/outbound').catch(()=>({items:[]})),api('/system/privacy/data-map').catch(()=>({items:[]})),api('/system/modes').catch(()=>({}))]);
    const sRows=list(scheds).map(s=>[esc(s.package_id),esc(s.version||''),esc(s.action),fmtDate(s.scheduled_at),stateTag(s.state),`<div class="row-actions">${['pending','scheduled','running'].includes(s.state)?btn(s.state==='running'?'取消写槽':'取消','geCancelSchedInstall('+js(String(s.id))+','+js(s.state)+')','sm danger'):''}</div>`]);
    const outRows=list(out).map(o=>[esc(o.purpose),`<span class="code">${esc(o.target)}</span>`,esc(o.protocol),esc(o.trigger),esc(o.setting)]);
    const mapRows=list(map).map(m=>[esc(m.category),`<span class="code">${esc(m.path)}</span>`,m.count!=null?esc(m.count):fmtBytes(m.size_bytes||0),esc(m.retention||''),esc(m.deletion||'')]);
    const html=section('预约安装（A-98）',`<div class="toolbar"><input id="ge-ins-pkg" placeholder="签名更新包 ID/文件名"><input id="ge-ins-ver" placeholder="版本"><select id="ge-ins-act"><option value="install">install</option><option value="upgrade">upgrade</option><option value="reinstall">reinstall</option></select><input id="ge-ins-when" placeholder="计划时间 ISO，如 2026-12-25T03:00:00+08:00" style="min-width:230px"><input id="ge-ins-bundle" placeholder="签名包路径 /system-data/updates/..."><button class="btn sm primary" onclick="geCreateInstallSchedule()">创建预约</button></div>`+table(['包','版本','动作','计划时间','状态','操作'],sRows,'暂无预约安装'), 'install-schedules')+
      section('离线模式与出站隐私（A-101）',`<p class="sub">离线模式：${off.offline_mode?tag('已开启','warn'):tag('关闭','ok')}；遥测：${out.telemetry?.enabled?tag('开启','err'):tag('固定关闭','ok')}（${esc(out.telemetry?.statement||'')}）</p><div class="toolbar">${btn(off.offline_mode?'关闭离线模式':'开启离线模式（阻断公网出站）','geOffline('+(!off.offline_mode)+')','danger')}</div><h3 style="margin-top:10px">当前出站清单</h3>`+table(['用途','目标','协议','触发','设置项'],outRows,'暂无出站目标')+`<h3 style="margin-top:12px">数据地图</h3>`+table(['类别','路径','数量/大小','保留策略','删除方式'],mapRows,'暂无数据地图'), 'offline-privacy')+
      section('恢复模式与紧急密码重置（A-100）',`<p class="sub">以下操作仅限本地控制台（需 x-linas-console 令牌）。</p><label>新 Owner 临时密码</label><input id="ge-ro-pass" type="password"><label>确认文本（RESET OWNER PASSWORD）</label><input id="ge-ro-confirm"><div class="form-actions"><button class="btn danger" onclick="geResetOwnerPassword()">重置 Owner 密码</button></div><h3 style="margin-top:14px">恢复模式重装系统槽</h3><label>签名更新包目录</label><input id="ge-re-bundle" placeholder="/system-data/updates/..."><label>确认文本（REINSTALL）</label><input id="ge-re-confirm"><div class="form-actions"><button class="btn danger" onclick="geReinstall()">执行重装</button></div><h3 style="margin-top:14px">重置系统设置（保留数据）</h3><label>当前 Owner 密码</label><input id="ge-rs-pass" type="password"><label>确认文本（RESET SETTINGS KEEP DATA）</label><input id="ge-rs-confirm"><div class="form-actions"><button class="btn danger" onclick="geResetSettings()">重置配置</button></div><h3 style="margin-top:14px">介质退役与销毁</h3><label>磁盘名</label><input id="ge-retire2-disk" placeholder="sdb"><label>方式</label><select id="ge-retire2-method"><option value="overwrite">overwrite</option><option value="sed-crypto">sed-crypto</option></select><label>当前 Owner 密码</label><input id="ge-retire2-pass" type="password"><label>确认文本（RETIRE &lt;disk&gt;）</label><input id="ge-retire2-confirm"><div class="form-actions"><button class="btn danger" onclick="geRetireDisk2()">退役磁盘</button></div>`, 'recovery-console');
    $('#gap-body').innerHTML=html;
  }
  window.geCreateInstallSchedule = () => run(async()=>{ await api('/updates/install-schedules',{method:'POST',body:{package_id:val('ge-ins-pkg'),version:val('ge-ins-ver'),action:val('ge-ins-act'),scheduled_at:val('ge-ins-when'),bundle_dir:val('ge-ins-bundle')||null}}); toast('预约安装已创建','ok'); loadGapTab(); });
  window.geCancelSchedInstall = async (id,state) => { if(state==='running'&&!await uiConfirm('仅写槽阶段可取消；已进入重启切换阶段会返回 409。确认取消并清理非活动槽位？')) return; run(async()=>{ const r=await api(`/updates/install-schedules/${encodeURIComponent(id)}/cancel`,{method:'POST',body:{}}); toast(r.state==='cancelling'?'已请求取消写槽，正在清理目标槽':'预约已取消','ok'); setTimeout(loadGapTab,1200); }); };
  window.geOffline = async en => { if(en&&!await uiConfirm('开启离线模式将用 nftables 阻断公网出站（保留私网与回环），继续？')) return; run(async()=>{ await api('/system/offline-mode',{method:'PUT',body:{offline_mode:en}}); toast('离线模式已更新','ok'); loadGapTab(); }); };
  window.geResetSettings = async () => { if(!await uiConfirm('将删除控制面配置（共享、应用、任务、告警规则等），但保留用户数据卷。继续？')) return; run(async()=>{ const r=await geConsoleFetch('/system/reset',{method:'POST',body:{password:val('ge-rs-pass'),confirm:val('ge-rs-confirm')}}); toast(r.message||'控制面配置已重置','ok'); loadGapTab(); }); };
  window.geRetireDisk2 = async () => { if(!await uiConfirm('介质退役将不可逆销毁目标磁盘上的全部数据，确认继续？')) return; run(async()=>{ await geConsoleFetch('/system/retire',{method:'POST',body:{disk:val('ge-retire2-disk'),method:val('ge-retire2-method'),password:val('ge-retire2-pass'),confirm:val('ge-retire2-confirm')}}); toast('介质退役任务已启动','ok'); }); };
  window.geResetOwnerPassword = () => run(async()=>{ await geConsoleFetch('/emergency/reset-owner-password',{method:'POST',body:{new_password:val('ge-ro-pass'),confirm:val('ge-ro-confirm')}}); toast('Owner 密码已重置，临时密码 24 小时有效','ok'); });
  window.geReinstall = async () => { if(!await uiConfirm('重装将覆盖系统槽，确认继续？')) return; run(async()=>{ await geConsoleFetch('/emergency/reinstall',{method:'POST',body:{bundle_dir:val('ge-re-bundle'),confirm:val('ge-re-confirm')}}); toast('重装任务已开始','ok'); }); };

  // Console token transport (local kiosk passes token in hash; never sent over untrusted hosts)
  function consoleToken(){ const m=location.hash.match(/console=([^&]+)/); if(m){ const t=decodeURIComponent(m[1]); try{ sessionStorage.setItem('linas.console.token',t); }catch(_){} return t; } try{ return sessionStorage.getItem('linas.console.token')||''; }catch(_){ return ''; } }
  async function geConsoleFetch(path, opts={}){
    const token=consoleToken(); if(!token) throw new Error('本操作仅限本地控制台；未检测到控制台令牌');
    const method=opts.method||'POST';
    const res=await fetch('/api/v1'+path,{method,headers:{'Content-Type':'application/json','x-linas-console':token},credentials:'same-origin',body:(method==='GET'||method==='HEAD')?undefined:JSON.stringify(opts.body||{})});
    const d=await res.json().catch(()=>({})); if(!res.ok) throw new Error(errText(d)); return d;
  }
  window.geConsoleFetch = geConsoleFetch;

  // ---------- P0 emergency panel (works before login) ----------
  window.openEmergencyPanel = async function(){
    let host=$('#ge-emergency'); if(!host){ host=document.createElement('div'); host.id='ge-emergency'; host.className='ge-emergency-overlay'; document.body.appendChild(host); }
    host.innerHTML=`<div class="ge-emergency-card card" role="dialog" aria-label="本地应急面板"><div class="toolbar"><h2>本地应急面板</h2><button class="btn sm" onclick="document.getElementById('ge-emergency').remove()">关闭</button></div><div id="ge-emergency-body"><div class="empty">正在读取本地应急状态…</div></div></div>`;
    try{
      const r=await geConsoleFetch('/emergency/status',{method:'GET'});
      const net=(r.network||[]).map(n=>`${esc(n.name)} ${n.up?tag('已连接','ok'):tag('未连接','warn')} ${esc((n.addresses||[]).join(', '))}`).join('<br>')||'无物理接口';
      const st=r.storage||{}; const pools=(st.pools||[]).map(p=>`${esc(p.name)} ${tag(p.health||p.status||'unknown',(p.health||'')==='ONLINE'?'ok':'err')}`).join(' · ')||'无存储池';
      $('#ge-emergency-body').innerHTML=`<p class="sub">主机 ${esc(r.hostname||'-')} · 仅本机控制台可用，无需登录。仅开放网络重启、安全关机、恢复模式与存储健康摘要。</p>
        <div class="kv"><div class="k">网络接口</div><div>${net}</div><div class="k">存储健康</div><div>${st.reachable===false?tag('存储服务不可达','err'):pools}${st.degraded?` ${tag('降级','warn')}`:''}</div><div class="k">运行中虚拟机</div><div>${(r.running_vms||[]).length?esc((r.running_vms||[]).map(v=>v.name).join(', ')):'无'}</div></div>
        <div class="toolbar" style="margin-top:12px"><button class="btn" onclick="geEmergencyRestartNetwork()">重启网络</button><button class="btn danger" onclick="geEmergencyShutdown()">安全关机</button><button class="btn danger" onclick="geEmergencyRecovery()">进入恢复模式</button></div>
        <div id="ge-emergency-result" class="sub" style="margin-top:10px"></div>
        <details style="margin-top:14px"><summary><b>恢复模式工具：重置 Owner 密码 / 重装系统槽</b></summary>
          <div class="card" style="margin-top:8px"><h3>重置 Owner 临时密码</h3><label>新临时密码</label><input id="ge-em-ro-pass" type="password"><label>确认文本（RESET OWNER PASSWORD）</label><input id="ge-em-ro-confirm"><div class="form-actions"><button class="btn danger" onclick="geEmergencyResetOwner()">重置 Owner 密码</button></div></div>
          <div class="card" style="margin-top:8px"><h3>重装系统槽</h3><label>签名更新包目录（/system-data/updates/… 或 /mnt/…）</label><input id="ge-em-re-bundle"><label>确认文本（REINSTALL）</label><input id="ge-em-re-confirm"><div class="form-actions"><button class="btn danger" onclick="geEmergencyReinstall()">执行重装</button></div></div>
        </details>`;
    }catch(e){
      $('#ge-emergency-body').innerHTML=`<div class="empty">${esc(e.message)}</div><p class="sub">请在 LINAS 设备本机桌面或浏览器控制台打开本页面（本地控制台会通过 #console 令牌授权）。</p>`;
    }
  };
  window.geEmergencyRestartNetwork = () => run(async()=>{ if(!await uiConfirm('立即重启网络服务？当前远程连接可能短暂中断。')) return; const r=await geConsoleFetch('/emergency/restart-network',{method:'POST'}); const el=$('#ge-emergency-result'); if(el) el.textContent='网络重启指令已执行：'+fmtDate(r.at); toast('网络已重启','ok'); });
  window.geEmergencyShutdown = async () => { if(!await uiConfirm('执行安全关机？运行中的虚拟机会被妥善停止。')) return; run(async()=>{ let force=false; let r; try{ r=await geConsoleFetch('/emergency/shutdown',{method:'POST',body:{force:false}}); }catch(e){ if(String(e.message).includes('仍有虚拟机未停止')){ if(!await uiConfirm(e.message+'。仍要强制关机？')) return; force=true; r=await geConsoleFetch('/emergency/shutdown',{method:'POST',body:{force:true}}); } else throw e; } const el=$('#ge-emergency-result'); if(el) el.textContent='安全关机指令已下发：'+fmtDate(r.at); }); };
  window.geEmergencyRecovery = async () => { if(!await uiConfirm('进入恢复模式将停止常规服务并切换到 rescue.target，确认继续？')) return; run(async()=>{ const r=await geConsoleFetch('/emergency/recovery',{method:'POST'}); const el=$('#ge-emergency-result'); if(el) el.textContent='已请求进入恢复模式：'+fmtDate(r.at); toast('恢复模式指令已下发','ok'); }); };

  window.geEmergencyResetOwner = () => run(async()=>{ await geConsoleFetch('/emergency/reset-owner-password',{method:'POST',body:{new_password:val('ge-em-ro-pass'),confirm:val('ge-em-ro-confirm')}}); toast('Owner 密码已重置，临时密码 24 小时有效，请重新登录后修改','ok'); });
  window.geEmergencyReinstall = async () => { if(!await uiConfirm('重装将覆盖系统槽，确认继续？')) return; run(async()=>{ await geConsoleFetch('/emergency/reinstall',{method:'POST',body:{bundle_dir:val('ge-em-re-bundle'),confirm:val('ge-em-re-confirm')}}); toast('重装任务已开始','ok'); }); };

  // 登录页不展示本地应急入口；本地应急面板仍可从桌面控制中心与能力治理页打开。
  // Console token stays in sessionStorage and is used only by explicit emergency actions.

  // capability app
  const GAP_NAV = ['gaps','能力与治理'];
  try{ if(Array.isArray(NAV) && !NAV.some(x=>x[0]==='gaps')){ NAV.push(['section','高级治理']); NAV.push(GAP_NAV); NAV_ICONS.gaps='i-sliders'; } }catch(_){}
  try{ if(Array.isArray(OS_APPS) && !OS_APPS.some(a=>a.id==='gaps')){ OS_APPS.push({id:'gaps',name:'能力与治理',icon:'i-sliders',group:'系统管理',caps:[],tile:['var(--tile-gaps-a)','var(--tile-gaps-b)'],w:1120,h:740,desktop:true,pinned:false,keywords:'扩展 治理 磁盘 协议 搜索 配置备份 基线 审计 SFTP 路由 防火墙 代理 容器 媒体 DLNA 虚拟机 监控 告警 风扇 任务 隐私 应急'}); } }catch(_){}

  function pruneGapPage(page){
    const body=$('#gap-body'); if(!body||!page.keep) return;
    const want=page.keep;
    // keep 同时兼容 page id（稳定 key）与标题文本：标题带编号/改字时，只要有 data-gap-key 且该 id 在 keep 里就保留
    [...body.children].forEach(node=>{
      if(!node.classList.contains('card')){ node.remove(); return; }
      const key=(node.getAttribute('data-gap-key')||'').trim();
      const h3=node.querySelector('.toolbar h3')||node.querySelector('h3');
      const title=(h3?.textContent||'').trim();
      if((key && want.includes(key)) || want.includes(title)) return;
      node.remove();
    });
  }
  async function loadGapTab(){
    const body=$('#gap-body'); if(!body) return;
    const page=GAP_PAGES.find(p=>p.id===GE.page)||GAP_PAGES[0];
    GE.page=page.id; GE.tab=page.tab;
    gapTabs();
    body.innerHTML='<div class="empty">加载中…</div>';
    try{
      switch(GE.tab){
        case 'storage': await renderStorageTab(); break;
        case 'protocol': await renderProtocolTab(); break;
        case 'search': await renderSearchTab(); await renderSearchTab2(); break;
        case 'cfgbackup': await renderCfgBackupTab(); break;
        case 'security': await renderSecurityTab(); break;
        case 'network': await renderNetworkTab(); break;
        case 'apps': await renderAppsTab(); break;
        case 'media': await renderMediaTab(); break;
        case 'vms': await renderVmsTab(); break;
        case 'accelerators': await renderAcceleratorsTab(); break;
        case 'monitor': await renderMonitorTab(); break;
        case 'tasks': await renderTasksTab(); break;
        case 'lifecycle': await renderLifecycleTab(); break;
      }
      pruneGapPage(page);
    }catch(e){ body.innerHTML=`<div class="card"><div class="empty">加载失败：${esc(e.message)}</div></div>`; }
  }
  window.loadGapTab = loadGapTab;
  VIEWS.gaps = async () => {
    setView(header(typeof APP_LABEL!=='undefined'&&APP_MODE&&APP_MODE!=='gaps'?APP_LABEL:'能力与治理','<button class="btn sm" onclick="gapRefresh()">刷新</button><button class="btn sm" onclick="openEmergencyPanel()">本地应急面板</button>')+'<div class="gap-layout"><aside class="gap-menu" id="gap-tabs" aria-label="治理功能菜单"></aside><div class="gap-main" id="gap-body"><div class="empty">加载中…</div></div></div>', gapRefresh);
    gapTabs(); await loadGapTab();
  };
})();