'use strict';
(function(){const m=document.querySelector('meta[name="theme-color"]'); if(m){const v=getComputedStyle(document.documentElement).getPropertyValue('--accent').trim(); if(v) m.setAttribute('content',v);}})();
const APP_PARAMS = new URLSearchParams(location.search);
const STANDALONE_APP = window.__LINAS_STANDALONE_APP || '';
const APP_MODE = APP_PARAMS.get('app') || STANDALONE_APP || '';
const APP_LABELS = { videos:'影视', photos:'相册', music:'音乐' };
const APP_LABEL = APP_LABELS[APP_MODE] || '';
const CLASSIC_MODE = location.pathname.replace(/\/+$/,'').endsWith('/console');
const DESKTOP = !APP_MODE && !CLASSIC_MODE;
(() => { const m=(location.hash||'').match(/console=([0-9a-f]{16,})/i); if(m){ sessionStorage.setItem('linas_console',m[1]); history.replaceState(null,'',location.pathname); } })();
try { const savedTheme=localStorage.getItem('linas.theme'); if(savedTheme==='dark'||savedTheme==='light') document.documentElement.dataset.theme=savedTheme; } catch(_) {}
const $ = (s, r=document) => r.querySelector(s);
const $$ = (s, r=document) => [...r.querySelectorAll(s)];
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const js = v => esc(JSON.stringify(v));
// G-06：按 1024 换算并使用 IEC 单位（KiB/MiB/GiB/TiB/PiB），保留 1 位小数。
const fmtBytes = n => { n = Number(n)||0; const u=['B','KiB','MiB','GiB','TiB','PiB']; let i=0; while(n>=1024&&i<u.length-1){n/=1024;i++} return (i?n.toFixed(1):n)+' '+u[i]; };
// 统一按浏览器本地时区显示时间，避免 UTC 时间直接展示造成 8 小时偏差。
const fmtDate = s => { if(!s) return '—'; const d=new Date(s); if(Number.isNaN(d.getTime())) return String(s); const p=n=>String(n).padStart(2,'0'); return `${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`; };
const ENUM_CN = { active:'运行中', inactive:'未启用', disabled:'已停用', enabled:'已启用', healthy:'正常', degraded:'降级', online:'在线', offline:'离线', running:'运行中', stopped:'已停止', error:'异常', ok:'正常', failed:'失败', success:'成功', pending:'等待中', queued:'排队中', paused:'已暂停', warn:'警告', warning:'警告', critical:'严重', fatal:'严重', info:'提示', unknown:'未知', revoked:'已撤销', expired:'已过期', exhausted:'已用尽', acknowledged:'已确认', resolved:'已解决', open:'待处理', acked:'已确认', starting:'启动中', stopping:'停止中', restarting:'重启中', installing:'安装中', upgrading:'升级中', skipped:'已跳过', unstable:'不稳定', updating:'更新中', paired:'已配对', unread:'未读', success_count:'成功', low:'低', medium:'中', high:'高', auth_spray:'撞库尝试', brute_force:'暴力破解', intrusion:'入侵行为', malware:'恶意软件', tamper:'篡改告警', owner:'所有者', admin:'管理员', operator:'运维', user:'普通用户', download:'仅下载', upload:'仅上传', local:'本地账户', directory:'目录账户', read:'只读', write:'读写', rw:'读写', ro:'只读' };
const enumCn = v => { const k=String(v??''); return ENUM_CN[k] || ENUM_CN[k.toLowerCase()] || k; };
const fmtUptime = s => { s=Number(s)||0; const d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60); return (d?d+'天 ':'')+h+'小时 '+m+'分'; };
const tag = (text, cls='') => `<span class="tag ${esc(cls)}">${esc(text)}</span>`;
const stateTag = raw => { const s=String(raw??''); const k=s.toLowerCase(); const m={active:'ok',success:'ok',ok:'ok',pass:'ok',resolved:'ok',settled:'ok',running:'warn',degraded:'warn',warn:'warn',warning:'warn',pending:'warn',paused:'warn',failed:'err',fail:'err',critical:'err',fatal:'err',error:'err',offline:'err',expired:'err',exhausted:'err'}; return tag(enumCn(k), m[k]||'info'); };
let ME = null, CURRENT = 'dashboard', REFRESH = null;
const NAV_ICONS = {
  dashboard:'i-home', alerts:'i-bell', files:'i-folder', shares:'i-share', storage:'i-database', datasets:'i-layers', disks:'i-hard-drive',
  mounts:'i-server', iscsi:'i-database', versions:'i-history', seek:'i-image', backup:'i-archive',
  videos:'i-film', photos:'i-image', music:'i-music', apps:'i-container', compose:'i-layers', vms:'i-monitor', downloads:'i-download',
  network:'i-globe', ddns:'i-key', users:'i-users', directory:'i-server', security:'i-shield', hardware:'i-cpu',
  audit:'i-audit', tasks:'i-clock', logs:'i-terminal', ops:'i-settings', account:'i-user', sync:'i-cloud', k8s:'i-layers', ai:'i-sparkles', bandwidth:'i-activity', remote:'i-key',
  replication:'i-copy'
};
const NAV = [
  ['section','设备与监控'],['dashboard','资源监控'],['alerts','告警中心'],
  ['section','文件与存储'],['files','文件管理'],['storage','存储池'],['datasets','数据集'],['disks','物理磁盘'],['shares','文件共享协议'],['mounts','外接与远程挂载'],['iscsi','iSCSI 存储'],['versions','同步与版本'],
  ['section','备份与还原'],['backup','备份和还原'],['replication','存储复制'],['sync','同步与远程'],
  ['section','影音娱乐'],['videos','影视'],['photos','相册'],['music','音乐'],['seek','素材库 Seek'],
  ['section','应用与虚拟机'],['compose','应用中心'],['apps','Docker 应用'],['vms','虚拟机'],['downloads','下载器'],['k8s','Kubernetes'],['ai','AI 与 OCR'],
  ['section','网络与远程'],['network','网络设置'],['remote','远程访问'],['ddns','DDNS 与证书'],['bandwidth','带宽管理'],
  ['section','安全与硬件'],['security','安全中心'],['hardware','UPS 与硬件'],['audit','审计日志'],
  ['section','系统管理'],['users','用户管理'],['directory','目录服务'],['tasks','定时任务'],['logs','日志与运维'],['ops','更新与电源'],['account','个人账户']
];
// 导航条目：[key,label] 单页；['group',title] 可折叠分组标题（后跟若干 ['sub',key,label]）；['section',title] 一级分组
const navKey = x => x[0] === 'sub' ? x[1] : x[0];
function isNavRoute(k){ return !!k && NAV.some(x => (x[0] !== 'section' && x[0] !== 'group') && navKey(x) === k); }
function navLabel(k){ const x = NAV.find(x => (x[0] !== 'section' && x[0] !== 'group') && navKey(x) === k); return x ? (x[0] === 'sub' ? x[2] : x[1]) : k; }
function navStore(){ try{ return JSON.parse(localStorage.getItem('linas.nav.groups') || '{}') || {}; }catch(_){ return {}; } }
function navGroupOpen(id, isSection){ const st = navStore(); if(Object.prototype.hasOwnProperty.call(st, id)) return !!st[id]; return !!isSection; }
function navSetGroup(id, open){ const st = navStore(); st[id] = !!open; try{ localStorage.setItem('linas.nav.groups', JSON.stringify(st)); }catch(_){} }
window.navReplaceWithGroup = (id, title, subs) => {
  const idx = NAV.findIndex(x => x[0] === id); if(idx < 0) return;
  const ico = NAV_ICONS[id] || 'i-grid';
  subs.forEach(([key]) => { NAV_ICONS[key] = NAV_ICONS[key] || ico; });
  NAV.splice(idx, 1, ['group', title], ...subs.map(([key, label]) => ['sub', key, label]));
};
function renderConsoleNav(){
  const btn = (key, label, sub) => `<button class="nav-item${sub ? ' nav-sub' : ''}" data-k="${esc(key)}" onclick="go(${js(key)})"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#${NAV_ICONS[key] || 'i-grid'}"></use></svg><span>${esc(label)}</span></button>`;
  let html = '', i = 0;
  while(i < NAV.length){
    const e = NAV[i];
    if(e[0] !== 'section'){ if(e[0] === 'group'){ i++; continue; } html += btn(e[0], e[1], false); i++; continue; }
    const title = e[1], sid = 'sec:' + title, sOpen = navGroupOpen(sid, true);
    let j = i + 1, inner = '';
    while(j < NAV.length && NAV[j][0] !== 'section'){
      if(NAV[j][0] === 'group'){
        const gt = NAV[j][1], gid = 'grp:' + gt, gOpen = navGroupOpen(gid, false);
        let k = j + 1, subs = '';
        while(k < NAV.length && NAV[k][0] === 'sub'){ subs += btn(NAV[k][1], NAV[k][2], true); k++; }
        inner += `<div class="nav-group nav-subgroup${gOpen ? '' : ' collapsed'}" data-group="${esc(gid)}"><button type="button" class="nav-group-head" aria-expanded="${gOpen}" onclick="toggleNavGroup(this)"><span>${esc(gt)}</span><svg class="nav-ico nav-group-chev" aria-hidden="true"><use href="/icons.svg#i-chevron-down"></use></svg></button><div class="nav-group-items">${subs}</div></div>`;
        j = k; continue;
      }
      inner += btn(NAV[j][0], NAV[j][1], false); j++;
    }
    html += `<div class="nav-group nav-section${sOpen ? '' : ' collapsed'}" data-group="${esc(sid)}"><button type="button" class="nav-sep nav-group-head" aria-expanded="${sOpen}" onclick="toggleNavGroup(this)"><span>${esc(title)}</span><svg class="nav-ico nav-group-chev" aria-hidden="true"><use href="/icons.svg#i-chevron-down"></use></svg></button><div class="nav-group-items">${inner}</div></div>`;
    i = j;
  }
  return html;
}
window.toggleNavGroup = btn => {
  const g = btn.closest('.nav-group'); if(!g) return; const open = !g.classList.contains('collapsed');
  g.classList.toggle('collapsed', open); btn.setAttribute('aria-expanded', String(!open)); navSetGroup(g.dataset.group, !open);
};
function ensureNavVisible(k){
  const item = document.querySelector('.nav-item[data-k="' + CSS.escape(k) + '"]'); if(!item) return;
  let g = item.closest('.nav-group');
  while(g){
    if(g.classList.contains('collapsed')){
      g.classList.remove('collapsed'); const h = g.querySelector(':scope > .nav-group-head'); if(h) h.setAttribute('aria-expanded','true'); navSetGroup(g.dataset.group, true);
    }
    g = g.parentElement ? g.parentElement.closest('.nav-group') : null;
  }
  // 深链/刷新进入时把当前项滚入侧栏可视区；若已可见则不改变滚动位置（点击底部菜单不会跳回顶部）
  const side = document.querySelector('.side');
  if(side && side.offsetParent !== null){
    const r = item.getBoundingClientRect(), sr = side.getBoundingClientRect();
    if(r.top < sr.top + 8) side.scrollTop += r.top - sr.top - 8;
    else if(r.bottom > sr.bottom - 8) side.scrollTop += r.bottom - sr.bottom + 8;
  }
}
// 图标统一从 /icons.svg（由 svg.md 原样构建）读取；仅为缺少图标的按钮、标签页和菜单项补齐，不覆盖已经手写的 SVG。
const UI_ICON_RULES = [
  [/上一页|上一步|返回|后退/, 'i-arrow-left'], [/下一页|下一步|前进|前往/, 'i-arrow-right'],
  [/刷新|重新检测|重新扫描|重新载入|重载|重试|重启|重新同步/, 'i-refresh'],
  [/新增|添加|新建|创建|加入|分配|安装|部署/, 'i-plus'],
  [/编辑|修改|重命名|属性/, 'i-edit'], [/配置|设置|参数/, 'i-settings'],
  [/删除|移除|销毁|清空|清理|擦除|卸载/, 'i-trash'], [/保存|保留|确认|确定|应用|完成|提交|通过/, 'i-check'],
  [/取消|关闭|拒绝|中止|撤销/, 'i-x-circle'], [/搜索|查找|检索/, 'i-search'],
  [/导出|下载|获取/, 'i-download'], [/导入|上传/, 'i-upload'],
  [/启动|开启|运行|执行|播放|继续|投送/, 'i-play'], [/停止|停用|暂停|挂起/, 'i-stop-circle'],
  [/关机|断电/, 'i-power-off'], [/锁定/, 'i-lock'], [/解锁/, 'i-unlock'],
  [/登录|登录账户/, 'i-log-in'], [/退出|注销/, 'i-log-out'],
  [/测试|自检|校验|基线|健康|检查/, 'i-shield-check'], [/扫描|巡检/, 'i-scan'],
  [/日志|终端|诊断/, 'i-terminal'], [/查看|详情|预览|浏览/, 'i-eye'],
  [/复制|克隆|同步/, 'i-copy'], [/分享|链接|投送/, 'i-share'],
  [/备份/, 'i-archive'], [/恢复|还原|回滚/, 'i-replay'],
  [/告警|通知|提醒/, 'i-bell'], [/安全|防护|隔离|封禁|令牌/, 'i-shield'],
  [/用户|成员|账户|密码|密钥/, 'i-user'], [/用户组|分组|群组/, 'i-users'],
  [/网络|接口|端口|防火墙|代理|路由/, 'i-globe'], [/存储|磁盘|硬盘|池|数据集|快照|卷/, 'i-hard-drive'],
  [/文件|目录|文件夹/, 'i-folder'], [/虚拟机|快照/, 'i-monitor'], [/容器|应用|镜像/, 'i-container'],
  [/监控|流量|带宽|性能/, 'i-activity'], [/任务|定时|计划|调度/, 'i-clock'],
  [/关联|绑定|连接|断开/, 'i-link'], [/筛选|过滤/, 'i-filter'], [/排序/, 'i-sliders'],
  [/上传任务|下载任务|传输/, 'i-cloud-upload'], [/隐私|脱敏/, 'i-eye-off'], [/证书|域名|DDNS/, 'i-badge-check'],
  [/更新|升级/, 'i-arrow-up'], [/更多/, 'i-more-horizontal'], [/重置/, 'i-rotate-ccw'],
  [/硬件|电源|风扇|温度/, 'i-cpu'], [/审计/, 'i-audit'], [/媒体|影视|视频|影片/, 'i-film'],
  [/相册|照片|图片/, 'i-image'], [/音乐|音频|播放列表/, 'i-music'], [/AI|OCR|识别/, 'i-sparkles']
];
const UI_TAB_ICONS = {
  overview:'i-gauge', storage:'i-hard-drive', protocol:'i-globe', search:'i-search', cfgbackup:'i-archive',
  security:'i-shield', network:'i-router', apps:'i-container', media:'i-film', vms:'i-monitor',
  monitor:'i-activity', tasks:'i-clock', lifecycle:'i-history',
  '存储运维':'i-hard-drive','协议与 iSCSI':'i-globe','搜索与传输':'i-search','配置备份':'i-archive','安全扩展':'i-shield',
  '网络扩展':'i-router','应用与容器':'i-container','媒体与识别':'i-film','虚拟机扩展':'i-monitor','监控与告警':'i-activity',
  '任务与风扇':'i-wind','生命周期与隐私':'i-history',
  '概览':'i-layout','文件':'i-folder','共享':'i-share','用户':'i-users','系统':'i-settings','网络':'i-globe','影音':'i-film','应用':'i-container',
  '媒体库':'i-folder','发现':'i-compass','设备':'i-monitor','播放队列':'i-list-unordered','队列':'i-list-unordered','搜索':'i-search',
  '照片':'i-image','相册':'i-folder-open','人物':'i-users','位置':'i-map-pin','回忆':'i-hourglass','收藏':'i-star',
  '全部歌曲':'i-music','歌曲':'i-music','专辑':'i-music','艺人':'i-mic','歌单':'i-list-unordered','最近播放':'i-history','我的收藏':'i-heart',
  '仪表盘':'i-home','告警中心':'i-bell','系统信息':'i-info','日志':'i-terminal','服务':'i-server','容器':'i-container','镜像':'i-layers',
  '视频':'i-film','浏览':'i-eye','整理':'i-layout','对象':'i-grid','回收站':'i-trash','快照':'i-history','共享':'i-share'
};
function uiIconName(el){
  const text = (el.dataset.iconLabel || el.textContent || '').replace(/\s+/g,' ').trim();
  if (UI_TAB_ICONS[text]) return UI_TAB_ICONS[text];
  const isTab = el.matches('.tab,.seg-btn,.st-tab,[role="tab"],.chip-btn,.st-chip');
  if (isTab) {
    if (/存储|磁盘/.test(text)) return 'i-hard-drive';
    if (/概览|总览|仪表/.test(text)) return 'i-layout';
    if (/日志/.test(text)) return 'i-terminal';
    if (/备份/.test(text)) return 'i-archive';
    if (/网络|协议|防火墙|代理/.test(text)) return 'i-globe';
    if (/安全|认证|基线|审计/.test(text)) return 'i-shield';
    if (/媒体|视频|影视|播放/.test(text)) return 'i-film';
    if (/照片|图片/.test(text)) return 'i-image';
    if (/音乐|音频|歌/.test(text)) return 'i-music';
    if (/虚拟|快照/.test(text)) return 'i-monitor';
    if (/监控|告警|任务|计划/.test(text)) return 'i-activity';
    if (/用户|成员|组/.test(text)) return 'i-users';
    if (/应用|容器|镜像/.test(text)) return 'i-container';
  }
  for (const [re, icon] of UI_ICON_RULES) if (re.test(text)) return icon;
  if (isTab) return 'i-filter';
  if (el.matches('.os-btn,.pick-album')) return 'i-chevron-right';
  if (/重复|相似/.test(text)) return 'i-copy';
  return '';
}
function decorateUiIcons(root=document){
  if (!root || !root.querySelectorAll) return;
  const selector = '.btn, button.tab, .seg-btn, .chip-btn, .st-chip, .vbtn, .os-btn, .pick-album, [role="tab"], [role="menuitem"], .st-menu button';
  root.querySelectorAll(selector).forEach(el => {
    if (el.querySelector('svg')) return;
    if (el.classList.contains('icon-only') || el.classList.contains('modal-close')) return;
    const text = (el.textContent || '').trim();
    if (!text || text.length > 28) return;
    const name = uiIconName(el);
    if (!name) return;
    const svg = document.createElementNS('http://www.w3.org/2000/svg','svg');
    svg.setAttribute('class','nav-ico ui-ico'); svg.setAttribute('aria-hidden','true');
    const use = document.createElementNS('http://www.w3.org/2000/svg','use'); use.setAttribute('href','/icons.svg#'+name);
    svg.appendChild(use); el.insertBefore(svg, el.firstChild);
  });
}
let _uiIconQueued = false;
function queueUiIcons(){ if (_uiIconQueued) return; _uiIconQueued = true; requestAnimationFrame(() => { _uiIconQueued = false; decorateUiIcons(); }); }
window.decorateUiIcons = decorateUiIcons;
if (window.MutationObserver) new MutationObserver(queueUiIcons).observe(document.documentElement, {childList:true, subtree:true});
document.addEventListener('DOMContentLoaded', () => setTimeout(decorateUiIcons, 0));
function toast(msg, kind='') { const t=$('#toast'); t.textContent=msg; t.className='toast '+kind; clearTimeout(toast._t); toast._t=setTimeout(()=>t.className='toast hidden', kind==='err'?6000:3000); }
let _linasLabelSeq = 0, _linasModalPrev = null;
function associateLabels(root) {
  if (!root || root.nodeType !== 1) return;
  const labels = root.matches('label:not([for])') ? [root] : [];
  root.querySelectorAll('label:not([for])').forEach(l => labels.push(l));
  labels.forEach(l => {
    if (l.querySelector('input,select,textarea')) return;
    const el = l.nextElementSibling;
    if (!el || !/^(INPUT|SELECT|TEXTAREA)$/.test(el.tagName)) return;
    if (!el.id) el.id = 'linas-field-' + (++_linasLabelSeq);
    l.htmlFor = el.id;
  });
}
function focusableIn(root) {
  return [...root.querySelectorAll('a[href],button:not([disabled]),input:not([disabled]):not([type=hidden]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])')]
    .filter(el => el.getClientRects().length > 0 && !el.closest('.hidden'));
}
function trapTab(e, root) {
  if (e.key !== 'Tab') return;
  const items = focusableIn(root);
  if (!items.length) { e.preventDefault(); return; }
  const first = items[0], last = items[items.length - 1], active = document.activeElement;
  if (e.shiftKey && (active === first || !root.contains(active))) { e.preventDefault(); last.focus(); }
  else if (!e.shiftKey && (active === last || !root.contains(active))) { e.preventDefault(); first.focus(); }
}
/* 弹窗比例：按内容自动归类（sm 确认 / md 常规表单 / lg 多栏表单·代码·表格 / xl 宽表格·向导），可用 opts.size 或内嵌 data-modal-size 覆盖 */
function modalSize(html, opts) {
  if (opts && ['sm','md','lg','xl'].includes(opts.size)) return opts.size;
  const h = String(html || '');
  const explicit = (h.match(/data-modal-size="(sm|md|lg|xl)"/) || [])[1];
  if (explicit) return explicit;
  if (/<table\b/.test(h)) return (h.match(/<th\b/g) || []).length >= 5 ? 'xl' : 'lg';
  if (/vm-wizard/.test(h)) return 'xl';
  if (/<pre\b/.test(h) || /<textarea\b/.test(h)) return 'lg';
  const labels = (h.match(/<label\b/g) || []).length;
  if (labels >= 4) return 'lg';
  if (h.length < 360 && labels <= 1 && !/<select\b|<table\b|<pre\b|<textarea\b/.test(h)) return 'sm';
  return 'md';
}
function modal(title, html, opts) {
  const backdrop = $('#modal'), titleEl = $('#modal-title'), body = $('#modal-body');
  if (!backdrop || !titleEl || !body) return;
  if (backdrop.classList.contains('hidden')) _linasModalPrev = document.activeElement;
  const card = backdrop.querySelector('.modal');
  if (card) { card.classList.remove('modal-sm','modal-md','modal-lg','modal-xl'); card.classList.add('modal-' + modalSize(html, opts)); }
  titleEl.textContent = title; body.innerHTML = html; body.scrollTop = 0; backdrop.classList.remove('hidden');
  associateLabels(body);
  requestAnimationFrame(() => {
    const headBtn = backdrop.querySelector('.modal-head button');
    const first = focusableIn(body)[0] || headBtn;
    (first || headBtn)?.focus();
  });
}
let _uiModalCancel = null;
window.closeModal = () => {
  const backdrop = $('#modal'); if (!backdrop || backdrop.classList.contains('hidden')) return;
  const cancel = _uiModalCancel; _uiModalCancel = null;
  backdrop.classList.add('hidden');
  const prev = _linasModalPrev; _linasModalPrev = null;
  if (cancel) { try { cancel(); } catch (_) {} }
  if (prev && document.contains(prev)) { try { prev.focus(); } catch (_) {} }
};
// 站内确认框：替代浏览器原生 await uiConfirm()，支持关闭按钮/Escape/遮罩取消。
window.uiConfirm = (message, opts = {}) => new Promise(resolve => {
  let done = false;
  const finish = value => { if (done) return; done = true; _uiModalCancel = null; resolve(value); };
  _uiModalCancel = () => finish(false);
  modal(opts.title || '请确认', `<p style="white-space:pre-wrap;line-height:1.65">${esc(message)}</p><div class="form-actions"><button class="btn" onclick="closeModal()">取消</button><button class="btn ${opts.danger ? 'danger' : 'primary'}" id="ui-confirm-ok">${esc(opts.okText || '确认')}</button></div>`, {size: 'sm'});
  const ok = $('#ui-confirm-ok'); if (ok) { ok.onclick = () => { finish(true); closeModal(); }; ok.focus(); }
});
// 站内输入框：替代浏览器原生 prompt()；返回字符串或 null（取消/关闭）。
window.uiPrompt = (opts = {}) => {
  if (typeof opts === 'string') opts = { title: opts };
  return new Promise(resolve => {
    let done = false;
    const finish = value => { if (done) return; done = true; _uiModalCancel = null; resolve(value); };
    _uiModalCancel = () => finish(null);
    const id = 'ui-prompt-input';
    const label = opts.label ? `<label for="${id}">${esc(opts.label)}</label>` : '';
    const hint = opts.hint ? `<p class="sub">${esc(opts.hint)}</p>` : '';
    modal(opts.title || '请输入', `${label}<input id="${id}" type="${esc(opts.type || 'text')}" value="${esc(opts.value ?? '')}" placeholder="${esc(opts.placeholder || '')}" ${opts.readonly ? 'readonly' : ''} ${opts.maxlength ? `maxlength="${Number(opts.maxlength)}"` : ''} ${opts.min != null ? `min="${esc(opts.min)}"` : ''} ${opts.max != null ? `max="${esc(opts.max)}"` : ''}>${hint}<div class="form-actions"><button class="btn" onclick="closeModal()">取消</button><button class="btn primary" id="ui-prompt-ok">${esc(opts.okText || '确定')}</button></div>`, {size: opts.size || 'sm'});
    const input = $('#' + id);
    const submit = () => {
      const raw = input ? input.value : '';
      const v = opts.preserveWhitespace ? raw : raw.trim();
      if (!opts.allowEmpty && v === '') { toast(opts.label ? `${opts.label}不能为空` : '请输入内容', 'err'); input?.focus(); return; }
      finish(v); closeModal();
    };
    const ok = $('#ui-prompt-ok'); if (ok) ok.onclick = submit;
    if (input) { input.onkeydown = e => { if (e.key === 'Enter') { e.preventDefault(); submit(); } }; requestAnimationFrame(() => input.focus()); }
  });
};
window.linasRunShellTask = async (id, runAs = 'owner') => {
  const runRequest = async pwd => api(`/system/tasks/${encodeURIComponent(id)}/shell-run`, {method: 'POST', body: pwd != null ? {current_password: pwd} : {}});
  let pwd;
  if (runAs === 'root') {
    pwd = await uiPrompt({title: '运行 Root Shell 任务', label: '请输入当前账户密码以确认以 Root 身份执行', type: 'password', preserveWhitespace: true});
    if (pwd === null) return null;
  }
  try {
    const r = await runRequest(pwd);
    toast('任务已启动，运行 ID：' + r.run_id, 'ok');
    return r;
  } catch (e) {
    if (e?.data?.code === 'LINAS-REAUTH-FAILED') {
      const retryPwd = await uiPrompt({title: '密码验证失败', label: '请重新输入当前账户密码', type: 'password', preserveWhitespace: true});
      if (retryPwd === null) return null;
      try {
        const r2 = await runRequest(retryPwd);
        toast('任务已启动，运行 ID：' + r2.run_id, 'ok');
        return r2;
      } catch (e2) { toast(e2?.message || '任务启动失败', 'err'); return null; }
    }
    toast(e?.message || '任务启动失败', 'err');
    return null;
  }
};
window.uiKvHtml = (obj = {}) => Object.entries(obj || {}).map(([k, v]) => `<div class="toolbar ui-kv-row" style="margin:4px 0"><input class="ui-kv-k" placeholder="名称" value="${esc(k)}"><input class="ui-kv-v" placeholder="值" value="${esc(v == null ? '' : String(v))}"><button class="btn sm danger" type="button" onclick="this.closest('.ui-kv-row').remove()">移除</button></div>`).join('');
window.uiKvAdd = id => { const box = $('#' + id); if (!box) return; const row = document.createElement('div'); row.className = 'toolbar ui-kv-row'; row.style.margin = '4px 0'; row.innerHTML = `<input class="ui-kv-k" placeholder="名称"><input class="ui-kv-v" placeholder="值"><button class="btn sm danger" type="button" onclick="this.closest('.ui-kv-row').remove()">移除</button>`; box.appendChild(row); row.querySelector('.ui-kv-k')?.focus(); };
window.uiKvRead = id => { const out = {}; document.querySelectorAll('#' + id + ' .ui-kv-row').forEach(row => { const k = row.querySelector('.ui-kv-k')?.value.trim() || ''; const v = row.querySelector('.ui-kv-v')?.value ?? ''; if (k) out[k] = v; }); return out; };
document.addEventListener('keydown', e => {
  const backdrop = $('#modal'); if (!backdrop || backdrop.classList.contains('hidden')) return;
  if (e.key === 'Escape') { e.preventDefault(); window.closeModal(); }
  else if (e.key === 'Tab') trapTab(e, backdrop);
});
document.addEventListener('click', e => {
  const backdrop = $('#modal'); if (backdrop && !backdrop.classList.contains('hidden') && e.target === backdrop) window.closeModal();
});
if (window.MutationObserver) new MutationObserver(ms => {
  for (const m of ms) for (const n of m.addedNodes) if (n.nodeType === 1) associateLabels(n);
}).observe(document.documentElement, {childList: true, subtree: true});
const FIELD_CN = { username:'用户名', display_name:'显示名', password:'密码', new_password:'新密码', current_password:'当前密码', role:'角色', quota_bytes:'配额', title:'标题', expires_at:'有效期', media_path:'媒体路径', name:'名称', dataset_id:'数据集', subpath:'子路径', hostname:'主机名', locale:'语言', timezone:'时区', device_name:'设备名称', confirm:'确认文本', code:'验证码', content:'内容' };
function errText(p) { if(!p) return '请求失败'; let s=p.title||p.message||'请求失败'; if(p.detail && p.detail!==s) s+='：'+p.detail; const fe=Array.isArray(p.field_errors)?p.field_errors:(Array.isArray(p.errors)?p.errors:[]); if(fe.length) s+='；'+fe.map(e=>{ const f=e.field? (FIELD_CN[e.field]||''):''; const r=String(e.reason||e.message||e.detail||''); return (f?f+'：':'')+r; }).join('；'); if(p.code) console.warn('[LINAS] 接口错误码', p.code); return s; }
async function api(path, opts={}) {
  const method=String(opts.method||'GET').toUpperCase();
  if(window._LINAS_OFFLINE && method!=='GET') throw new Error('实时连接中断，正在重连，写操作已暂停');
  const init = {method, headers:{...opts.headers}, credentials:'same-origin'};
  const consoleToken=sessionStorage.getItem('linas_console'); if(consoleToken) init.headers['X-Linas-Console']=consoleToken;
  if(opts.body !== undefined && !(opts.body instanceof Blob) && typeof opts.body !== 'string') { init.headers['Content-Type']='application/json'; init.body=JSON.stringify(opts.body); }
  else if(opts.body !== undefined) init.body=opts.body;
  const ctl = new AbortController(); const timer = setTimeout(() => ctl.abort(), Number(opts.timeoutMs) || 15000); init.signal = opts.signal || ctl.signal;
  if(opts.raw) { try { return await fetch('/api/v1'+path, init); } finally { clearTimeout(timer); } }
  let res;
  try { res = await fetch('/api/v1'+path, init); } catch(e) { clearTimeout(timer); throw new Error(e.name === 'AbortError' ? '请求超时，请检查网络连接后重试' : '无法连接到 LINAS 服务'); }
  clearTimeout(timer);
  let data=null; const ct=res.headers.get('content-type')||'';
  if(ct.includes('json')) { try{data=await res.json()}catch(_){data=null} } else if(opts.text) data=await res.text();
  if(!res.ok) {
    if(data && (data.trace_id || data.request_id)) window.__LINAS_LAST_TRACE = data.trace_id || data.request_id;
    if(res.status===401 && !opts.noAuthRedirect && !path.startsWith('/auth/') && !path.startsWith('/setup')) { showLogin(); }
    const e=new Error(errText(data||{title:'HTTP '+res.status})); e.status=res.status; e.data=data; throw e;
  }
  return data;
}
function showErr(e) { toast(e.message||String(e), 'err'); }
function field(id) { return $('#'+id)?.value?.trim() ?? ''; }
function checked(id) { return !!$('#'+id)?.checked; }
function reload() { if(REFRESH) REFRESH(); }

async function boot() {
  const m = location.pathname.match(/^\/s\/([A-Za-z0-9_-]+)$/);
  if(m) return renderPublic(m[1]);
  const fr = location.pathname.match(/^\/r\/([A-Za-z0-9_-]+)$/);
  if(fr) return renderFileRequest(fr[1]);
  try {
    const st = await api('/setup/status', {noAuthRedirect:true}); window._LINAS_SETUP = st;
    if(!st.owner_exists) return APP_MODE ? renderAppSetup() : renderSetup();
    await enterApp();
  } catch(e) { $('#app').innerHTML=`<div class="auth-wrap"><div class="auth-card"><h1>LINAS</h1><p class="sub">${esc(e.message)}</p><button class="btn primary" onclick="boot()">重试</button></div></div>`; }
}
window.boot = boot;
async function enterApp() {
  try { ME = await api('/auth/me', {noAuthRedirect:true}); } catch(e) { return showLogin(); }
  if(ME.must_change_password) return renderChangePassword(true);
  if(ME.mfa_enrollment_required) return renderEnrollMfa();
  if(!APP_MODE && window._LINAS_SETUP && window._LINAS_SETUP.storage_ready !== true) {
    try { const st = await api('/setup/status', {noAuthRedirect:true}); window._LINAS_SETUP = {...window._LINAS_SETUP, ...st}; } catch(_) { /* keep last known setup state */ }
    if(window._LINAS_SETUP.storage_ready === false && (ME.capabilities || []).includes('storage.manage')) {
      try { window._LINAS_PREFS = (await api('/account/preferences', {noAuthRedirect:true})).preferences || {}; } catch(_) { window._LINAS_PREFS = null; }
      if(!storageSetupSkipped()) return renderStorageSetup();
    }
  }
  renderShell();
  if(!APP_MODE) initAccountPreferences();
  initEventStream();
}
function authShell(inner) { $('#app').innerHTML = `<div class="auth-wrap"><div class="auth-card">${inner}</div></div>`; }
function setupBrand() { return `<div class="setup-brand"><span class="brand-mark" aria-hidden="true"><svg viewBox="0 0 32 32" fill="none"><path d="M6 8.5 16 3l10 5.5v15L16 29 6 23.5z" stroke="currentColor" stroke-width="1.8"/><path d="M11 12.5h10M11 17h10M11 21.5h6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><circle cx="23" cy="21.5" r="1.5" fill="currentColor"/></svg></span><div><b>LINAS</b><span>私有云桌面</span></div></div>`; }
function setupSvg(name) { return `<svg class="setup-icon" aria-hidden="true"><use href="/icons.svg#${name}"></use></svg>`; }
function setupSteps(active) {
  const items = [['owner','所有者账户','身份与密码'],['verify','登录','管理员登录'],['storage','存储池','磁盘与冗余']];
  const cur = Math.max(0, items.findIndex(x => x[0] === active));
  return `<ol class="setup-steps">${items.map(([id,title,sub],i) => `<li class="${i < cur ? 'done' : i === cur ? 'active' : ''}"><span class="setup-step-no">${i < cur ? '<svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#i-check"></use></svg>' : `0${i+1}`}</span><div><b>${title}</b><small>${sub}</small></div></li>`).join('')}</ol>`;
}
function setupShell(active, body, wide=false) {
  $('#app').innerHTML = `<div class="setup-screen"><div class="setup-frame${wide ? ' setup-frame--wide' : ''}"><aside class="setup-rail">${setupBrand()}<div class="setup-rail-title">初始配置</div>${setupSteps(active)}<div class="setup-rail-foot">v${esc(window._LINAS_SETUP?.version || '0.1.0')} · ${esc(window._LINAS_SETUP?.hostname || location.hostname)}</div></aside><section class="setup-card">${body}</section></div></div>`;
}
function setupErr(msg) { const e=$('#setup-err'); if(!e) return; e.textContent=msg||''; e.classList.toggle('hidden', !msg); }
window.setupPwMeter = () => {
  const v=$('#s-pass')?.value || ''; let score=0;
  if(v.length>=12) score++; if(/[a-z]/.test(v) && /[A-Z]/.test(v)) score++; if(/\d/.test(v)) score++; if(/[^A-Za-z0-9]/.test(v)) score++; if(v.length>=16) score=Math.min(4,score+1);
  document.querySelectorAll('.setup-meter span').forEach((el,i)=>el.classList.toggle('on', i<score));
  const l=$('#s-pass-level'); if(l) l.textContent = !v ? '密码强度' : score<=1 ? '较弱' : score===2 ? '一般' : score===3 ? '较强' : '很强';
};
window.setupEye = (id, btn) => { const i=$('#'+id); if(!i) return; const show=i.type==='password'; i.type=show?'text':'password'; if(btn){ btn.setAttribute('aria-pressed', String(show)); btn.setAttribute('aria-label', show?'隐藏密码':'显示密码'); } i.focus(); };
function renderAppSetup() {
  authShell(`<div class="brand"><div class="brand-mark" aria-hidden="true"><svg viewBox="0 0 32 32" fill="none"><path d="M6 8.5 16 3l10 5.5v15L16 29 6 23.5z" stroke="currentColor" stroke-width="1.8"/><path d="M11 12.5h10M11 17h10M11 21.5h6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><circle cx="23" cy="21.5" r="1.5" fill="currentColor"/></svg></div><div><b>LINAS ${esc(APP_LABEL||'应用')}</b><div class="sub">独立应用初始化</div></div></div>
    <h1>创建应用所有者</h1><p class="sub">该账户仅登录 LINAS ${esc(APP_LABEL||'应用')}，与主系统及其他影音应用的账户相互独立。</p>
    <label for="a-user">用户名</label><input id="a-user" placeholder="例如 cinema_owner" autocomplete="username" autofocus>
    <label for="a-name">显示名称</label><input id="a-name" placeholder="例如 家庭放映员">
    <label for="a-pass">密码</label><input id="a-pass" type="password" autocomplete="new-password" placeholder="至少 10 位">
    <label for="a-pass2">确认密码</label><input id="a-pass2" type="password" autocomplete="new-password">
    <div id="a-setup-err" class="setup-error hidden" role="alert"></div>
    <div class="form-actions"><button class="btn primary" id="a-setup-submit" style="width:100%;justify-content:center" onclick="doAppSetup()">创建应用所有者</button></div>`);
}
window.doAppSetup = async () => {
  const user=field('a-user'), name=field('a-name'), pass=$('#a-pass').value, pass2=$('#a-pass2').value;
  const errEl=$('#a-setup-err'); const fail=m=>{ if(errEl){ errEl.textContent=m; errEl.classList.remove('hidden'); } };
  if(!user) return fail('用户名不能为空');
  if(!name) return fail('显示名称不能为空');
  if(!pass) return fail('密码不能为空');
  if(pass!==pass2) return fail('两次密码不一致');
  fail('');
  const btn=$('#a-setup-submit'); if(btn){ btn.disabled=true; btn.textContent='正在创建…'; }
  try {
    await api('/setup/owner',{method:'POST',noAuthRedirect:true,body:{username:user,display_name:name,password:pass}});
    window._LINAS_SETUP = {...(window._LINAS_SETUP||{}), owner_exists:true};
    if(errEl) errEl.classList.add('hidden');
    toast('应用所有者已创建，请登录','ok'); showLogin();
  } catch(e) { if(btn){ btn.disabled=false; btn.textContent='创建应用所有者'; } fail(e.message||'创建失败'); showErr(e); }
};

window.showAppLibraries = async () => {
  modal('媒体库', '<p class="sub">媒体库只属于当前应用，只索引本应用的媒体类型，不会移动原文件。</p><div id="app-libs-body"><div class="empty">加载中…</div></div>');
  await appLibLoad();
};
window.appLibLoad = async () => {
  const box=$('#app-libs-body'); if(!box) return;
  try {
    const [libs, ds] = await Promise.all([api('/media/libraries'), api('/files/datasets')]);
    const items=libs.items||[], datasets=ds.items||[];
    const typeLabel={videos:'视频',photos:'照片',music:'音频'}[APP_MODE]||'媒体';
    box.innerHTML=(items.length?`<div class="table-wrap"><table><thead><tr><th>名称</th><th>数据集 / 子路径</th><th>已索引</th><th>操作</th></tr></thead><tbody>${items.map(l=>`<tr><td>${esc(l.name)}</td><td>${esc(l.dataset_name||l.dataset_id||'数据集')} · ${esc(l.subpath||'/')}</td><td>${Number(l.photo_count)||0} 个${esc(typeLabel)}</td><td><div class="row-actions"><button class="btn sm" onclick="appLibScan(${js(l.id)})">扫描</button><button class="btn sm danger" onclick="appLibDelete(${js(l.id)})">删除</button></div></td></tr>`).join('')}</tbody></table></div>`:'<div class="empty">还没有媒体库，添加一个包含'+esc(typeLabel)+'的目录并扫描。</div>')
      +`<h3 style="margin-top:16px">新建媒体库</h3>
        <div class="grid g3"><div><label for="al-name">名称</label><input id="al-name" maxlength="64" placeholder="例如：家庭${esc(typeLabel)}"></div><div><label for="al-ds">数据集</label><select id="al-ds">${datasets.map(d=>`<option value="${esc(d.id)}">${esc(d.name)}</option>`).join('')||'<option value="">暂无可用数据集</option>'}</select></div><div><label for="al-sub">子路径（可选）</label><input id="al-sub" placeholder="例如：media"></div></div>
        <p class="sub">创建后点击“扫描”，当前应用才会把该目录中的${esc(typeLabel)}索引进自己的媒体库。</p>
        <div class="form-actions"><button class="btn primary" ${datasets.length?'':'disabled'} onclick="appLibCreate()">创建媒体库</button></div>`;
  } catch(e) { box.innerHTML=`<div class="empty">${esc(e.message)}</div>`; }
};
window.appLibCreate = async () => {
  const name=field('al-name'), dataset_id=field('al-ds'), subpath=field('al-sub');
  if(!name) return toast('请输入媒体库名称','err');
  if(!dataset_id) return toast('尚未创建可用的存储数据集','err');
  try { await api('/media/libraries',{method:'POST',body:{name,dataset_id,subpath}}); toast('媒体库已创建，请扫描索引','ok'); await appLibLoad(); if(typeof mmxRerender==='function') mmxRerender(); } catch(e) { showErr(e); }
};
window.appLibScan = async id => {
  try { toast('正在扫描当前应用的媒体库…','info'); const r=await api(`/media/libraries/${encodeURIComponent(id)}/scan`,{method:'POST'}); toast(`扫描完成：索引 ${r.files_indexed ?? r.indexed ?? 0} 个媒体文件`,'ok'); await appLibLoad(); if(typeof mmxRerender==='function') mmxRerender(); } catch(e) { showErr(e); }
};
window.appLibDelete = async id => {
  if(!await uiConfirm('删除该媒体库及当前应用的索引？原文件仍保留在数据集目录中。')) return;
  try { await api(`/media/libraries/${encodeURIComponent(id)}`,{method:'DELETE'}); toast('媒体库已删除','ok'); await appLibLoad(); if(typeof mmxRerender==='function') mmxRerender(); } catch(e) { showErr(e); }
};

window.showAppAccounts = async () => {
  modal('应用独立账户', '<p class="sub">这些账户只属于当前应用，无法登录主系统或其他影音应用。</p><div id="app-accounts-body"><div class="empty">加载中…</div></div>');
  await appAccLoad();
};
window.appAccLoad = async () => {
  const box=$('#app-accounts-body'); if(!box) return;
  try {
    const r=await api('/users?page_size=200'); const items=r.items||[];
    box.innerHTML=`<div class="table-wrap"><table><thead><tr><th>用户名</th><th>显示名</th><th>角色</th><th>状态</th><th>操作</th></tr></thead><tbody>${items.map(u=>`<tr><td>${esc(u.username)}</td><td>${esc(u.display_name)}</td><td>${esc(u.role==='owner'?'所有者':'成员')}</td><td>${u.status==='active'?tag('启用','ok'):tag('停用','warn')}</td><td>${u.id===ME?.user?.id?'<span class="sub">当前账户</span>':`<button class="btn sm" onclick="appAccToggle(${js(u.id)},${js(u.status==='active')})">${u.status==='active'?'停用':'启用'}</button><button class="btn sm" onclick="appAccReset(${js(u.id)},${js(u.username)})">重置密码</button>${u.role==='owner'?'':`<button class="btn sm danger" onclick="appAccDelete(${js(u.id)},${js(u.username)})">删除</button>`}`}</td></tr>`).join('')}</tbody></table></div>
      <h3 style="margin-top:16px">新建成员账户</h3>
      <div class="grid g3"><div><label for="aa-user">用户名</label><input id="aa-user" placeholder="小写字母开头"></div><div><label for="aa-name">显示名称</label><input id="aa-name"></div><div><label for="aa-pass">初始密码</label><input id="aa-pass" type="password" autocomplete="new-password" placeholder="至少 10 位"></div></div>
      <div class="form-actions"><button class="btn primary" onclick="appAccCreate()">创建成员</button></div>`;
  } catch(e) { box.innerHTML=`<div class="empty">${esc(e.message)}</div>`; }
};
window.appAccCreate = async () => {
  const username=field('aa-user'), display_name=field('aa-name'), password=$('#aa-pass').value;
  try { await api('/users',{method:'POST',body:{username,display_name,password}}); toast('成员账户已创建','ok'); await appAccLoad(); } catch(e) { showErr(e); }
};
window.appAccToggle = async (id, active) => {
  try { await api(`/users/${encodeURIComponent(id)}/${active?'disable':'enable'}`,{method:'POST'}); toast(active?'已停用':'已启用','ok'); await appAccLoad(); } catch(e) { showErr(e); }
};
window.appAccReset = async (id, username) => {
  const pw = await uiPrompt({title:'设置新密码', label:`为 ${username} 设置新密码（10–128 位）`, type:'password', maxlength:128, hint:'至少 10 位，输入内容不会明文显示'}); if(pw===null) return;
  try { await api(`/users/${encodeURIComponent(id)}/password`,{method:'POST',body:{new_password:pw}}); toast('密码已重置，该账户的其他会话已退出','ok'); } catch(e) { showErr(e); }
};
window.appAccDelete = async (id, username) => {
  if(!await uiConfirm(`删除应用账户 ${username}？其会话将立即失效。`)) return;
  try { await api(`/users/${encodeURIComponent(id)}`,{method:'DELETE'}); toast('账户已删除','ok'); await appAccLoad(); } catch(e) { showErr(e); }
};

function renderSetup() {
  setupShell('owner', `<div class="setup-head"><span class="setup-kicker">01 / 03 · 所有者账户</span><h1>创建管理员账户</h1><p>拥有设备完整管理权限的本地所有者账户。</p></div>
    <div class="setup-form">
      <div class="setup-field"><label for="s-user">用户名</label><input id="s-user" placeholder="例如 owner" autocomplete="username" autofocus></div>
      <div class="setup-field"><label for="s-name">显示名称</label><input id="s-name" placeholder="例如 家庭管理员"></div>
      <div class="setup-field"><label for="s-pass">密码</label><div class="login-password-wrap"><input id="s-pass" type="password" autocomplete="new-password" placeholder="至少 12 位" oninput="setupPwMeter()"><button class="login-eye" type="button" aria-label="显示密码" aria-pressed="false" onclick="setupEye('s-pass',this)"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#i-eye"></use></svg></button></div></div>
      <div class="setup-meter" aria-live="polite"><span></span><span></span><span></span><span></span><em id="s-pass-level">密码强度</em></div>
      <div class="setup-field"><label for="s-pass2">确认密码</label><input id="s-pass2" type="password" autocomplete="new-password"></div>
      <div id="setup-err" class="setup-error hidden" role="alert"></div>
      <div class="setup-actions"><button class="btn primary" id="setup-submit" onclick="doSetup()">创建所有者账户</button></div>
    </div>`);
}
window.doSetup = async () => {
  const user=field('s-user'), name=field('s-name'), pass=$('#s-pass').value, pass2=$('#s-pass2').value;
  if(!user) { setupErr('用户名不能为空'); $('#s-user').focus(); return; }
  if(!name) { setupErr('显示名称不能为空'); $('#s-name').focus(); return; }
  if(!pass) { setupErr('密码不能为空'); $('#s-pass').focus(); return; }
  if(pass!==pass2) { setupErr('两次密码不一致'); $('#s-pass2').focus(); return; }
  setupErr('');
  const btn=$('#setup-submit'); btn.disabled=true; btn.textContent='正在创建…';
  try {
    await api('/setup/owner',{method:'POST',noAuthRedirect:true,body:{username:user,display_name:name,password:pass}});
    window._LINAS_SETUP = {...(window._LINAS_SETUP||{}), owner_exists:true, storage_ready:false};
    toast('所有者账户已创建','ok'); showLogin();
  } catch(e) { btn.disabled=false; btn.textContent='创建所有者账户'; setupErr(e.message||'创建失败'); showErr(e); }
};
const SETUP_TOPOLOGIES = [
  {id:'single',name:'单盘',min:1,note:'无冗余'},
  {id:'mirror',name:'镜像',min:2,note:'可损坏 1 块'},
  {id:'raidz1',name:'RAIDZ1',min:3,note:'可损坏 1 块'},
  {id:'raidz2',name:'RAIDZ2',min:4,note:'可损坏 2 块'},
  {id:'stripe',name:'条带',min:1,note:'无冗余'}
];
window.SETUP_STORAGE = null;
function setupTopology(id) { return SETUP_TOPOLOGIES.find(t => t.id === id) || SETUP_TOPOLOGIES[0]; }
function renderStorageSetup() {
  setupShell('storage', `<div class="setup-head"><span class="setup-kicker">03 / 03 · 存储池</span><h1>创建存储池</h1><p>创建后自动生成 main 数据集并挂载到 /mnt/&lt;pool&gt;/main。</p></div><div id="setup-storage-panel" class="setup-storage-panel"><div class="setup-loading"><span></span>正在读取存储设备…</div></div>`, true);
  loadStorageSetup();
}
window.loadStorageSetup = async () => {
  const panel=$('#setup-storage-panel'); if(panel) panel.innerHTML=`<div class="setup-loading"><span></span>正在读取存储设备…</div>`;
  SETUP_STORAGE = {overview:null,error:'',name:'tank',topology:'single',devices:[],confirmed:false,creating:false,done:null};
  try { SETUP_STORAGE.overview = await api('/storage/overview'); }
  catch(e) { SETUP_STORAGE.error = e.message || '读取存储设备失败'; }
  renderStorageSetupBody();
};
function renderStorageSetupBody() {
  const st=SETUP_STORAGE, panel=$('#setup-storage-panel'); if(!panel || !st) return;
  if(st.done) return renderStorageDone(st.done);
  const ov=st.overview;
  if(!ov) { panel.innerHTML = `<div class="setup-empty">${setupSvg('i-alert-circle')}<h3>存储设备读取失败</h3><p>${esc(st.error || '无法读取存储状态')}</p><div class="setup-actions"><button class="btn" onclick="skipStorageSetup()">稍后配置</button><button class="btn primary" onclick="loadStorageSetup()">重试</button></div></div>`; return; }
  const zfs=ov.zfs||{}, disks=ov.disks||[];
  if(!zfs.available) { panel.innerHTML = `<div class="setup-empty">${setupSvg('i-hard-drive')}<h3>ZFS 存储服务不可用</h3><p>当前设备未就绪，存储池无法创建。</p><div class="setup-actions"><button class="btn" onclick="skipStorageSetup()">稍后配置</button><button class="btn primary" onclick="loadStorageSetup()">重试</button></div></div>`; return; }
  if(!disks.length) { panel.innerHTML = `<div class="setup-empty">${setupSvg('i-hard-drive')}<h3>未检测到可用磁盘</h3><p>接入磁盘后可再次配置存储池。</p><div class="setup-actions"><button class="btn" onclick="skipStorageSetup()">稍后配置</button><button class="btn primary" onclick="loadStorageSetup()">重新检测</button></div></div>`; return; }
  panel.innerHTML = `<div class="setup-storage-grid">
    <div class="setup-block"><div class="setup-block-head"><h3>磁盘</h3><span>${disks.length} 块</span></div><div class="setup-disks">${disks.map(d => `<button type="button" class="setup-disk" data-device="${esc(d.device)}" onclick="setupStoragePickDevice(${js(d.device)})" aria-pressed="false"><span class="setup-disk-mark">${setupSvg('i-hard-drive')}</span><span class="setup-disk-info"><b>${esc(d.device)}</b><span>${esc(d.model || d.vendor || d.name || '磁盘')}</span><small>${esc(fmtBytes(d.size_bytes))} · ${esc(String(d.kind||'disk').toUpperCase())}</small></span></button>`).join('')}</div></div>
    <div class="setup-block"><div class="setup-block-head"><h3>配置</h3><span id="setup-pool-preview"></span></div>
      <div class="setup-field"><label for="setup-pool-name">存储池名称</label><input id="setup-pool-name" value="${esc(st.name)}" maxlength="32" autocomplete="off" spellcheck="false" oninput="setupStorageName(this.value)"></div>
      <div class="setup-field"><label>冗余方式</label><div class="setup-topologies">${SETUP_TOPOLOGIES.map(t => `<button type="button" class="setup-topology" data-topology="${t.id}" onclick="setupStorageTopology('${t.id}')"><b>${t.name}</b><span>${t.min} 块起 · ${t.note}</span></button>`).join('')}</div></div>
      <div class="setup-summary" id="setup-storage-summary"></div>
      <label class="setup-confirm"><input type="checkbox" id="setup-pool-confirm" onchange="setupStorageConfirm(this.checked)"><span>格式化所选磁盘，原有数据不可恢复</span></label>
      <div id="setup-storage-error" class="setup-error hidden" role="alert"></div>
      <div class="setup-actions"><button type="button" class="btn" onclick="skipStorageSetup()">稍后配置</button><button type="button" class="btn primary" id="setup-storage-submit" onclick="doStorageSetup()">创建存储池</button></div>
    </div>
  </div>`;
  updateStorageSetupUI();
}
function updateStorageSetupUI() {
  const st=SETUP_STORAGE; if(!st || !st.overview) return;
  const nameInput=$('#setup-pool-name'); const name=(nameInput ? nameInput.value : st.name).trim(); st.name=name;
  const nameOk=/^[a-z][a-z0-9_-]{0,31}$/.test(name);
  document.querySelectorAll('#setup-storage-panel [data-device]').forEach(el => { const on=st.devices.includes(el.dataset.device); el.classList.toggle('selected',on); el.setAttribute('aria-pressed', on?'true':'false'); });
  document.querySelectorAll('#setup-storage-panel [data-topology]').forEach(el => { const t=setupTopology(el.dataset.topology); el.classList.toggle('active', el.dataset.topology===st.topology); el.classList.toggle('insufficient', st.devices.length < t.min); });
  const t=setupTopology(st.topology); const enough=st.devices.length >= t.min && st.devices.length > 0 && (st.topology !== 'single' || st.devices.length === 1);
  const preview=$('#setup-pool-preview'); if(preview) preview.textContent = nameOk ? name : '';
  const summary=$('#setup-storage-summary'); if(summary) summary.innerHTML = `<div><span>存储池</span><b>${esc(name || '—')}</b></div><div><span>冗余方式</span><b>${t.name}</b></div><div><span>所选磁盘</span><b>${st.devices.length} 块</b></div><div><span>主数据集</span><b>${esc(nameOk ? '/mnt/'+name+'/main' : '—')}</b></div>`;
  let msg='';
  if(st.error) msg=st.error;
  else if(name && !nameOk) msg='池名需以小写字母开头，仅含小写字母、数字、_、-';
  else if(st.devices.length && !enough) msg=`${t.name} 至少需要 ${t.min} 块磁盘`;
  const errBox=$('#setup-storage-error'); if(errBox) { errBox.textContent=msg; errBox.classList.toggle('hidden', !msg); }
  const btn=$('#setup-storage-submit'); if(btn) { btn.disabled = !(nameOk && enough && st.confirmed && !st.creating); btn.textContent = st.creating ? '正在创建…' : '创建存储池'; }
}
window.setupStoragePickDevice = device => {
  const st=SETUP_STORAGE; if(!st || st.creating) return; st.error='';
  if(st.topology==='single') st.devices = st.devices.includes(device) ? [] : [device];
  else if(st.devices.includes(device)) st.devices = st.devices.filter(x => x !== device); else st.devices = [...st.devices, device];
  updateStorageSetupUI();
};
window.setupStorageTopology = id => {
  const st=SETUP_STORAGE; if(!st || st.creating) return; st.topology=setupTopology(id).id; if(st.topology==='single' && st.devices.length>1) st.devices=st.devices.slice(0,1); st.error=''; updateStorageSetupUI();
};
window.setupStorageName = value => { if(SETUP_STORAGE) { SETUP_STORAGE.name=value; SETUP_STORAGE.error=''; updateStorageSetupUI(); } };
window.setupStorageConfirm = checked => { if(SETUP_STORAGE) { SETUP_STORAGE.confirmed=!!checked; SETUP_STORAGE.error=''; updateStorageSetupUI(); } };
window.doStorageSetup = async () => {
  const st=SETUP_STORAGE; if(!st || st.creating) return;
  const name=(document.querySelector('#setup-pool-name')?.value || '').trim(); st.name=name;
  st.creating=true; st.error=''; updateStorageSetupUI();
  try {
    const r = await api('/storage/pools',{method:'POST',body:{name,topology:st.topology,devices:st.devices,confirmed:true}});
    st.done = {...r, _topology:st.topology, _deviceCount:st.devices.length};
    window._LINAS_SETUP = {...(window._LINAS_SETUP||{}), storage_ready:true};
    renderStorageDone(st.done);
  } catch(e) { st.creating=false; st.error=e.message || '创建存储池失败'; updateStorageSetupUI(); showErr(e); }
};
function renderStorageDone(r) {
  const panel=$('#setup-storage-panel'); if(!panel) return;
  const t=setupTopology(r._topology || SETUP_STORAGE?.topology || 'single'); const count=r._deviceCount || SETUP_STORAGE?.devices?.length || 0;
  panel.innerHTML = `<div class="setup-done"><span class="setup-done-icon">${setupSvg('i-check-circle')}</span><h2>存储池已就绪</h2><p>${esc(r.name)} · ${esc(t.name)} · ${count} 块磁盘</p><div class="setup-done-grid"><div><span>存储池</span><b>${esc(r.name)}</b></div><div><span>主数据集</span><b>${esc(r.dataset_id || 'main')}</b></div><div><span>挂载路径</span><b>${esc(r.mount_path || ('/mnt/'+r.name+'/main'))}</b></div><div><span>状态</span><b>${esc(r.status || 'online')}</b></div></div><div class="setup-actions"><button class="btn primary" onclick="finishStorageSetup()">进入 LINAS</button></div></div>`;
}
window.finishStorageSetup = () => { sessionStorage.removeItem('linas.storage.skip'); window._LINAS_SETUP = {...(window._LINAS_SETUP||{}), storage_ready:true}; renderShell(); };
function storageSetupSkipped() {
  if(window._LINAS_PREFS && window._LINAS_PREFS.storage_setup_skipped === true) return true;
  try { return sessionStorage.getItem('linas.storage.skip') === '1'; } catch(_) { return false; }
}
window.skipStorageSetup = async () => {
  const cur = window._LINAS_PREFS || {};
  const body = {
    locale: cur.locale === 'en-US' ? 'en-US' : 'zh-CN',
    timezone: cur.timezone ?? null,
    theme: ['light','dark','system'].includes(cur.theme) ? cur.theme : 'system',
    reduce_motion: !!cur.reduce_motion,
    page_size: [20,50,100].includes(cur.page_size) ? cur.page_size : 50,
    storage_setup_skipped: true,
  };
  try {
    const r = await api('/account/preferences', {method:'PUT', body});
    window._LINAS_PREFS = r.preferences || body;
    try { sessionStorage.setItem('linas.storage.skip','1'); } catch(_) {}
    toast('已跳过存储池配置，后续可在“存储管理”中创建','ok');
  } catch(e) { showErr(e); return; }
  window._LINAS_SETUP = {...(window._LINAS_SETUP||{}), storage_ready:true};
  renderShell();
};
function authOnboardStrip(active) {
  if(!window._LINAS_SETUP || window._LINAS_SETUP.storage_ready !== false || storageSetupSkipped()) return '';
  const items=[['owner','所有者账户'],['verify','登录'],['storage','存储池']]; const cur=Math.max(0, items.findIndex(x => x[0]===active));
  return `<div class="auth-step-strip">${items.map(([id,label],i) => `<span class="${i<cur?'done':i===cur?'active':''}"><i>${i<cur?'<svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#i-check"></use></svg>':`0${i+1}`}</i>${label}</span>`).join('<b></b>')}</div>`;
}
function showLogin() {
  document.body.classList.remove('app-mode', 'app-standalone');
  authShell(`${authOnboardStrip('verify')}<div class="brand"><div class="brand-mark" aria-hidden="true"><svg viewBox="0 0 32 32" fill="none"><path d="M6 8.5 16 3l10 5.5v15L16 29 6 23.5z" stroke="currentColor" stroke-width="1.8"/><path d="M11 12.5h10M11 17h10M11 21.5h6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><circle cx="23" cy="21.5" r="1.5" fill="currentColor"/></svg></div><div><b>LINAS</b><div class="sub">${APP_LABEL ? `LINAS ${APP_LABEL} · 独立应用` : '私有云桌面'}</div></div></div>
    <h1>登录</h1><p class="sub">${APP_LABEL ? `登录后进入 LINAS ${APP_LABEL}。` : '访问这台 LINAS 设备。'}</p>
    <label for="l-user">用户名</label><input id="l-user" autocomplete="username" autofocus onkeydown="if(event.key==='Enter')document.getElementById('l-pass').focus()">
    <label for="l-pass">密码</label><div class="login-password-wrap"><input id="l-pass" type="password" autocomplete="current-password" onkeydown="if(event.key==='Enter')doLogin()"><button class="login-eye" type="button" aria-label="显示密码" aria-pressed="false" onclick="toggleLoginPassword()"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#i-eye"></use></svg></button></div>
    <div class="login-remember"><label><input id="l-remember" type="checkbox" style="width:auto;height:auto">记住此设备</label></div>
    <div class="form-actions"><button class="btn primary" style="width:100%;justify-content:center" onclick="doLogin()">登录</button></div>
    <div id="l-sso" class="login-sso"></div>
    <div id="mfa-box" class="hidden"><label for="l-code">验证码</label><input id="l-code" autocomplete="one-time-code" inputmode="numeric" placeholder="6 位动态验证码或恢复码" onkeydown="if(event.key==='Enter')doMfaLogin()"><div class="form-actions"><button class="btn primary" style="width:100%;justify-content:center" onclick="doMfaLogin()">验证并进入</button><button class="btn ghost" id="mfa-passkey-btn" style="display:none;width:100%;justify-content:center" onclick="doPasskeyLogin()">使用通行密钥验证</button><button class="btn ghost" onclick="showLogin()">返回</button></div></div>
`);
  loadSsoLogin();
}
window.loadSsoLogin=async()=>{ try{ const r=await api('/auth/sso/providers',{noAuthRedirect:true}); const items=r.items||[]; const el=$('#l-sso'); if(!el) return; el.innerHTML=items.length?`<div class="login-sep"><span>或使用企业身份登录</span></div>`+items.map(x=>`<a class="btn sso-btn" href="/api/v1/auth/sso/${encodeURIComponent(x.id)}/start"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#i-log-in"></use></svg>使用 ${esc(x.name)} 登录</a>`).join(''):''; }catch(_){ const el=$('#l-sso'); if(el) el.innerHTML=''; } };
window.toggleLoginPassword = () => { const i=$('#l-pass'); if(!i) return; const show=i.type==='password'; i.type=show?'text':'password'; const b=i.parentElement?.querySelector('.login-eye'); b?.setAttribute('aria-pressed',String(show)); b?.setAttribute('aria-label',show?'隐藏密码':'显示密码'); i.focus(); };
window.showLogin = showLogin;
window.doLogin = async () => {
  const b=$('#l-user').value.trim(), p=$('#l-pass').value, btn=$('.auth-card .form-actions .btn.primary');
  if(btn){ btn.disabled=true; btn.textContent='正在验证…'; }
  try { const r=await api('/auth/login',{method:'POST',noAuthRedirect:true,body:{username:b,password:p,client_type:DESKTOP||(APP_MODE&&location.pathname.endsWith('/desktop'))?'desktop':'web',device_name:DESKTOP?'LINAS Web Desktop':(APP_LABEL?`LINAS ${APP_LABEL}`:'Web'),remember_device:checked('l-remember')}});
    if(btn){ btn.disabled=false; btn.textContent='登录'; }
    if(r.status==='mfa_required'){ $('#mfa-box').classList.remove('hidden'); const pb=$('#mfa-passkey-btn'); if(pb) pb.style.display=(window.PublicKeyCredential && navigator.credentials)?'inline-flex':'none'; toast('需要动态验证码'); return; }
    if(r.mfa_enrollment_required){ await enterApp(); } else { toast('登录成功','ok'); await enterApp(); }
  } catch(e){ if(btn){ btn.disabled=false; btn.textContent='登录'; } showErr(e); }
};
window.doMfaLogin = async () => {
  const code=$('#l-code').value.trim(); if(!code) return toast('验证码不能为空','err');
  try { await api('/auth/mfa/verify',{method:'POST',body:{code}}); toast('登录成功','ok'); await enterApp(); }
  catch(e){ if(e.status===400||e.status===401){ try{ await api('/auth/mfa/recovery',{method:'POST',body:{code}}); toast('恢复码登录成功','ok'); return enterApp(); }catch(_){ } } showErr(e); }
};
function renderEnrollMfa() {
  authShell(`<h1>双因素认证</h1><p class="sub">当前账户安全策略要求先绑定身份验证器（如 Microsoft Authenticator、Google Authenticator 或支持 TOTP 的应用）才能继续。默认安装不会开启此要求，此页面仅在管理员主动开启强制策略时出现。</p><div id="enroll-box"><button class="btn primary" onclick="startTotp()">生成验证器密钥</button></div><div class="form-actions" style="margin-top:10px"><button class="btn" onclick="enterApp()">重新检查策略</button><button class="btn" onclick="logout()">退出登录</button></div>`);
}
window.startTotp = async () => {
  try { const r=await api('/auth/mfa/totp/setup',{method:'POST'}); $('#enroll-box').innerHTML=`<div class="card"><div class="sub">验证器密钥（在身份验证器 App 中选择“手动输入”并填入）</div><div class="code" style="margin:6px 0;display:block;word-break:break-all;font-size:18px;letter-spacing:1px">${esc(r.secret.replace(/(.{4})/g,'$1 ').trim())}</div><details><summary class="sub" style="cursor:pointer">查看配置链接（otpauth://）</summary><div class="code" style="display:block;word-break:break-all;margin:6px 0 10px">${esc(r.otpauth_uri)}</div></details><label>身份验证器显示的 6 位验证码</label><input id="enroll-code" inputmode="numeric" autocomplete="one-time-code" placeholder="例如 123456"><div class="form-actions"><button class="btn primary" onclick="enableTotp()">验证并开启双因素认证</button></div></div>`; }
  catch(e){ showErr(e); }
};
window.enableTotp = async () => { const btn=$('#enroll-box button.primary'); if(btn){ btn.disabled=true; btn.textContent='正在启用…'; } try { const r=await api('/auth/mfa/totp/enable',{method:'POST',body:{code:field('enroll-code')}}); modal('双因素认证已开启', `<p class="sub">10 个一次性恢复码仅显示这一次，请立即离线保存（例如存入密码管理器）。</p><pre class="log">${esc((r.recovery_codes||[]).join('\n'))}</pre><button class="btn primary" onclick="closeModal();enterApp()">我已保存恢复码，继续进入 LINAS</button>`); } catch(e){ showErr(e); if(btn){ btn.disabled=false; btn.textContent='验证并开启双因素认证'; } } };
window.enterApp = enterApp;
function renderChangePassword(must) {
  authShell(`<h1>${must?'设置新密码':'修改密码'}</h1><p class="sub">${must?'临时密码已失效，需设置新密码。':'当前密码与新密码。'}</p>
    <label>当前密码</label><input id="cp-cur" type="password"><label>新密码</label><input id="cp-new" type="password"><label>确认新密码</label><input id="cp-new2" type="password">
    <div class="form-actions"><button class="btn primary" onclick="doChangePassword()">保存</button><button class="btn ghost" onclick="logout()">退出登录</button></div>`);
}
window.doChangePassword = async () => { if($('#cp-new').value!==$('#cp-new2').value) return toast('两次新密码不一致','err'); try { await api('/account/password',{method:'POST',body:{current_password:$('#cp-cur').value,new_password:$('#cp-new').value}}); toast('密码已修改 · 需重新登录','ok'); showLogin(); }catch(e){showErr(e)} };
window.logout = async () => { closeEventStream(); try{ await api('/auth/logout',{method:'POST',noAuthRedirect:true}); }catch(_){} ME=null; window._LINAS_PREFS = null; try { sessionStorage.removeItem('linas.storage.skip'); } catch(_) {} showLogin(); };

let _maintBannerTimer = null, _maintBannerBusy = false;
window.maintBannerTick = async () => {
  if (_maintBannerBusy || !ME) return;
  _maintBannerBusy = true;
  try {
    const r = await api('/system/maintenance/active', { noAuthRedirect: true });
    const el = $('#maint-banner'); if (!el) return;
    const w = r.active;
    if (w) {
      el.innerHTML = '<svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#i-bell"></use></svg><span>维护中：至 ' + esc(fmtDate(w.end_at)) + '，通知已静音</span>';
      el.classList.remove('hidden');
    } else el.classList.add('hidden');
  } catch (_) { const el = $('#maint-banner'); if (el) el.classList.add('hidden'); }
  finally { _maintBannerBusy = false; if (!_maintBannerTimer) _maintBannerTimer = setInterval(() => { if (typeof maintBannerTick === 'function') maintBannerTick(); }, 30000); }
};
function renderShell() {
  if (APP_MODE) {
    const embedded = window.parent !== window;
    if (embedded) document.documentElement.classList.add('app-embed');
    else document.body.classList.add('app-standalone');
    document.body.classList.add('app-mode');
    if (APP_LABEL) document.title = `LINAS ${APP_LABEL}`;
    $('#app').innerHTML = '<main class="main windowed-main"><div id="page"><div class="empty">加载中…</div></div></main>';
    return go(APP_MODE);
  }
  if (DESKTOP) { renderDesktopShell(); if (typeof maintBannerTick === 'function') maintBannerTick(); return; }
  const role = ME.effective_role?.label || ME.effective_role || '';
  $('#app').innerHTML = `<div class="shell"><aside class="side">
    <div class="brand"><div class="brand-mark" aria-hidden="true"><svg viewBox="0 0 32 32" fill="none"><path d="M6 8.5 16 3l10 5.5v15L16 29 6 23.5z" stroke="currentColor" stroke-width="1.8"/><path d="M11 12.5h10M11 17h10M11 21.5h6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><circle cx="23" cy="21.5" r="1.5" fill="currentColor"/></svg></div><div><b>LINAS</b><div class="sub">NAS 管理台</div></div><button class="btn sm mobile-close" style="margin-left:auto" onclick="toggleMobileNav(false)">完成</button></div>
    <nav id="nav" aria-label="管理台导航">${renderConsoleNav()}</nav>
    <div class="side-foot"><button class="account-link" onclick="go('account')"><span class="account-dot">${esc((ME.user?.display_name||ME.user?.username||'?').slice(0,1).toUpperCase())}</span><span>${esc(ME.user?.display_name||ME.user?.username||'')}<small>${esc(role)} · 个人账户</small></span></button><div style="margin-top:8px"><button class="btn sm" onclick="logout()">退出登录</button></div></div>
  </aside><div class="nav-backdrop" id="nav-backdrop" onclick="toggleMobileNav(false)"></div><nav class="mobile-tabs" aria-label="移动端导航">${[['dashboard','i-home','概览'],['files','i-folder','文件'],['storage','i-hard-drive','存储'],['apps','i-container','应用'],['__more','i-menu','更多']].map(([k,ico,l])=>`<button class="mobile-tab${k==='__more'?'':''}" data-k="${k}" ${k==='__more'?'aria-expanded="false" aria-controls="nav"':''} onclick="${k==='__more'?'toggleMobileNav(true)':`go('${k}')`}"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#${ico}"></use></svg><span>${l}</span></button>`).join('')}</nav><main class="main"><div class="maint-banner hidden" id="maint-banner" role="status" aria-live="polite"></div><div class="topbar"><h2 id="page-title">仪表盘</h2><div class="actions"><button class="user-chip" onclick="go('account')" title="打开个人账户">${esc(ME.user?.display_name||ME.user?.username||'')}</button><button class="btn sm" data-global-refresh onclick="reload()">刷新</button><button class="btn sm" onclick="renderChangePassword(false)">修改密码</button></div></div><div id="page"></div></main></div>`;
  if(matchMedia('(max-width:860px)').matches) $('.side')?.setAttribute('aria-hidden','true');
  const k = ((location.hash||'').replace(/^#\/?/,'').split('/')[0]) || 'dashboard';
  go(k==='media' ? 'videos' : (isNavRoute(k) ? k : 'dashboard'));
}
let _linasNavPrev = null;
window.toggleMobileNav = (open=false) => {
  const side=$('.side'), backdrop=$('#nav-backdrop'), more=$('.mobile-tab[data-k="__more"]');
  if(!side) return;
  const next=!!open, wasOpen=side.classList.contains('open');
  if(next===wasOpen) return;
  if(next) _linasNavPrev=document.activeElement;
  side.classList.toggle('open', next); backdrop?.classList.toggle('open', next);
  more?.setAttribute('aria-expanded', String(next));
  if(matchMedia('(max-width:860px)').matches) side.setAttribute('aria-hidden', String(!next));
  document.body.style.overflow = next ? 'hidden' : '';
  if(next) setTimeout(()=>focusableIn(side)[0]?.focus(), 0);
  else {
    const prev=_linasNavPrev; _linasNavPrev=null;
    if(prev && document.contains(prev)) { try{ prev.focus(); }catch(_){} }
  }
};
document.addEventListener('keydown', e => {
  const side=$('.side.open'); if(!side) return;
  if(e.key==='Escape'){ e.preventDefault(); window.toggleMobileNav(false); }
  else if(e.key==='Tab') trapTab(e, side);
});
window.addEventListener('resize', () => {
  const side=$('.side'); if(!side) return;
  if(!matchMedia('(max-width:860px)').matches) { side.removeAttribute('aria-hidden'); if(side.classList.contains('open')) window.toggleMobileNav(false); }
  else if(!side.classList.contains('open')) side.setAttribute('aria-hidden','true');
});
window.go = (k) => {
  if(!ME) return;
  toggleMobileNav(false);
  CURRENT = k; REFRESH = null; location.hash = '#/'+k;
  $$('.nav-item').forEach(b=>b.classList.toggle('active', b.dataset.k===k));
  ensureNavVisible(k);
  const mTabs = $$('.mobile-tab').filter(b=>b.dataset.k!=='__more');
  const navMatch = b => b.dataset.k===k || (b.dataset.k==='storage' && ['storage','datasets','disks'].includes(k));
  mTabs.forEach(b=>b.classList.toggle('active', navMatch(b)));
  $('.mobile-tab[data-k="__more"]')?.classList.toggle('active', !mTabs.some(navMatch));
  const label = navLabel(k) || k; const titleEl=$('#page-title'); if(titleEl) titleEl.textContent = label; const dTitle=$('#desktop-win-title'); if(dTitle) dTitle.textContent=label; const dw=$('#desktop-window'); if(dw && k!=='__launcher'){ dw.classList.remove('hidden'); }
  if(APP_MODE && window.parent!==window) window.parent.postMessage({type:'linas-app-route', app:APP_MODE, view:k}, location.origin);
  $('#page').innerHTML = '<div class="empty">加载中…</div>';
  const fn = VIEWS[k]; if(fn) fn().catch(e=>{ $('#page').innerHTML=`<div class="card"><div class="empty">加载失败：${esc(e.message)}</div></div>`; if(e.status===401) showLogin(); });
};
/* 浏览器前进/后退：hash 变化时同步切换控制台页面（go() 自己写 hash 时值为相同，不会重复触发） */
window.addEventListener('hashchange', () => {
  if (DESKTOP || !ME || typeof CURRENT === 'undefined' || !CURRENT) return;
  const k = ((location.hash||'').replace(/^#\/?/,'').split('/')[0]) || 'dashboard';
  if (k === CURRENT || !isNavRoute(k) || !VIEWS[k]) return;
  window.go(k);
});
function header(title, actions='') { const acct = APP_MODE && APP_LABEL ? `${['photos','music'].includes(APP_MODE)?`<button class="btn sm" onclick="showAppLibraries()">媒体库</button>`:''}<span class="app-account-name" title="应用独立账户">${esc(ME?.user?.display_name||ME?.user?.username||'')}</span>${(ME?.capabilities||[]).includes('app.users.manage')?`<button class="btn sm" onclick="showAppAccounts()">应用账户</button>`:''}<button class="btn sm" onclick="logout()">退出</button>` : ''; return `<div class="topbar"><h2>${esc(title)}</h2><div class="actions">${acct}${actions}</div></div>`; }
function table(cols, rows, empty='暂无数据') {
  if(!rows.length) return `<div class="empty">${esc(empty)}</div>`;
  return `<div class="table-wrap"><table><thead><tr>${cols.map(c=>`<th>${esc(c)}</th>`).join('')}</tr></thead><tbody>${rows.map(r=>`<tr>${r.map(c=>`<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
}
function setView(html, refresh) {
  const page=$('#page'); page.innerHTML=html;
  const pageBar=page.querySelector(':scope > .topbar');
  const shellBar=document.querySelector('.main > .topbar');
  if(pageBar && shellBar && pageBar!==shellBar){
    const shellActions=shellBar.querySelector('.actions');
    const pageActions=pageBar.querySelector('.actions');
    shellActions?.querySelectorAll('.page-action').forEach(el=>el.remove());
    let pageHasRefresh = false;
    if(shellActions && pageActions){
      const frag=document.createDocumentFragment();
      [...pageActions.children].forEach(el=>{ if(/刷新/.test(el.textContent||'')) pageHasRefresh = true; el.classList.add('page-action'); frag.appendChild(el); });
      shellActions.insertBefore(frag, shellActions.firstChild);
    }
    /* 页面自带“刷新”时隐藏全局刷新，避免同一排出现两个刷新按钮 */
    shellActions?.querySelector('[data-global-refresh]')?.classList.toggle('hidden', pageHasRefresh);
    pageBar.remove();
  }
  REFRESH=refresh; if(refresh) refresh();
}

const VIEWS = {};

VIEWS.dashboard = async () => {
  setView(`<div class="grid g4" id="dash-stats"></div><div class="grid g2" style="margin-top:14px"><div class="card"><h3>资源趋势（近 1 小时）</h3><canvas id="chart" class="chart" width="640" height="170"></canvas><div class="sub" style="margin-top:6px">CPU / 内存 / 磁盘使用率</div></div><div class="card"><h3>系统服务</h3><div id="svc-list"></div></div></div><div class="grid g2" style="margin-top:14px"><div class="card"><h3>当前告警</h3><div id="dash-alerts"></div></div><div class="card"><h3>最近审计</h3><div id="dash-audit"></div></div></div>`, loadDashboard);
};
async function loadDashboard() {
  const [d, m] = await Promise.all([api('/dashboard/overview'), api('/monitor/metrics?range=1h')]);
  const met=d.metrics, c=d.counts;
  $('#dash-stats').innerHTML = [
    ['CPU 使用率', (met.cpu_pct||0).toFixed(1)+'%', `负载 ${met.load?.[0]?.toFixed(2)||0}`],
    ['内存使用', fmtBytes(met.mem_used), `共 ${fmtBytes(met.mem_total)} · ${met.mem_total?((met.mem_used/met.mem_total)*100).toFixed(1):0}%`],
    ['系统盘', fmtBytes(met.disk_used), `共 ${fmtBytes(met.disk_total)}`],
    ['运行时间', fmtUptime(met.uptime_secs), `内核 ${d.kernel||'-'}`],
    ['数据集', c.datasets, '存储数据集'], ['共享服务', c.shares_enabled, '已启用共享'], ['容器应用', c.apps, 'Docker 应用'], ['活动告警', c.alerts_active, '需处理', c.alerts_active?'danger':''],
  ].map(([l,v,h,cls])=>`<div class="card stat"><div class="label">${l}</div><div class="value">${esc(v)}</div><div class="hint">${esc(h)}</div><div class="bar ${cls||''}"><i style="width:${cls?'80':'100'}%"></i></div></div>`).join('');
  $('#svc-list').innerHTML = d.services.map(s=>`<div class="list-item"><div class="name">${esc(s.name)}</div>${stateTag(s.state)}</div>`).join('');
  const alerts = await api('/alerts?state=active');
  $('#dash-alerts').innerHTML = alerts.items?.length ? alerts.items.slice(0,6).map(a=>`<div class="list-item"><div class="name">${esc(a.summary)}</div>${stateTag(a.severity)}</div>`).join('') : '<div class="empty">当前无活动告警</div>';
  $('#dash-audit').innerHTML = (d.recent_audit||[]).map(a=>`<div class="list-item"><div class="name"><span class="code">${esc(a.action)}</span></div><div class="meta">${esc(a.outcome)} · ${fmtDate(a.ts)}</div></div>`).join('') || '<div class="empty">暂无记录</div>';
  drawChart($('#chart'), m.series||[]);
}
function cssToken(name){ return getComputedStyle(document.documentElement).getPropertyValue(name).trim(); }
function drawChart(cv, series) {
  if(!cv) return; const ctx=cv.getContext('2d'), W=cv.width, H=cv.height; ctx.clearRect(0,0,W,H);
  const grid=cssToken('--chart-grid'), axis=cssToken('--chart-axis');
  ctx.strokeStyle=grid; ctx.lineWidth=1; for(let i=0;i<=4;i++){const y=10+i*(H-20)/4; ctx.beginPath();ctx.moveTo(35,y);ctx.lineTo(W-8,y);ctx.stroke();}
  ctx.fillStyle=axis; ctx.font='10px sans-serif'; for(let i=0;i<=4;i++) ctx.fillText((100-i*25)+'%', 5, 14+i*(H-20)/4);
  if(!series.length){ ctx.fillStyle=axis; ctx.fillText('正在采集样本', W/2-70, H/2); return; }
  const draw=(key,color)=>{ ctx.strokeStyle=cssToken(color); ctx.lineWidth=2; ctx.beginPath(); series.forEach((p,i)=>{ const x=35+i*(W-43)/Math.max(1,series.length-1), y=H-10-(Number(p[key])||0)/100*(H-20); i?ctx.lineTo(x,y):ctx.moveTo(x,y); }); ctx.stroke(); };
  draw('cpu_pct','--chart-cpu'); draw('mem_pct','--chart-mem'); draw('disk_pct','--chart-disk');
}
window.drawChart=drawChart;

VIEWS.alerts = async () => { setView(header('告警中心','<button class="btn sm" onclick="geOpen(\'monitor\')">高级监控与告警治理</button><button class="btn sm" onclick="loadAlerts()">刷新</button>')+'<div id="alerts-page"></div>', loadAlerts); };
async function loadAlerts() {
  const r=await api('/alerts'); $('#alerts-page').innerHTML = table(['级别','状态','摘要','资源','次数','最近发生','操作'], (r.items||[]).map(a=>[
    stateTag(a.severity), stateTag(a.state), esc(a.summary), `<span class="code">${esc(a.resource_type)}/${esc(a.resource_id)}</span>`, a.occurrence_count, fmtDate(a.last_seen_at),
    `<div class="row-actions">${a.state==='active'?`<button class="btn sm" onclick="alertAck(${js(a.id)})">确认</button>`:''}${a.state!=='resolved'?`<button class="btn sm" onclick="alertResolve(${js(a.id)})">解决</button>`:''}</div>`
  ]), '当前没有告警，系统运行正常');
}
window.loadAlerts=loadAlerts;
window.alertAck=async id=>{try{await api('/alerts/'+id+'/ack',{method:'POST'});toast('已确认','ok');loadAlerts()}catch(e){showErr(e)}};
window.alertResolve=async id=>{try{await api('/alerts/'+id+'/resolve',{method:'POST'});toast('已标记解决','ok');loadAlerts()}catch(e){showErr(e)}};

// ---------- Files ----------
let FILE = {datasets:[], ds:'', path:'', view:'browse', trash:[], links:[], search:null};
VIEWS.files = async () => {
  setView(header('文件管理','')+`<div class="card"><div class="toolbar"><select id="ds-select" onchange="onDatasetChange()"></select><button class="btn sm" onclick="showNewFolder()">新建文件夹</button><button class="btn sm" onclick="showUpload()">上传文件</button><button class="btn sm" onclick="showNewLink()">创建分享链接</button><button class="btn sm" onclick="showNewFileRequest()">收集文件</button><button class="btn sm" onclick="downloadCurrentDir()">打包下载</button><button class="btn sm" onclick="showCopyPath()">复制到…</button><button class="btn sm" onclick="showExtractArchive()">解压</button><button class="btn sm" onclick="showPathStat()">路径属性</button><button class="btn sm" onclick="showStorageUsage()">容量统计</button></div><div id="file-main"></div></div>`, loadFiles);
};
async function loadFiles() {
  const r=await api('/files/datasets'); FILE.datasets=r.items||[];
  const sel=$('#ds-select'); if(!FILE.ds || !FILE.datasets.some(d=>d.id===FILE.ds)) FILE.ds=FILE.datasets[0]?.id||'';
  sel.innerHTML=FILE.datasets.map(d=>`<option value="${esc(d.id)}" ${d.id===FILE.ds?'selected':''}>${esc(d.name)} ${d.readonly?'（只读）':''}</option>`).join('') || '<option value="">暂无数据集</option>';
  if(!FILE.datasets.length){ $('#file-main').innerHTML='<div class="empty">尚未创建存储数据集。</div>'; return; }
  renderFileArea();
}
window.onDatasetChange=()=>{ FILE.ds=$('#ds-select').value; FILE.path=''; FILE.search=null; renderFileArea(); };
let FILE_RENDER_SEQ = 0;
async function renderFileArea() {
  const seq = ++FILE_RENDER_SEQ;
  const main=$('#file-main'); if(!main) return; main.innerHTML='<div class="empty">加载中…</div>';
  if(FILE.view==='trash') {
    try { const r=await api(`/files/trash?dataset_id=${encodeURIComponent(FILE.ds)}`); if(seq!==FILE_RENDER_SEQ) return; FILE.trash=r.items||[];
      main.innerHTML = `<div class="toolbar"><div class="crumb"><button onclick="FILE.view='browse';renderFileArea()"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#i-arrow-left"></use></svg>返回文件</button><span>回收站</span></div><button class="btn sm danger" style="margin-left:auto" onclick="purgeTrash('*')">清空回收站</button></div>`+table(['原路径','删除时间','大小','操作'], FILE.trash.map(t=>[esc(t.original_path),fmtDate(t.deleted_at),fmtBytes(t.size),`<div class="row-actions"><button class="btn sm" onclick="restoreTrash(${js(t.id)})">恢复</button><button class="btn sm danger" onclick="purgeTrash(${js(t.id)})">彻底删除</button></div>`]), '回收站为空');
    } catch(e){ if(seq===FILE_RENDER_SEQ) main.innerHTML=`<div class="empty">${esc(e.message)}</div>`; } return;
  }
  if(FILE.view==='requests') { try { const r=await api('/file-requests'); if(seq!==FILE_RENDER_SEQ) return; FILE.requests=r.items||[];
      main.innerHTML=`<div class="toolbar"><div class="crumb"><button onclick="FILE.view='browse';renderFileArea()"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#i-arrow-left"></use></svg>返回文件</button><span>文件请求</span></div><button class="btn sm" onclick="showNewFileRequest()">新建文件请求</button></div>`+table(['标题','公开链接','收件目录','已收','额度','有效期','状态','操作'], FILE.requests.map(q=>[esc(q.title),`<a href="/r/${esc(q.slug)}" target="_blank">/r/${esc(q.slug)}</a>`,esc(q.subpath),`${q.received_files}/${q.max_files} · ${fmtBytes(q.received_bytes)}`,fmtBytes(q.max_total_bytes),fmtDate(q.expires_at),q.state==='active'?tag('收集中','ok'):tag(q.state==='revoked'?'已撤销':q.state==='expired'?'已过期':'已满','warn'),`<div class="row-actions"><button class="btn sm" onclick="copyFileRequestUrl(${js(q.slug)})">复制</button>${q.state==='active'?`<button class="btn sm danger" onclick="revokeFileRequest(${js(q.id)})">撤销</button>`:''}</div>`]), '还没有文件请求');
    } catch(e){ if(seq===FILE_RENDER_SEQ) main.innerHTML=`<div class="empty">${esc(e.message)}</div>`; } return;
  }
  if(FILE.view==='links') { try { const r=await api('/shares/links'); if(seq!==FILE_RENDER_SEQ) return; FILE.links=r.items||[];
      main.innerHTML=`<div class="toolbar"><div class="crumb"><button onclick="FILE.view='browse';renderFileArea()"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#i-arrow-left"></use></svg>返回文件</button><span>分享链接</span></div><button class="btn sm" onclick="showNewLink()">创建链接</button></div>`+table(['名称','链接','类型','过期','次数','状态','操作'], FILE.links.map(l=>[esc(l.subpath||'根目录'),`<a href="/s/${esc(l.token)}" target="_blank">/s/${esc(l.token)}</a>`,l.allow_upload?'上传+下载':'仅下载',fmtDate(l.expires_at),`${l.download_count||0}/${l.max_downloads||'∞'}`, (l.expires_at && new Date(l.expires_at)<new Date())?tag('可能已过期','warn'):tag('有效','ok'),`<button class="btn sm danger" onclick="deleteLink(${js(l.id)})">删除</button>`]), '暂无分享链接');
    } catch(e){ if(seq===FILE_RENDER_SEQ) main.innerHTML=`<div class="empty">${esc(e.message)}</div>`; } return;
  }
  try {
    const q=FILE.search!==null ? `/files/search?dataset_id=${encodeURIComponent(FILE.ds)}&q=${encodeURIComponent(FILE.search)}` : `/files?dataset_id=${encodeURIComponent(FILE.ds)}&path=${encodeURIComponent(FILE.path)}`;
    const r=await api(q);
    if(seq!==FILE_RENDER_SEQ) return;
    const crumbs = FILE.path ? FILE.path.split('/') : [];
    let crumbHtml = `<button onclick="FILE.path='';FILE.search=null;renderFileArea()">根目录</button>`+crumbs.map((c,i)=>` / <button onclick="FILE.path=${js(crumbs.slice(0,i+1).join('/'))};FILE.search=null;renderFileArea()">${esc(c)}</button>`).join('');
    const toolbar=`<div class="toolbar"><div class="crumb">${crumbHtml}</div><span style="flex:1"></span><input id="file-search" aria-label="搜索当前数据集文件" placeholder="搜索文件" value="${esc(FILE.search||'')}" style="max-width:180px" onkeydown="if(event.key==='Enter')doSearch()"><button class="btn sm" onclick="doSearch()">搜索</button><button class="btn sm" onclick="FILE.view='trash';renderFileArea()">回收站</button><button class="btn sm" onclick="FILE.view='links';renderFileArea()">分享链接</button><button class="btn sm" onclick="FILE.view='requests';renderFileArea()">文件请求</button></div>`;
    let body;
    if(FILE.search!==null) {
      body = table(['名称','路径','大小','操作'], (r.items||[]).map(f=>[esc(f.name),esc(f.path),f.kind==='directory'?'—':fmtBytes(f.size), f.kind==='directory'?`<button class="btn sm" onclick="FILE.path=${js(f.path)};FILE.search=null;renderFileArea()">打开</button>`:`<a class="btn sm" href="/api/v1/files/content?dataset_id=${encodeURIComponent(FILE.ds)}&path=${encodeURIComponent(f.path)}">下载</a>`]), '未找到匹配文件');
    } else {
      const items=r.items||[]; const dirs=items.filter(x=>x.kind==='directory'); const files=items.filter(x=>x.kind==='file');
      body = items.length ? `<div>${dirs.map(d=>`<div class="list-item"><button type="button" class="name link-btn" onclick="FILE.path=${js(d.path)};renderFileArea()"><svg class="file-ico" aria-hidden="true"><use href="/icons.svg#i-folder"></use></svg><span>${esc(d.name)}</span></button><div class="meta">文件夹 · ${fmtDate(d.modified_at)}</div><div class="row-actions"><button class="btn sm" onclick="renameItem(${js(d.name)})">重命名</button><button class="btn sm danger" onclick="deleteFile(${js(d.name)})">删除</button></div></div>`).join('')}${files.map(f=>`<div class="list-item"><div class="name"><a href="/api/v1/files/content?dataset_id=${encodeURIComponent(FILE.ds)}&path=${encodeURIComponent(f.path)}" target="_blank"><svg class="file-ico" aria-hidden="true"><use href="/icons.svg#i-file"></use></svg>${esc(f.name)}</a></div><div class="meta">${fmtBytes(f.size)} · ${fmtDate(f.modified_at)}</div><div class="row-actions"><button class="btn sm" onclick="renameItem(${js(f.name)})">重命名</button><button class="btn sm danger" onclick="deleteFile(${js(f.name)})">删除</button></div></div>`).join('')}</div>` : '<div class="empty">此目录为空</div>';
    }
    main.innerHTML=toolbar+body;
  } catch(e){ if(seq===FILE_RENDER_SEQ) main.innerHTML=`<div class="card"><div class="empty">${esc(e.message)}</div></div>`; }
}
window.renderFileArea=renderFileArea; window.FILE=FILE;
window.doSearch=()=>{ FILE.search=$('#file-search').value.trim(); if(!FILE.search) $('#file-main').innerHTML=''; renderFileArea(); };
window.showNewFolder=()=>modal('新建文件夹',`<label>名称</label><input id="nf-name"><div class="form-actions"><button class="btn primary" onclick="doMkdir()">创建</button></div>`);
window.doMkdir=async()=>{ const name=field('nf-name'); if(!name) return toast('名称','err'); try{await api('/files/mkdir',{method:'POST',body:{dataset_id:FILE.ds,path:FILE.path,name}});closeModal();toast('已创建','ok');renderFileArea()}catch(e){showErr(e)} };
window.showUpload=()=>{ if(!FILE.ds) return toast('未选择数据集','err'); const inp=$('#upload-file')||(()=>{const i=document.createElement('input');i.type='file';i.id='upload-file';i.className='hidden';i.onchange=doUpload;document.body.appendChild(i);return i})(); inp.value=''; inp.click(); };
window.doUpload=async()=>{ const f=$('#upload-file').files[0]; if(!f) return; const path=FILE.path?FILE.path+'/'+f.name:f.name; toast('正在上传 '+f.name+'…'); try{ const res=await fetch(`/api/v1/files/content?dataset_id=${encodeURIComponent(FILE.ds)}&path=${encodeURIComponent(path)}&overwrite=true`,{method:'PUT',body:f,credentials:'same-origin'}); if(!res.ok){const d=await res.json().catch(()=>({})); throw new Error(errText(d));} toast('上传完成','ok'); renderFileArea(); }catch(e){showErr(e)} };
window.deleteFile=async(name,isDir)=>{ if(!await uiConfirm('确定删除 '+name+'？文件将移入回收站。')) return; const path=FILE.path?FILE.path+'/'+name:name; try{await api('/files/delete',{method:'POST',body:{dataset_id:FILE.ds,path}});toast('已移入回收站','ok');renderFileArea()}catch(e){showErr(e)} };
window.renameItem=(name)=>{ modal('重命名',`<label>新名称</label><input id="rn-name" value="${esc(name)}"><div class="form-actions"><button class="btn primary" onclick="doRename(${js(name)})">保存</button></div>`); };
window.doRename=async(old)=>{ const nn=field('rn-name'); if(!nn) return; const src=FILE.path?FILE.path+'/'+old:old, dst=FILE.path?FILE.path+'/'+nn:nn; try{await api('/files/move',{method:'POST',body:{dataset_id:FILE.ds,from:src,to:dst}});closeModal();toast('已重命名','ok');renderFileArea()}catch(e){showErr(e)} };
window.restoreTrash=async id=>{try{await api('/files/trash/restore',{method:'POST',body:{dataset_id:FILE.ds,trash_id:id}});toast('已恢复','ok');renderFileArea()}catch(e){showErr(e)}};
window.purgeTrash=async id=>{ if(!await uiConfirm(id==='*'?'确定清空回收站？此操作不可恢复。':'确定彻底删除该条目？')) return; try{await api('/files/trash/purge',{method:'POST',body:{dataset_id:FILE.ds,trash_id:id}});toast('已清理','ok');renderFileArea()}catch(e){showErr(e)} };
window.showNewLink=()=>modal('创建分享链接',`<label>数据集</label><select id="sl-ds">${FILE.datasets.map(d=>`<option value="${esc(d.id)}">${esc(d.name)}</option>`).join('')}</select><label>相对路径（留空为根目录）</label><input id="sl-path" placeholder="例如 docs/readme.pdf"><div class="form-row"><div><label>权限</label><select id="sl-upload"><option value="0">仅下载</option><option value="1">允许上传</option></select></div><div><label>下载次数上限（0 不限）</label><input id="sl-max" type="number" min="0" value="0"></div></div><div class="form-row"><div><label>密码（可选）</label><input id="sl-pass" type="password"></div><div><label>过期时间（可选）</label><input id="sl-exp" type="datetime-local"></div></div><div class="form-actions"><button class="btn primary" onclick="doCreateLink()">生成链接</button></div>`);
window.doCreateLink=async()=>{ const body={dataset_id:field('sl-ds'),subpath:field('sl-path'),allow_upload:field('sl-upload')==='1',max_downloads:Number(field('sl-max')||0)||null}; if(field('sl-pass')) body.password=$('#sl-pass').value; if(field('sl-exp')) body.expires_at=new Date($('#sl-exp').value).toISOString(); try{const r=await api('/shares/links',{method:'POST',body}); modal('分享链接已创建',`<p>链接：<a href="/s/${esc(r.token)}" target="_blank">https://${esc(location.host)}/s/${esc(r.token)}</a></p>${r.password?'<p class="sub">已设置访问密码</p>':''}<button class="btn primary" onclick="closeModal()">完成</button>`); FILE.view='links'; renderFileArea(); }catch(e){ if(e.data){/*noop*/} try{/*fallback*/}catch(_){}; if(/token/.test(e.message)){ showErr(e); } else showErr(e); } };
window.deleteLink=async id=>{ if(!await uiConfirm('确定删除该分享链接？')) return; try{await api('/shares/links/'+id,{method:'DELETE'});toast('已删除','ok');renderFileArea()}catch(e){showErr(e)} };
window.downloadCurrentDir=()=>{ if(!FILE.path) return toast('当前不在子目录','err'); location.href=`/api/v1/files/archive?dataset_id=${encodeURIComponent(FILE.ds)}&path=${encodeURIComponent(FILE.path)}`; };

// ---------- Storage UI lives in storage.js; snapshot dialogs stay here ----------
window.showSnapshots=async(id,name)=>{ try{
  const [r, pr, dsList]=await Promise.all([api(`/storage/datasets/${id}/snapshots`),api('/storage/snapshot-policies?dataset_id='+encodeURIComponent(id)),api('/storage/overview').catch(()=>({datasets:[]}))]);
  const fs=r.fs_type||'zfs', supports=r.supports_snapshots!==false;
  const dsObj=(dsList.datasets||[]).find(d=>d.id===id)||{}; const dsLabel=name||dsObj.name||id;
  const pols=(pr.items||[]);
  const pol=pols.map(p=>[esc(p.name_prefix),esc(p.schedule),String(p.keep),p.enabled?'已启用':'已停用',p.last_run_at?fmtDate(p.last_run_at):'从未',`<div class="row-actions"><button class="btn sm" onclick="doRunSnapPolicy(${js(p.id)},${js(id)},${js(dsLabel)})">立即执行</button><button class="btn sm danger" onclick="doDeleteSnapPolicy(${js(p.id)},${js(id)},${js(dsLabel)})">删除</button></div>`]);
  const supNote = !supports ? `<div class="card" style="margin-bottom:10px">${tag('ext4 不支持原生快照','warn')} ext4 没有写时复制快照能力，创建快照、回滚与快照策略均已禁用；请使用备份任务（restic）保护数据，或将数据集迁移到 ZFS / Btrfs 存储池。</div>` : '';
  const snapHead = supports
    ? `<h3 style="margin-top:16px">${fs==='btrfs'?'Btrfs 子卷快照':'ZFS 快照'}</h3><div class="toolbar"><input id="sn-name" placeholder="快照名称"><input id="sn-immutable" type="number" min="0" max="3650" value="0" placeholder="不可变天数(0 不锁)" style="max-width:150px"><button class="btn sm primary" onclick="doCreateSnapshot(${js(id)},${js(dsLabel)})">创建快照</button>${fs==='btrfs'?`<button class="btn sm" onclick="showDatasetDedup(${js(id)},${js(dsLabel)})">Btrfs 去重</button>`:''}</div>`
    : `<h3 style="margin-top:16px">${fs.toUpperCase()} 快照</h3>`;
  const rows=(r.items||[]).map(s=>{
    const avail=s.available===false?` ${tag('底层快照已缺失','warn')}`:'';
    const holdActive = !!s.hold && !s.hold_expired;
    let statusCell='<span class="sub">未设置</span>';
    if (holdActive) statusCell=tag('保护快照（软件保护，非硬件 WORM）：至 '+String(s.hold_until||'').slice(0,10),'warn');
    else if (s.hold && s.hold_expired) statusCell=tag('保护已到期：'+String(s.hold_until||'').slice(0,10)+'（仍保持只读保护，可解除）','warn');
    else if (s.immutable) statusCell=tag('旧版不可变：至 '+String(s.immutable_until||'').slice(0,10),'warn');
    const protectedByHold = !!s.hold;
    const protectedByImmutable = !!s.immutable && !s.hold;
    let acts;
    if (protectedByHold) acts = `<button class="btn sm" onclick="showReleaseSnapshot(${js(id)},${js(dsLabel)},${js(s.id)},${js(s.name)},'hold')">解除保护</button><button class="btn sm danger" ${holdActive?'disabled title="保护期内不可删除，请先解除保护"':`onclick="doDeleteSnapshot(${js(id)},${js(s.id)},${js(dsLabel)},${js(s.name)})"`}>删除</button>`;
    else if (protectedByImmutable) acts = `<button class="btn sm" onclick="showReleaseSnapshot(${js(id)},${js(dsLabel)},${js(s.id)},${js(s.name)},'immutable')">${fs==='btrfs'?'解除不可变标记':'释放 WORM'}</button><button class="btn sm danger" disabled title="需先解除不可变保护">删除</button>`;
    else acts = `<button class="btn sm" onclick="showHoldSnapshot(${js(id)},${js(dsLabel)},${js(s.id)},${js(s.name)},${js(fs)})">设为保护快照</button><button class="btn sm danger" onclick="doDeleteSnapshot(${js(id)},${js(s.id)},${js(dsLabel)},${js(s.name)})">删除</button>`;
    return [esc(s.name)+avail,fmtDate(s.created_at),statusCell,`<div class="row-actions"><button class="btn sm" onclick="showRollbackSnapshot(${js(id)},${js(dsLabel)},${js(s.id)},${js(s.name)})">回滚</button>${acts}</div>`];
  });
  const polBlock = supports ? `<h3 style="margin-top:18px">计划快照策略</h3><div class="toolbar"><input id="sp-prefix" value="auto" placeholder="前缀"><select id="sp-schedule"><option value="hourly">每小时</option><option value="daily">每天</option><option value="weekly">每周</option><option value="interval:30">每 30 分钟</option></select><input id="sp-keep" type="number" value="7" min="1" max="500" style="width:90px" placeholder="保留数"><input id="sp-immutable" type="number" value="0" min="0" max="3650" style="width:130px" placeholder="不可变天数"><button class="btn sm primary" onclick="doCreateSnapPolicy(${js(id)},${js(dsLabel)})">新增策略</button></div>`+table(['前缀','计划','保留','不可变天数','状态','上次执行','操作'],pol.map((row,i)=>[row[0],row[1],row[2],String(pols[i]?.immutable_days??0),row[3],row[4],row[5]]),'暂无策略') : '';
  modal('快照 · '+dsLabel, supNote+snapHead+table(['名称','创建时间','不可变保护','操作'],rows,'暂无快照')+polBlock);
}catch(e){showErr(e)} };
window.showDatasetDedup=async(id,name)=>{
  try{
    const r=await api(`/storage/datasets/${encodeURIComponent(id)}/dedup`);
    const jobs=r.items||[]; const running=jobs.some(j=>j.status==='running');
    const rows=jobs.map(j=>[fmtDate(j.created_at),j.status==='running'?tag('运行中','info'):j.status==='success'?tag('成功','ok'):j.status==='cancelled'?tag('已取消','warn'):tag('失败','err'),fmtDate(j.finished_at),esc(j.error||''),`<details><summary>输出尾部</summary><pre class="code" style="white-space:pre-wrap;max-height:200px;overflow:auto">${esc(j.output_tail||'')}</pre></details>`]);
    modal('Btrfs 去重 · '+name, `<p class="sub">使用 duperemove 对数据集内文件做块级重复数据删除（只读扫描后合并相同块，不删除文件）。去重会占用 CPU/IO，建议在维护窗口执行；ZFS 使用在线 dedup，ext4 不支持去重。</p><div class="toolbar"><button class="btn sm primary" ${running?'disabled':''} onclick="startDatasetDedup(${js(id)},${js(name)})">${running?'已有去重任务运行中':'开始去重'}</button><button class="btn sm" onclick="showDatasetDedup(${js(id)},${js(name)})">刷新</button></div>`+table(['创建时间','状态','完成时间','错误','输出'],rows,'暂无去重任务'));
  }catch(e){showErr(e)}
};
window.startDatasetDedup=async(id,name)=>{ try{ if(!await uiConfirm('对数据集“'+name+'”启动 Btrfs 去重？将扫描全部文件并合并重复块，期间 I/O 与 CPU 占用升高。')) return; await api(`/storage/datasets/${encodeURIComponent(id)}/dedup`,{method:'POST',body:{}}); toast('Btrfs 去重任务已启动','ok'); showDatasetDedup(id,name); }catch(e){showErr(e)} };

window.doCreateSnapPolicy=async(id,name)=>{ try{await api('/storage/snapshot-policies',{method:'POST',body:{dataset_id:id,name_prefix:field('sp-prefix'),schedule:field('sp-schedule'),keep:Number(field('sp-keep')||7),immutable_days:Number(field('sp-immutable')||0),enabled:true}});toast('策略已创建','ok');showSnapshots(id,name)}catch(e){showErr(e)} };
window.doRunSnapPolicy=async(pid,id,name)=>{ try{const r=await api('/storage/snapshot-policies/'+pid+'/run',{method:'POST',body:{}});toast('已创建快照 '+r.snapshot,'ok');showSnapshots(id,name)}catch(e){showErr(e)} };
window.doDeleteSnapPolicy=async(pid,id,name)=>{ if(!await uiConfirm('确定删除该快照策略？已生成的快照不会被删除。')) return; try{await api('/storage/snapshot-policies/'+pid,{method:'DELETE'});toast('策略已删除','ok');showSnapshots(id,name)}catch(e){showErr(e)} };
window.doCreateSnapshot=async(id,name)=>{ try{await api(`/storage/datasets/${id}/snapshots`,{method:'POST',body:{name:field('sn-name'),immutable_days:Number(field('sn-immutable')||0)}});toast('快照已创建','ok');showSnapshots(id,name||'');}catch(e){showErr(e)} };
window.showRollbackSnapshot=(ds,dsName,sid,snapName)=>{ modal('回滚快照', `<p class="sub">将把数据集 <b>${esc(dsName)}</b> 回滚到快照 <b>${esc(snapName)}</b>，当前状态会被替换。</p><label>确认文本（输入快照名称）</label><input id="rb-confirm" autocomplete="off"><label><input type="checkbox" id="rb-force"> 强制回滚并销毁该快照之后创建的所有快照（不可恢复）</label><div class="form-actions"><button class="btn danger" onclick="doRollback(${js(ds)},${js(dsName)},${js(sid)})">确认回滚</button></div>`); };
window.doRollback=async(ds,dsName,sid)=>{ const body={confirm:field('rb-confirm'),force:checked('rb-force')}; try{await api(`/storage/snapshots/${encodeURIComponent(sid)}/rollback`,{method:'POST',body});closeModal();toast('已回滚','ok');if(ds) showSnapshots(ds,dsName); else loadStorage();}catch(e){showErr(e)} };
window.doDeleteSnapshot=async(ds,sid,dsName,snapName)=>{ const c=await uiPrompt({title:'删除快照',label:`删除后无法恢复，请输入快照名称 ${snapName} 确认`,placeholder:snapName,hint:'确认文本必须与快照名称完全一致'}); if(c===null) return; if(c!==snapName){ toast('确认文本必须等于快照名称','err'); return; } try{await api('/storage/snapshots/'+sid,{method:'DELETE',body:{confirm:c}});toast('已删除','ok');showSnapshots(ds,dsName||'');}catch(e){showErr(e)} };
window.showHoldSnapshot=async(ds,dsName,id,name,fs)=>{ const isB=fs==='btrfs'; modal('设置保护快照', `<p class="sub">为快照 <b>${esc(name)}</b> 设置软件层保护（非硬件 WORM）。保护期内禁止删除快照、回滚覆盖与删除数据集；到期后仍需手动解除保护。${isB?' Btrfs 底层快照为只读子卷。':''}</p><label>保护天数（1–3650）</label><input id="sh-days" type="number" min="1" max="3650" value="30"><label>保护原因（4–128 字符）</label><input id="sh-reason" maxlength="128" placeholder="例如：法规留存 / 发布基线"><label>确认文本（输入快照名称）</label><input id="sh-confirm" autocomplete="off"><div class="form-actions"><button class="btn primary" onclick="doHoldSnapshot(${js(ds)},${js(dsName)},${js(id)})">设置保护</button></div>`); };
window.doHoldSnapshot=async(ds,dsName,id)=>{ try{ await api(`/storage/snapshots/${encodeURIComponent(id)}/hold`,{method:'POST',body:{days:Number(field('sh-days')||0),reason:field('sh-reason'),confirm:field('sh-confirm')}}); closeModal(); toast('已设置保护快照','ok'); showSnapshots(ds,dsName); }catch(e){showErr(e)} };
window.showReleaseSnapshot=async(ds,dsName,id,name,mode)=>{ if(mode==='immutable'){ modal('释放 WORM 锁', `<p class="sub">保留期到期后释放旧版快照 <b>${esc(name)}</b> 的不可变锁；释放后恢复删除权限。</p><label>确认文本（输入快照名称）</label><input id="sr-confirm" autocomplete="off"><div class="form-actions"><button class="btn danger" onclick="doReleaseSnapshot(${js(ds)},${js(dsName)},${js(id)},'immutable')">确认释放</button></div>`); return; } modal('提前解除保护快照', `<p class="sub">解除快照 <b>${esc(name)}</b> 的保护需要 Owner 角色，并需验证当前密码与 MFA（如已启用）。解除后快照可被删除或回滚覆盖。</p><label>确认文本（输入 RELEASE）</label><input id="sr-confirm" autocomplete="off" placeholder="RELEASE"><label>解除原因（至少 4 字符）</label><input id="sr-reason" maxlength="128"><label>当前账户密码</label><input id="sr-pass" type="password" autocomplete="current-password"><label>MFA 动态码（已启用 MFA 时填写）</label><input id="sr-mfa" inputmode="numeric" autocomplete="one-time-code"><div class="form-actions"><button class="btn danger" onclick="doReleaseSnapshot(${js(ds)},${js(dsName)},${js(id)},'hold')">确认解除保护</button></div>`); };
window.doReleaseSnapshot=async(ds,dsName,id,mode)=>{ try{ const body = mode==='immutable' ? {confirm:field('sr-confirm')} : {confirm:field('sr-confirm'),reason:field('sr-reason'),current_password:$('#sr-pass')?.value||'',mfa_code:field('sr-mfa')||null}; await api(`/storage/snapshots/${encodeURIComponent(id)}/release`,{method:'POST',body}); closeModal(); toast(mode==='immutable'?'WORM 锁已释放':'保护快照已解除保护','ok'); showSnapshots(ds,dsName); }catch(e){showErr(e)} };

// ---------- Shares ----------
VIEWS.shares = async () => { setView(header('共享服务','<button class="btn sm primary" onclick="showCreateShare()">新建共享</button>')+'<div class="grid g4" id="proto-status"></div><div class="card" style="margin-top:14px"><div id="shares-page"></div></div>', loadShares); };
async function loadShares() {
  const [r, st]=await Promise.all([api('/shares'), api('/shares/protocol/status')]);
  $('#proto-status').innerHTML=(st.services||[]).map(s=>`<div class="card stat"><div class="label">${esc(s.name)}</div><div class="value" style="font-size:17px">${stateTag(s.state)}</div></div>`).join('');
  $('#shares-page').innerHTML=table(['名称','协议','数据集/路径','只读/访客','状态','ACL','操作'],(r.items||[]).map(s=>[
    esc(s.name)+(s.worm?' '+tag('WORM 不可变','warn'):''), tag(s.protocol.toUpperCase(),'info'), `${esc(s.dataset_name||s.dataset_id||'')}<div class="sub code">${esc((s.path||'')+(s.subpath?'/'+s.subpath:''))}</div>`, `${s.read_only?'只读':'读写'} · ${s.guest_ok?'允许访客':'需认证'}`, s.enabled?tag('已启用','ok'):tag('已停用','warn'),
    (s.acl||[]).length?`${(s.acl||[]).length} 条`:tag('未配置 ACL','warn'),
    `<div class="row-actions"><button class="btn sm" onclick="showShareAcls(${js(s.id)},${js(s.name)})">ACL</button><button class="btn sm" onclick="toggleShare(${js(s)})">${s.enabled?'停用':'启用'}</button><button class="btn sm danger" onclick="deleteShare(${js(s.id)},${js(s.name)})">删除</button></div>`
  ]), '尚未创建共享');
}
window.loadShares=loadShares;
window.showCreateShare=async()=>{ try{ const ds=await api('/files/datasets'); modal('新建共享',`<div class="form-row"><div><label>共享名称</label><input id="sh-name" placeholder="documents"></div><div><label>协议</label><select id="sh-proto" onchange="shareProtoChange()"><option value="smb">SMB / Samba</option><option value="nfs">NFS</option><option value="webdav">WebDAV</option></select><div class="sub" style="margin-top:4px">仅 SMB 支持访客访问；WebDAV 使用 LINAS 账户 + API Token；不提供 FTP。未配置 ACL 的共享默认不对外开放，创建后请在 ACL 中添加授权。</div></div></div><label>数据集</label><select id="sh-ds">${(ds.items||[]).map(d=>`<option value="${esc(d.id)}">${esc(d.name)}</option>`).join('')}</select><label>子路径（可选）</label><input id="sh-sub"><label>备注</label><input id="sh-comment"><div class="form-row"><div><label>权限（WORM 强制只读）</label><select id="sh-ro"><option value="0">读写</option><option value="1">只读</option></select></div><div><label>访客访问</label><select id="sh-guest"><option value="0">不允许（需认证）</option><option value="1">允许（只读）</option></select></div></div><label class="acc-check"><input id="sh-worm" type="checkbox" onchange="shareProtoChange()"><span>WORM 一次性写入不可变（仅 SMB/NFS，创建后不可更改或删除共享；文件写入后 chattr +i 锁定，禁止覆盖/删除/移动/版本恢复）</span></label><div class="form-actions"><button class="btn primary" onclick="doCreateShare()">创建并应用</button></div>`); }catch(e){showErr(e)} };
window.doCreateShare=async()=>{ const proto=field('sh-proto'), name=field('sh-name'), ds=field('sh-ds'); if(!name) return toast('请填写共享名称','err'); if(!ds) return toast('请选择数据集','err'); const guest=proto==='smb'&&field('sh-guest')==='1'; const worm=checked('sh-worm'); if(worm && !['smb','nfs'].includes(proto)) return toast('WORM 仅支持 SMB 或 NFS','err'); try{await api('/shares',{method:'POST',body:{name,protocol:proto,dataset_id:ds,subpath:field('sh-sub'),comment:field('sh-comment'),read_only:worm||field('sh-ro')==='1',guest_ok:guest,worm,enabled:true}});closeModal();toast('共享已创建','ok');loadShares();}catch(e){showErr(e)} };
window.shareProtoChange=()=>{ const proto=field('sh-proto'), guest=$('#sh-guest'), worm=$('#sh-worm'), ro=$('#sh-ro'); if(guest){ const smb=proto==='smb'; guest.disabled=!smb; if(!smb) guest.value='0'; } if(worm){ const allowed=proto==='smb'||proto==='nfs'; worm.disabled=!allowed; if(!allowed) worm.checked=false; } if(ro) ro.disabled=checked('sh-worm'); };
window.toggleShare=async s=>{ try{await api('/shares/'+s.id,{method:'PATCH',body:{enabled:!s.enabled}});toast('已更新','ok');loadShares();}catch(e){showErr(e)} };
window.deleteShare=async(id,name)=>{ if(!await uiConfirm('确定删除共享 '+name+'？')) return; try{await api('/shares/'+id,{method:'DELETE'});toast('已删除','ok');loadShares();}catch(e){showErr(e)} };
window.showShareAcls=async(id,name)=>{ try{ const r=await api('/shares'); const sh=(r.items||[]).find(x=>x.id===id); const [ur,gr]=await Promise.all([api('/users?page_size=200'),api('/groups?page_size=200').catch(()=>({items:[]}))]); const isNfs=sh?.protocol==='nfs'; const typeOpts=(isNfs?'<option value="host">主机 / CIDR</option>':'')+'<option value="user">用户</option><option value="group">用户组</option>'; window._ACL_USER_OPTS=(ur.items||[]).map(u=>`<option value="${esc(u.id)}">${esc(u.display_name||u.username)}（${esc(u.username)}）</option>`).join(''); window._ACL_GROUP_OPTS=(gr.items||[]).map(g=>`<option value="${esc(g.id)}">${esc(g.name)}</option>`).join(''); const typeNames={user:'用户',group:'用户组',host:'主机 / CIDR'}; const uname=uid=>(ur.items||[]).find(u=>u.id===uid)?.username||uid; const gname=gid=>(gr.items||[]).find(g=>g.id===gid)?.name||gid; modal('共享权限（ACL） · '+name, `<p class="sub">未配置权限规则的共享默认不对外开放。${isNfs?'NFS 必须添加主机或网段（CIDR）后才能导出；':'请至少添加一个用户或用户组（SMB 访客只读共享除外）。'}</p><div class="toolbar"><select id="acl-type" onchange="shareAclTypeChange()">${typeOpts}</select><select id="acl-subject">${window._ACL_USER_OPTS}</select><input id="acl-host" class="${isNfs?'':'hidden'}" placeholder="192.168.1.0/24 或主机名" style="max-width:220px"><select id="acl-perm"><option value="ro">只读</option><option value="rw">读写</option></select><button class="btn sm primary" onclick="doAddAcl(${js(id)},${js(name)})">添加权限</button></div>`+table(['对象类型','授权对象','权限','操作'],((sh?.acl)||[]).map(a=>[esc(typeNames[a.subject_type]||a.subject_type),`<span>${esc(a.subject_type==='user'?uname(a.subject_id):a.subject_type==='group'?gname(a.subject_id):a.subject_id)}</span>`,a.permission==='rw'?'读写':'只读',`<button class="btn sm danger" onclick="doDeleteAcl(${js(id)},${js(a.id)},${js(name)})">移除</button>`]),'暂无权限规则')); }catch(e){showErr(e)} };
window.shareAclTypeChange=()=>{ const t=field('acl-type'), host=t==='host'; $('#acl-subject')?.classList.toggle('hidden',host); $('#acl-host')?.classList.toggle('hidden',!host); if(!host && $('#acl-subject')) $('#acl-subject').innerHTML=t==='group'?(window._ACL_GROUP_OPTS||''):(window._ACL_USER_OPTS||''); };
window.doAddAcl=async(id,name='')=>{ try{ const type=field('acl-type'); const subject=type==='host'?field('acl-host').trim():field('acl-subject'); if(!subject) return toast(type==='host'?'请填写主机或网段（CIDR）':(type==='group'?'请选择用户组':'请选择用户'),'err'); await api(`/shares/${id}/acls`,{method:'POST',body:{subject_type:type,subject_id:subject,permission:field('acl-perm')}});toast('已添加','ok');showShareAcls(id,name);loadShares();}catch(e){showErr(e)} };
window.doDeleteAcl=async(id,acl,name='')=>{ try{await api(`/shares/${id}/acls/${acl}`,{method:'DELETE'});toast('已移除','ok');showShareAcls(id,name);loadShares();}catch(e){showErr(e)} };

// ---------- Network ----------
window.netTab = async (i) => {
  const el=$('#net-page'); if(!el) return; el.innerHTML='<div class="empty">加载中…</div>';
  try {
    if(i===0) { const r=await api('/network/overview'); el.innerHTML=`<div class="grid g2">${(r.interfaces||[]).map(iface=>`<div class="card"><h3>${esc(iface.name)} ${iface.carrier?tag('已连接','ok'):tag('未连接','warn')} ${iface.wireless?tag('无线','info'):''}</h3><div class="kv"><div class="k">MAC</div><div>${esc(iface.mac||'-')}</div><div class="k">MTU</div><div>${esc(iface.mtu)}</div><div class="k">速率</div><div>${iface.speed_mbps?esc(iface.speed_mbps)+' Mbps':'-'}</div><div class="k">地址</div><div>${(iface.addresses||[]).map(a=>`${esc(a.family)} ${esc(a.address)}/${esc(a.prefixlen)}`).join('<br>')||'-'}</div><div class="k">流量</div><div>RX ${fmtBytes(iface.rx_bytes)} / TX ${fmtBytes(iface.tx_bytes)}</div><div class="k">模式</div><div>${esc(iface.config?.mode||'dhcp')}</div></div><div class="form-actions"><button class="btn sm" onclick="showEditIface(${js(iface)})">编辑配置</button></div></div>`).join('')}</div><div class="card" style="margin-top:14px"><h3>管理端口</h3><p class="sub">默认 HTTP 7666 · HTTPS 8666</p><div class="toolbar"><input id="mp-http" type="number" min="1024" max="65535" placeholder="HTTP 端口" style="max-width:150px"><input id="mp-https" type="number" min="1024" max="65535" placeholder="HTTPS 端口" style="max-width:150px"><button class="btn sm primary" onclick="saveManagementPorts()">保存端口</button></div><div id="mp-current" class="sub">正在读取当前端口…</div></div><div class="card" style="margin-top:14px" id="net-logical"></div><div class="card" style="margin-top:14px" id="net-wifi"></div><div id="net-trial"></div><div class="card" style="margin-top:14px"><h3>网络重载</h3><p class="sub">主机名：${esc(r.hostname)} · DNS：${esc((r.dns||[]).join(', ')||'-')} · IPv4 转发：${r.ip_forward?'开启':'关闭'}</p><button class="btn" onclick="reloadNetwork()">重新加载网络配置</button></div>`; try { const mp=await api('/network/management-ports'); $('#mp-http').value=mp.http_port; $('#mp-https').value=mp.https_port; $('#mp-current').textContent=`当前：HTTP ${mp.http_port} · HTTPS ${mp.https_port}`; } catch(e) {} await loadNetworkExtras(r.interfaces||[]); }
    else if(i===1) { const [r,mgRaw]=await Promise.all([api('/network/firewall'),api('/network/management-access')]); const mg=mgRaw.settings||mgRaw; el.innerHTML=`<div class="card" style="margin-bottom:14px"><h3>管理入口访问控制</h3><p class="sub">管理端口默认仅允许私网来源（RFC1918、回环、链路本地）。修改后立即重写 nftables；白名单为空时管理端口拒绝所有来源。</p><div class="form-row"><div><label>策略</label><select id="ma-mode"><option value="private_only" ${mg.mode!=='allow_all'?'selected':''}>仅允许白名单网段</option><option value="allow_all" ${mg.mode==='allow_all'?'selected':''}>允许所有来源（不推荐）</option></select></div><div><label>允许来源 CIDR（每行一个，最多 64 个）</label><textarea id="ma-cidrs" rows="3">${esc((mg.cidrs||[]).join('\n'))}</textarea></div></div><div class="form-actions"><button class="btn sm primary" onclick="saveManagementAccess()">保存并应用防火墙</button></div></div><div class="toolbar"><input id="fw-name" placeholder="规则名称"><select id="fw-action"><option value="accept">允许</option><option value="drop">拒绝</option></select><select id="fw-proto"><option value="tcp">TCP</option><option value="udp">UDP</option><option value="any">任意</option></select><input id="fw-port" placeholder="端口或起始端口" style="max-width:130px"><input id="fw-port2" placeholder="结束端口（可选）" style="max-width:130px"><input id="fw-src" placeholder="来源 CIDR（可选）"><button class="btn primary sm" onclick="addFirewall()">添加规则</button></div>`+table(['名称','动作','协议','端口','来源','状态','操作'],(r.items||[]).map(x=>[esc(x.name),stateTag(x.action==='accept'?'允许':'拒绝'),esc(x.protocol),`${x.port_start||''}${x.port_end?'-'+x.port_end:''}`,esc(x.source||'任意'),x.enabled?tag('启用','ok'):tag('停用','warn'),`<button class="btn sm danger" onclick="delFirewall(${js(x.id)})">删除</button>`]),'暂无自定义规则'); }
    else if(i===2) { const r=await api('/network/port-forwards'); el.innerHTML=`<div class="toolbar"><input id="pf-name" placeholder="名称"><select id="pf-proto"><option>tcp</option><option>udp</option></select><input id="pf-ext" type="number" placeholder="外部端口" style="max-width:120px"><input id="pf-ip" placeholder="内网 IP"><input id="pf-int" type="number" placeholder="内部端口" style="max-width:120px"><button class="btn primary sm" onclick="addForward()">添加转发</button></div>`+table(['名称','协议','外部端口','目标','状态','操作'],(r.items||[]).map(x=>[esc(x.name),esc(x.protocol),x.external_port,`${esc(x.internal_ip)}:${x.internal_port}`,x.enabled?tag('启用','ok'):tag('停用','warn'),`<button class="btn sm danger" onclick="delForward(${js(x.id)})">删除</button>`]),'暂无端口转发'); }
    else if(i===3) { const r=await api('/network/proxies'); el.innerHTML=`<div class="toolbar"><input id="px-host" placeholder="域名，如 app.example.com"><input id="px-up" placeholder="上游，如 http://192.168.1.10:8080"><button class="btn primary sm" onclick="addProxy()">添加反向代理</button></div>`+table(['域名','上游','TLS','状态','操作'],(r.items||[]).map(x=>[esc(x.hostname),`<span class="code">${esc(x.upstream)}</span>`,x.tls?tag('HTTPS','ok'):tag('HTTP','warn'),x.enabled?tag('启用','ok'):tag('停用','warn'),`<button class="btn sm danger" onclick="delProxy(${js(x.id)})">删除</button>`]),'暂无反向代理'); }
    else if(i===4) { const r=await api('/network/wireguard'); const c=r.config||{}; el.innerHTML=`<div class="card"><h3>WireGuard 服务端</h3><p class="sub">状态：${r.active?tag('运行中','ok'):tag('未运行','warn')} · 可用工具：${r.available?'是':'否'}</p><div class="form-row"><div><label>启用</label><select id="wg-en"><option value="0" ${!c.enabled?'selected':''}>停用</option><option value="1" ${c.enabled?'selected':''}>启用</option></select></div><div><label>服务端地址（CIDR）</label><input id="wg-addr" value="${esc(c.address||'10.66.0.1/24')}"></div><div><label>监听端口</label><input id="wg-port" type="number" value="${esc(c.listen_port||51820)}"></div></div><label>私钥（留空由服务端生成/保持）</label><textarea id="wg-key" rows="2" placeholder="自动生成">${esc(c.private_key||'')}</textarea><div class="form-actions"><button class="btn" onclick="genWgKey()">生成密钥</button><button class="btn primary" onclick="saveWg()">保存并重启 WireGuard</button></div><h3 style="margin-top:22px">对等端（Peers）</h3><div id="wg-peers">${(c.peers||[]).map((p,i)=>`<div class="card" style="margin-bottom:8px"><div class="form-row"><div><label>名称</label><input id="wg-pn-${i}" value="${esc(p.name||'')}"></div><div><label>公钥</label><input id="wg-pk-${i}" value="${esc(p.public_key||'')}"></div><div><label>AllowedIPs</label><input id="wg-pa-${i}" value="${esc(p.allowed_ips||'')}"></div></div></div>`).join('')||'<div class="sub">暂无对等端</div>'}</div></div>`; }
    else if(i===5) { const r=await api('/network/certificates'); el.innerHTML=`<div class="card"><h3>当前 TLS 证书</h3><div class="kv"><div class="k">主题</div><div>${esc(r.subject||'-')}</div><div class="k">有效期至</div><div>${esc(r.not_after||'-')}</div><div class="k">指纹</div><div class="code">${esc(r.fingerprint||r.sha256||'-')}</div></div></div><div class="card" style="margin-top:14px"><h3>安装新证书</h3><label>证书（PEM）</label><textarea id="cert-pem" rows="6" placeholder="-----BEGIN CERTIFICATE-----"></textarea><label>私钥（PEM）</label><textarea id="cert-key" rows="6" placeholder="-----BEGIN PRIVATE KEY-----"></textarea><div class="form-actions"><button class="btn primary" onclick="installCert()">校验并安装</button></div></div>`; }
  } catch(e){ el.innerHTML=`<div class="card"><div class="empty">${esc(e.message)}</div></div>`; }
};
const NET_PAGES = [
  ['network','网络接口',0,'<button class="btn sm" onclick="showUpnp()">UPnP 映射</button><button class="btn sm" onclick="showDiagnostics()">网络诊断</button>'],
  ['network__firewall','防火墙',1,''],
  ['network__forward','端口转发',2,''],
  ['network__proxy','反向代理',3,''],
  ['network__wireguard','WireGuard',4,''],
  ['network__tls','TLS 证书',5,'']
];
NET_PAGES.forEach(([key,title,idx,actions])=>{ VIEWS[key]=async()=>{ setView(header(title, actions)+'<div id="net-page"><div class="empty">加载中…</div></div>', ()=>netTab(idx)); }; });
if(typeof window.navReplaceWithGroup==='function') window.navReplaceWithGroup('network','网络设置',NET_PAGES.map(([k,t])=>[k,t]));
window.showEditIface=iface=>{ const c=iface.config||{}; modal('编辑接口 '+iface.name,`<label>模式</label><select id="if-mode"><option value="dhcp" ${c.mode!=='static'?'selected':''}>DHCP</option><option value="static" ${c.mode==='static'?'selected':''}>静态</option></select><label>地址（CIDR，多个用逗号分隔）</label><input id="if-addr" value="${esc(Array.isArray(c.address)?c.address.join(', '):(c.address||''))}" placeholder="192.168.1.50/24"><label>网关</label><input id="if-gw" value="${esc(c.gateway||'')}"><label>DNS（逗号分隔）</label><input id="if-dns" value="${esc(Array.isArray(c.dns)?c.dns.join(', '):(c.dns||''))}"><label>MTU</label><input id="if-mtu" type="number" value="${esc(iface.mtu||1500)}"><div class="form-actions"><button class="btn primary" onclick="saveIface(${js(iface.name)})">应用</button></div>`); };
window.saveIface=async name=>{ const mode=field('if-mode'); const body={mode,mtu:Number(field('if-mtu')||1500),address:mode==='static'?field('if-addr'):null,gateway:mode==='static'?field('if-gw'):null,dns:field('if-dns')?field('if-dns').split(',').map(x=>x.trim()).filter(Boolean):null}; try{const r=await api('/network/interfaces/'+encodeURIComponent(name),{method:'PUT',body});closeModal();toast('配置已暂存 · 120 秒内确认','ok');netTab(0);}catch(e){showErr(e)} };
window.reloadNetwork=async()=>{try{await api('/network/reload',{method:'POST'});toast('网络配置已重载','ok');}catch(e){showErr(e)}};
window.addFirewall=async()=>{ const p=field('fw-port'), p2=field('fw-port2'); const body={name:field('fw-name'),action:field('fw-action'),protocol:field('fw-proto'),source:field('fw-src'),port_start:p?Number(p):null,port_end:p2?Number(p2):null,enabled:true}; try{await api('/network/firewall',{method:'POST',body});toast('防火墙规则已添加并应用','ok');netTab(1);}catch(e){showErr(e)} };
window.delFirewall=async id=>{if(!await uiConfirm('删除该规则？'))return;try{await api('/network/firewall/'+id,{method:'DELETE'});toast('已删除','ok');netTab(1)}catch(e){showErr(e)}};
window.saveManagementAccess=async()=>{ const mode=field('ma-mode'); const cidrs=$('#ma-cidrs').value.split('\n').map(x=>x.trim()).filter(Boolean); if(!await uiConfirm('将立即重写管理端口访问控制，确认继续？')) return; try{ await api('/network/management-access',{method:'PUT',body:{mode,cidrs}}); toast('管理入口访问控制已应用','ok'); netTab(1); }catch(e){showErr(e)} };
window.addForward=async()=>{try{await api('/network/port-forwards',{method:'POST',body:{name:field('pf-name'),protocol:field('pf-proto'),external_port:Number(field('pf-ext')),internal_ip:field('pf-ip'),internal_port:Number(field('pf-int')),enabled:true}});toast('已添加','ok');netTab(2);}catch(e){showErr(e)}};
window.delForward=async id=>{if(!await uiConfirm('删除该端口转发？'))return;try{await api('/network/port-forwards/'+id,{method:'DELETE'});toast('已删除','ok');netTab(2)}catch(e){showErr(e)}};
window.addProxy=async()=>{try{await api('/network/proxies',{method:'POST',body:{hostname:field('px-host'),upstream:field('px-up'),tls:true,enabled:true}});toast('已添加','ok');netTab(3);}catch(e){showErr(e)}};
window.delProxy=async id=>{if(!await uiConfirm('删除该反向代理？'))return;try{await api('/network/proxies/'+id,{method:'DELETE'});toast('已删除','ok');netTab(3)}catch(e){showErr(e)}};
window.genWgKey=async()=>{try{const r=await api('/network/wireguard/keygen',{method:'POST'}); $('#wg-key').value=r.private_key||r.privateKey||''; toast('已生成密钥','ok'); modal('WireGuard 新密钥',`<p class="sub">私钥</p><pre class="log">${esc(r.private_key||'')}</pre><p class="sub">公钥</p><pre class="log">${esc(r.public_key||'')}</pre>`);}catch(e){showErr(e)}};
window.saveWg=async()=>{ const peers=[]; $$('[id^=wg-pk-]').forEach(el=>{ const i=el.id.split('-').pop(); peers.push({name:field('wg-pn-'+i),public_key:field('wg-pk-'+i),allowed_ips:field('wg-pa-'+i)||'10.66.0.2/32'}); }); try{await api('/network/wireguard',{method:'PUT',body:{enabled:field('wg-en')==='1',address:field('wg-addr'),listen_port:Number(field('wg-port')||51820),private_key:field('wg-key')||null,peers}});toast('WireGuard 配置已保存','ok');netTab(4);}catch(e){showErr(e)} };
window.installCert=async()=>{try{await api('/network/certificates',{method:'POST',body:{cert:$('#cert-pem').value,key:$('#cert-key').value}});toast('证书已安装','ok');netTab(5);}catch(e){showErr(e)}};
window.showDiagnostics=()=>modal('网络诊断',`<div class="form-row"><div><label>工具</label><select id="dg-tool"><option value="ping">ping</option><option value="traceroute">traceroute</option><option value="dig">dig</option></select></div><div><label>目标</label><input id="dg-target" placeholder="例如 1.1.1.1 或 deb.debian.org"></div></div><div class="form-actions"><button class="btn primary" onclick="runDiag()">执行</button></div><pre id="dg-out" class="log" style="margin-top:12px;display:none"></pre>`);
window.runDiag=async()=>{ const out=$('#dg-out'); out.style.display='block'; out.textContent='执行中…'; try{const r=await api('/network/diagnostics',{method:'POST',body:{tool:field('dg-tool'),target:field('dg-target')}}); out.textContent=`退出码 ${r.exit_code??r.status}\n\n${r.stdout||''}\n${r.stderr||''}`;}catch(e){out.textContent=e.message;} };

// ---------- Runtime component packages (Docker / K3s) ----------
function componentIcon(name){ return `<svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#${name}"></use></svg>`; }
window.showInstallComponent = async (id, name, after) => {
  try {
    const r = await api('/system/packages');
    const pkg = (r.items||[]).find(x=>x.id===id);
    if(!pkg){ modal(`${esc(name)} 安装包不可用`, `<div class="empty">签名组件仓库中没有 ${esc(name)}。请先在“系统设置 → 更新与运行模式”检查组件仓库。</div><div class="form-actions"><button class="btn" onclick="closeModal()">关闭</button></div>`); return; }
    if(!pkg.archive_present){ modal(`${esc(name)} 安装包不可用`, `<div class="empty">索引中有 ${esc(name)} ${esc(pkg.version)}，但归档文件缺失，无法安装。请检查组件仓库是否完整。</div><div class="form-actions"><button class="btn" onclick="closeModal()">关闭</button></div>`); return; }
    modal(`安装 ${name}`, `<div class="pkg-confirm"><div class="pkg-confirm-icon">${componentIcon(id==='docker'?'i-container':'i-layers')}</div><div><h3>${esc(name)} <span class="tag info">${esc(pkg.version)}</span></h3><p class="sub">${esc(pkg.description||'')}</p><div class="kv" style="margin-top:12px"><div class="k">安装位置</div><div>数据池 /mnt/tank/main/.linas/packages（无数据池时回退系统数据区）</div><div class="k">归档大小</div><div>${fmtBytes(pkg.size_bytes||0)}</div><div class="k">校验方式</div><div>签名索引 + SHA-256 完整性校验</div></div><p class="sub" style="margin-top:12px">安装会写入组件归档、注册并启动系统服务；需要所有者权限。</p></div></div><div class="form-actions"><button class="btn primary" id="pkg-install-confirm" onclick="doInstallComponent(${js(id)},${js(name)},${js(after)})">确认安装</button><button class="btn" onclick="closeModal()">取消</button></div>`);
  } catch(e){ showErr(e); }
};
window.doInstallComponent = async (id, name, after) => {
  const btn = $('#pkg-install-confirm'); if(btn){ btn.disabled=true; btn.textContent='正在安装…'; }
  try { await api('/system/packages/'+encodeURIComponent(id)+'/install',{method:'POST',body:{confirm:'INSTALL'}}); closeModal(); toast(`${name} 已安装并启动服务`,'ok'); if(typeof after==='function') after(); else if(typeof window[after]==='function') window[after](); }
  catch(e){ if(btn){ btn.disabled=false; btn.textContent='确认安装'; } showErr(e); }
};
window.pkgServiceAction = async (id, action, name, after) => {
  try { await api('/system/packages/'+encodeURIComponent(id)+'/service',{method:'POST',body:{action}}); toast(`${name} 服务已${({start:'启动',stop:'停止',restart:'重启'}[action]||action)}`,'ok'); if(typeof after==='function') after(); else if(typeof window[after]==='function') window[after](); }
  catch(e){ showErr(e); }
};

// ---------- Docker Apps ----------
VIEWS.apps = async () => { setView(header('Docker 应用','<button class="btn sm primary" id="apps-deploy-btn" onclick="showCreateApp()">部署应用</button><button class="btn sm" id="apps-images-btn" onclick="showImages()">镜像管理</button><button class="btn sm" onclick="geOpen(\'apps\')">高级应用治理</button><button class="btn sm" onclick="loadApps()">刷新</button>')+'<div id="apps-page"><div class="empty">加载中…</div></div>', loadApps); };
async function loadApps(){ try{ const r=await api('/apps'); const deploy=$('#apps-deploy-btn'), images=$('#apps-images-btn');
  if(!r.docker_available){
    if(deploy) deploy.disabled=true; if(images) images.disabled=true;
    $('#apps-page').innerHTML='<div class="card"><div class="empty">正在检查 Docker 组件…</div></div>';
    let pkg=null, repoErr='';
    try{ const pk=await api('/system/packages'); pkg=(pk.items||[]).find(x=>x.id==='docker'); if(pk.repo && pk.repo.ready===false) repoErr=pk.repo.error||''; }catch(e){ repoErr=e.message; }
    if(pkg && pkg.installed){
      $('#apps-page').innerHTML=`<div class="card pkg-setup-card"><div class="pkg-setup-icon">${componentIcon('i-container')}</div><div class="pkg-setup-copy"><span class="eyebrow">组件已安装 · 服务未就绪</span><h3>Docker 引擎尚未响应</h3><p class="sub">已安装 Docker ${esc(pkg.installed_version||pkg.version)}，但引擎没有在预期时间内就绪。重启 Docker 服务后会自动重新检测。</p><div class="row-actions" style="margin-top:16px"><button class="btn primary" onclick="pkgServiceAction('docker','restart','Docker 引擎','loadApps')">重启 Docker 服务</button><button class="btn" onclick="loadApps()">重新检测</button></div></div></div>`;
    } else if(pkg && pkg.archive_present){
      $('#apps-page').innerHTML=`<div class="card pkg-setup-card"><div class="pkg-setup-icon">${componentIcon('i-container')}</div><div class="pkg-setup-copy"><span class="eyebrow">首次使用</span><h3>安装 Docker 引擎</h3><p class="sub">精简系统默认未预装 Docker。组件已通过签名校验，可一键安装到数据池并启动系统服务。</p><ul class="pkg-setup-points"><li>包含 Docker Engine、containerd 与 docker CLI，归档 ${fmtBytes(pkg.size_bytes||0)}</li><li>安装后自动启动，并随系统开机运行</li><li>应用配置、镜像与卷保留在本机，可随时在组件管理中卸载</li></ul><div class="row-actions" style="margin-top:16px"><button class="btn primary" onclick="showInstallComponent('docker','Docker 引擎','loadApps')">安装 Docker 引擎</button><button class="btn" onclick="loadApps()">重新检测</button></div></div></div>`;
    } else {
      $('#apps-page').innerHTML=`<div class="card pkg-setup-card"><div class="pkg-setup-icon">${componentIcon('i-container')}</div><div class="pkg-setup-copy"><span class="eyebrow">组件仓库</span><h3>暂未发现 Docker 安装包</h3><p class="sub">${repoErr?esc(repoErr):'当前签名组件仓库中没有 Docker 归档。刷新仓库或检查组件仓库配置后再试。'}</p><div class="row-actions" style="margin-top:16px"><button class="btn" onclick="refreshPackages().then(()=>loadApps())">刷新组件仓库</button><button class="btn" onclick="loadApps()">重新检测</button></div></div></div>`;
    }
    return;
  }
  if(deploy) deploy.disabled=false; if(images) images.disabled=false;
  const apps = r.items || [];
  if(!apps.length){
    $('#apps-page').innerHTML = `<div class="card empty-state"><div class="empty-state-icon">${componentIcon('i-container')}</div><h3>还没有容器应用</h3><p class="sub">Docker 引擎已就绪。可以从镜像部署第一个应用，端口、卷与沙箱策略会在部署时一并配置。</p><div class="row-actions"><button class="btn primary" onclick="showCreateApp()">部署第一个应用</button><button class="btn" onclick="showImages()">管理镜像</button></div></div>`;
    return;
  }
  $('#apps-page').innerHTML='<div class="card table-card">'+table(['名称','镜像','状态','端口','沙箱','操作'],apps.map(a=>[esc(a.name),`<span class="code">${esc(a.image)}</span>`,stateTag(a.status?.state||'unknown'),(a.ports||[]).map(p=>`${p.host}→${p.container}/${p.protocol||'tcp'}`).join('<br>'),a.sandbox_enabled?`${tag('沙箱开启','ok')}<div class="sub">PID ${a.pids_limit}${a.memory_mb?' · '+a.memory_mb+' MiB':''}${a.cpu_limit?' · '+esc(a.cpu_limit)+' 核':''}${a.read_only?' · 只读根文件系统':''}</div>`:tag('沙箱关闭','warn'),`<div class="row-actions"><button class="btn sm" onclick="appAct(${js(a.id)},'start')">启动</button><button class="btn sm" onclick="appAct(${js(a.id)},'stop')">停止</button><button class="btn sm" onclick="appAct(${js(a.id)},'restart')">重启</button><button class="btn sm" onclick="showAppSandbox(${js(a)})">沙箱</button><button class="btn sm" onclick="showAppLogs(${js(a.id)},${js(a.name)})">日志</button><button class="btn sm danger" onclick="deleteApp(${js(a.id)},${js(a.name)})">删除</button></div>`]),'暂无托管应用')+'</div>'; }catch(e){$('#apps-page').innerHTML=`<div class="empty">${esc(e.message)}</div>`} }
window.loadApps=loadApps;
window.showCreateApp=()=>modal('部署 Docker 应用',`<div class="form-row"><div><label>应用名称</label><input id="ap-name" placeholder="nginx"></div><div><label>镜像</label><input id="ap-image" placeholder="nginx:latest"></div></div><label>端口映射（每行一个，格式 宿主机端口:容器端口[/tcp]）</label><textarea id="ap-ports" rows="3" placeholder="8080:80/tcp"></textarea><label>卷映射（每行一个，格式 宿主路径:容器路径[:ro]，宿主路径限 /mnt 或 /system-data）</label><textarea id="ap-vols" rows="3" placeholder="/mnt/tank/web:/usr/share/nginx/html"></textarea><label>环境变量（每行 KEY=VALUE）</label><textarea id="ap-env" rows="3"></textarea><div class="form-row"><div><label>重启策略</label><select id="ap-restart"><option>unless-stopped</option><option>always</option><option>on-failure</option><option>no</option></select></div><div><label>部署后立即启动</label><select id="ap-start"><option value="1">是</option><option value="0">否</option></select></div></div><h3 style="margin-top:16px">应用权限沙箱</h3><div class="form-row"><div><label>启用沙箱限制</label><select id="ap-sandbox"><option value="1">启用（去除全部 capabilities、no-new-privileges、/tmp noexec）</option><option value="0">关闭</option></select></div><div><label>根文件系统</label><select id="ap-ro"><option value="0">可写容器层</option><option value="1">只读（--read-only）</option></select></div><div><label>进程数上限</label><input id="ap-pids" type="number" min="16" max="65536" value="256"></div><div><label>内存 MiB（0 不限）</label><input id="ap-mem" type="number" min="0" max="262144" value="0"></div><div><label>CPU 核（0 不限）</label><input id="ap-cpu" type="number" min="0" max="64" step="0.1" value="0"></div></div><div class="form-actions"><button class="btn primary" onclick="doCreateApp()">部署</button></div>`);
window.doCreateApp=async()=>{ const ports=$('#ap-ports').value.split('\n').map(s=>s.trim()).filter(Boolean).map(s=>{const [hp,rest]=s.split(':'); const [cp,proto]=rest.split('/'); return {host:Number(hp),container:Number(cp),protocol:proto||'tcp'};}); const volumes=$('#ap-vols').value.split('\n').map(s=>s.trim()).filter(Boolean).map(s=>{const p=s.split(':'); return {source:p[0],target:p[1],readonly:p[2]==='ro'};}); const env={}; $('#ap-env').value.split('\n').map(s=>s.trim()).filter(Boolean).forEach(s=>{const i=s.indexOf('=');if(i>0)env[s.slice(0,i)]=s.slice(i+1);}); try{await api('/apps',{method:'POST',body:{name:field('ap-name'),image:field('ap-image'),ports,volumes,env,restart_policy:field('ap-restart'),start:field('ap-start')==='1',sandbox_enabled:field('ap-sandbox')==='1',read_only:field('ap-ro')==='1',pids_limit:Number(field('ap-pids')||256),memory_mb:Number(field('ap-mem')||0),cpu_limit:field('ap-cpu')&&field('ap-cpu')!=='0'?field('ap-cpu'):''}});closeModal();toast('应用已部署','ok');loadApps();}catch(e){showErr(e)} };
window.appAct=async(id,act)=>{try{await api(`/apps/${id}/${act}`,{method:'POST'});toast('操作完成','ok');loadApps();}catch(e){showErr(e)}};
window.deleteApp=async(id,name)=>{if(!await uiConfirm('删除应用 '+name+'？容器将被移除。'))return;try{await api('/apps/'+id,{method:'DELETE'});toast('已删除','ok');loadApps();}catch(e){showErr(e)}};
window.showAppLogs=async(id,name)=>{try{const r=await api(`/apps/${id}/logs?lines=300`);modal('日志 · '+name,`<pre class="log">${esc(r.logs||r.text||'')}</pre>`);}catch(e){showErr(e)}};
window.showImages=async()=>{try{const r=await api('/apps/images'); modal('Docker 镜像',`<div class="toolbar"><input id="img-ref" placeholder="拉取镜像，如 redis:7"><button class="btn sm primary" onclick="pullImage()">拉取</button></div>`+table(['镜像','标签','ID','大小','操作'],(r.items||[]).map(i=>[esc(i.repository||i.name||i.image||'-'),esc(i.tag||'-'),`<span class="code">${esc((i.id||'').slice(0,16))}</span>`,fmtBytes(i.size),`<button class="btn sm danger" onclick="removeImage(${js(i.id)})">删除</button>`]),'暂无镜像'));}catch(e){showErr(e)}};
window.pullImage=async()=>{const image=field('img-ref'); if(!image)return; toast('正在拉取 '+image+'…'); try{await api('/apps/images/pull',{method:'POST',body:{image}});toast('镜像拉取完成','ok');showImages();}catch(e){showErr(e)}};
window.removeImage=async id=>{if(!await uiConfirm('删除该镜像？'))return;try{await api('/apps/images/'+encodeURIComponent(id),{method:'DELETE'});toast('已删除','ok');showImages();}catch(e){showErr(e)}};

// ---------- VMs ----------
VIEWS.vms = async () => { setView(header('虚拟机','<button class="btn sm primary" onclick="showCreateVm()">创建虚拟机</button>')+'<div id="vms-page">加载中…</div>', loadVms); };
async function loadVms(){ try{ const [r,isos]=await Promise.all([api('/vms'),api('/vms/isos')]); const isosHtml=(isos.items||[]).length?`<div class="card" style="margin-top:14px"><h3>可用 ISO</h3>${table(['名称','路径','大小','操作'],(isos.items||[]).map(i=>[esc(i.name),`<span class="code">${esc(i.path)}</span>`,fmtBytes(i.size),`<button class="btn sm danger" onclick="deleteIso(${js(i.path)})">删除</button>`]))}<div class="toolbar" style="margin-top:10px"><input id="vm-iso-up" type="file" accept=".iso"><button class="btn sm primary" onclick="uploadIso()">上传 ISO</button><span class="sub">ISO 将保存到 /var/lib/libvirt/images/isos/ 下</span></div></div>`:''; $('#vms-page').innerHTML=(r.kvm_available?`<div class="card stat" style="margin-bottom:14px"><span class="label">KVM 状态</span> ${tag('硬件虚拟化可用','ok')}</div>`:`<div class="card" style="margin-bottom:14px">${tag('KVM 不可用（未安装或未开启虚拟化）','warn')}</div>`)+table(['名称','CPU/内存/磁盘','ISO','网络','状态','控制台','操作'],(r.items||[]).map(v=>[esc(v.name),`${v.vcpus} vCPU / ${v.memory_mb} MB / ${v.disk_gb} GB`,`<span class="code">${esc(v.iso_path||'-')}</span>`,esc(v.network),stateTag(v.state),v.vnc_port?`<span class="code">127.0.0.1:${v.vnc_port}</span>`:'-',`<div class="row-actions">${v.state==='running'?`<button class="btn sm" onclick="vmAct(${js(v.id)},'shutdown')">关机</button><button class="btn sm" onclick="vmAct(${js(v.id)},'destroy')">强制停止</button><button class="btn sm" onclick="vmAct(${js(v.id)},'reboot')">重启</button>`:`<button class="btn sm" onclick="vmAct(${js(v.id)},'start')">启动</button>`}<button class="btn sm" onclick="showVmSnaps(${js(v.id)},${js(v.name)})">快照</button><button class="btn sm danger" onclick="deleteVm(${js(v.id)},${js(v.name)})">删除</button></div>`]),'暂无虚拟机')+isosHtml; }catch(e){$('#vms-page').innerHTML=`<div class="empty">${esc(e.message)}</div>`} }
window.loadVms=loadVms;
let vmWizCaps={}; window.vmWizStep=1;
window.vmWizGo=n=>{ window.vmWizStep=Math.max(1,Math.min(5,n)); document.querySelectorAll('.vm-step-panel').forEach(el=>el.classList.toggle('is-active',Number(el.dataset.step)===vmWizStep)); document.querySelectorAll('.vm-step-btn').forEach(el=>{const on=Number(el.dataset.step)===vmWizStep; el.classList.toggle('is-active',on); el.setAttribute('aria-current',on?'step':'false');}); const prev=$('#vm-wiz-prev'), nextBtn=$('#vm-wiz-next'), submit=$('#vm-wiz-submit'); if(prev) prev.style.display=vmWizStep>1?'':'none'; if(nextBtn) nextBtn.style.display=vmWizStep<5?'':'none'; if(submit) submit.style.display=vmWizStep===5?'':'none'; vmWizSummary(); };
window.vmWizSummary=()=>{ const el=$('#vm-wiz-summary'); if(!el) return; const v=id=>($('#'+id)?.value||'').trim(); const os=v('vm-ostype'); const osName={linux:'Linux',windows:'Windows',windows11:'Windows 11',bsd:'BSD',other:'其他'}[os]||os; const tpm=$('#vm-tpm'); el.innerHTML=`<div><span>名称</span><b>${esc(v('vm-name')||'未命名')}</b></div><div><span>系统</span><b>${esc(osName)}</b></div><div><span>计算</span><b>${esc(v('vm-cpu')||'1')} vCPU / ${esc(v('vm-mem')||'512')} MiB</b></div><div><span>存储</span><b>${esc(v('vm-disk')||'0')} GiB · qcow2 · virtio</b></div><div><span>网络</span><b>${esc(v('vm-net')||'default')}</b></div><div><span>高级</span><b>${esc((v('vm-firmware')||'uefi').toUpperCase())} · TPM ${tpm&&tpm.checked?'2.0（已启用）':'未启用（默认）'}</b></div>`; };
window.showCreateVm=async()=>{ try{ const [isos,caps]=await Promise.all([api('/vms/isos'),api('/vms/host/capabilities').catch(()=>({}))]); vmWizCaps=caps||{}; const swtpm=vmWizCaps.tpm2===true; const memLimit=Number(vmWizCaps.memory_limit_mb||0)||4096; const vcpuMax=Number(vmWizCaps.vcpus||0)||16; modal('创建虚拟机',`<div class="vm-wizard"><nav class="vm-wizard-steps" aria-label="创建步骤"><button type="button" class="vm-step-btn is-active" data-step="1" onclick="vmWizGo(1)"><i>1</i>基础</button><button type="button" class="vm-step-btn" data-step="2" onclick="vmWizGo(2)"><i>2</i>计算</button><button type="button" class="vm-step-btn" data-step="3" onclick="vmWizGo(3)"><i>3</i>存储</button><button type="button" class="vm-step-btn" data-step="4" onclick="vmWizGo(4)"><i>4</i>网络</button><button type="button" class="vm-step-btn" data-step="5" onclick="vmWizGo(5)"><i>5</i>高级</button></nav><div class="vm-wizard-body"><div class="vm-wizard-fields"><section class="vm-step-panel is-active" data-step="1"><h4>基础</h4><div class="form-grid"><label>名称<input id="vm-name" placeholder="ubuntu-server" autocomplete="off"></label><label>OS 类型<select id="vm-ostype" onchange="vmWizSummary()"><option value="linux">Linux</option><option value="windows">Windows</option><option value="windows11">Windows 11</option><option value="bsd">BSD</option><option value="other">其他</option></select></label></div><label>安装 ISO（可选）</label><select id="vm-iso"><option value="">无（空盘）</option>${isos.items.map(i=>`<option value="${esc(i.path)}">${esc(i.name)}</option>`).join('')}</select><p class="sub" id="vm-os-hint">Windows 11 通常会建议 UEFI 与 TPM 2.0，但两者均为可选项，不会强制启用。</p></section><section class="vm-step-panel" data-step="2"><h4>计算</h4><div class="form-grid"><label>vCPU（1–${vcpuMax}）<input id="vm-cpu" type="number" value="2" min="1" max="${vcpuMax}" oninput="vmWizSummary()"></label><label>内存 MiB（上限 ${memLimit}）<input id="vm-mem" type="number" value="2048" min="256" max="${Math.max(memLimit,256)}" oninput="vmWizSummary()"></label><label>CPU 模式<select id="vm-cpumode"><option value="host-passthrough">host-passthrough（性能优先）</option><option value="host-model">host-model（兼容优先）</option></select></label><label>机型<select id="vm-machine"><option value="q35">q35（推荐）</option><option value="i440fx">i440fx</option></select></label></div></section><section class="vm-step-panel" data-step="3"><h4>存储</h4><div class="form-grid"><label>系统盘容量 GiB<input id="vm-disk" type="number" value="20" min="1" max="4096" oninput="vmWizSummary()"></label></div><p class="sub">系统盘使用 qcow2 + virtio，路径由 LINAS 管理。磁盘剩余空间不足时创建会被阻止。</p></section><section class="vm-step-panel" data-step="4"><h4>网络</h4><div class="form-grid"><label>libvirt 网络<input id="vm-net" value="default" oninput="vmWizSummary()"></label></div><p class="sub">默认使用 NAT 网络 default；也可填写已创建的桥接网络名称。</p></section><section class="vm-step-panel" data-step="5"><h4>高级</h4><div class="form-grid"><label>固件<select id="vm-firmware" onchange="vmWizSummary()"><option value="uefi">UEFI</option><option value="bios">BIOS</option></select></label></div><div class="check-grid"><label class="check-line"><input type="checkbox" id="vm-tpm" ${swtpm?'':'disabled'} onchange="vmWizSummary()"><span>可选：TPM 2.0 模拟器${swtpm?'（需要 swtpm）':'（宿主机缺少 swtpm，已禁用）'}</span></label><label class="check-line"><input type="checkbox" id="vm-auto"><span>宿主机启动后自动启动</span></label><label class="check-line"><input type="checkbox" id="vm-start" checked><span>创建后立即启动</span></label></div><p class="sub">${swtpm?'TPM 2.0 默认不启用，仅按需勾选。':'宿主机未提供 swtpm：可继续创建不使用 TPM 的虚拟机，不影响普通创建流程。'}</p></section></div><aside class="vm-wizard-summary"><h4>配置摘要</h4><div class="vm-summary-list" id="vm-wiz-summary"></div><p class="sub">${vmWizCaps.kvm===false?'当前主机未检测到 /dev/kvm，创建时后端会拒绝。':'创建后可在虚拟机选择“高级治理 → 扩展配置”继续调整固件、TPM 与直通。'}</p></aside></div><div class="form-actions vm-wizard-actions"><button type="button" class="btn" id="vm-wiz-prev" style="display:none" onclick="vmWizGo(vmWizStep-1)">上一步</button><button type="button" class="btn" id="vm-wiz-next" onclick="vmWizGo(vmWizStep+1)">下一步</button><button type="button" class="btn primary" id="vm-wiz-submit" style="display:none" onclick="doCreateVm()">创建虚拟机</button></div></div>`); vmWizGo(1); }catch(e){showErr(e)} };
window.doCreateVm=async()=>{ try{ const name=($('#vm-name')?.value||'').trim(); if(!/^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$/.test(name)) throw new Error('名称需以字母或数字开头，仅允许字母、数字、-、_，最长 40 字符'); const vcpus=Number($('#vm-cpu')?.value||0), mem=Number($('#vm-mem')?.value||0), disk=Number($('#vm-disk')?.value||0); if(!Number.isInteger(vcpus)||vcpus<1||vcpus>64) throw new Error('vCPU 需为 1–64 的整数'); if(!Number.isInteger(mem)||mem<256) throw new Error('内存至少 256 MiB'); if(!Number.isInteger(disk)||disk<1) throw new Error('磁盘容量至少 1 GiB'); if(vmWizCaps.vcpus&&vcpus>vmWizCaps.vcpus) throw new Error('vCPU 不能超过宿主机可用核数 '+vmWizCaps.vcpus); if(vmWizCaps.memory_limit_mb&&mem>vmWizCaps.memory_limit_mb) throw new Error('内存超过 80% 宿主机建议上限 '+vmWizCaps.memory_limit_mb+' MiB'); if(($('#vm-tpm')?.checked)&&vmWizCaps.tpm2===false) throw new Error('宿主机缺少 swtpm，无法启用 TPM 2.0；可不启用 TPM 继续创建'); await api('/vms',{method:'POST',body:{name,vcpus,memory_mb:mem,disk_gb:disk,iso_path:($('#vm-iso')?.value||''),network:($('#vm-net')?.value||'default').trim()||'default',os_type:$('#vm-ostype')?.value||'linux',firmware:$('#vm-firmware')?.value||'uefi',machine:$('#vm-machine')?.value||'q35',cpu_mode:$('#vm-cpumode')?.value||'host-passthrough',tpm:!!$('#vm-tpm')?.checked,autostart:!!$('#vm-auto')?.checked,start:!!$('#vm-start')?.checked}}); closeModal(); toast('虚拟机已创建','ok'); (typeof loadVms2==='function'?loadVms2():loadVms()); }catch(e){showErr(e)} };

window.vmAct=async(id,action)=>{if(action==='destroy'&&!await uiConfirm('强制停止可能丢失数据，继续？'))return;try{await api(`/vms/${id}/action`,{method:'POST',body:{action}});toast('已执行','ok');loadVms();}catch(e){showErr(e)}};
window.deleteVm=async(id,name)=>{if(!await uiConfirm('删除虚拟机 '+name+' 及其磁盘？'))return;try{await api('/vms/'+id,{method:'DELETE'});toast('已删除','ok');loadVms();}catch(e){showErr(e)}};
window.uploadIso=async()=>{ const f=$('#vm-iso-up')?.files?.[0]; if(!f) return toast('请选择 ISO 文件','err'); if(!/\.iso$/i.test(f.name)) return toast('文件必须以 .iso 结尾','err'); try{ toast('正在上传 ISO…','info'); const res=await fetch('/api/v1/vms/isos/upload/'+encodeURIComponent(f.name),{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/octet-stream'},body:f}); const d=await res.json().catch(()=>({})); if(!res.ok) throw new Error(errText(d)); toast('ISO 已上传','ok'); loadVms(); }catch(e){showErr(e)} };
window.deleteIso=async path=>{ if(!await uiConfirm('删除该 ISO 文件？')) return; try{ await api('/vms/isos/delete',{method:'POST',body:{path}}); toast('ISO 已删除','ok'); loadVms(); }catch(e){showErr(e)} };
window.showVmSnaps=async(id,name)=>{try{const r=await api(`/vms/${id}/snapshots`); const items=(r.items||r.snapshots||[]).map(s=>String(s.name||s)); modal('虚拟机快照 · '+name,`<div class="toolbar"><input id="vms-name" placeholder="快照名称"><label class="sub"><input type="checkbox" id="vms-quiesce"> 可选：尝试 guest-agent 静默冻结（需客户机内已安装并运行 agent）</label><button class="btn sm primary" onclick="doVmSnap(${js(id)},${js(name)})">创建</button></div><p class="sub">每台虚拟机最多 16 个快照。回滚前需先停止虚拟机，输入快照名确认后执行。</p>`+table(['快照','操作'],items.map(sn=>[`<span class="code">${esc(sn)}</span>`,`<div class="row-actions"><button class="btn sm" onclick="showVmRollback(${js(id)},${js(name)},${js(sn)})">回滚</button><button class="btn sm danger" onclick="delVmSnap(${js(id)},${js(name)},${js(sn)})">删除</button></div>`]),'暂无快照'));}catch(e){showErr(e)}};
window.doVmSnap=async(id,name)=>{try{await api(`/vms/${id}/snapshots`,{method:'POST',body:{name:field('vms-name'),quiesce:!!$('#vms-quiesce')?.checked}});toast('快照已创建','ok');showVmSnaps(id,name);}catch(e){showErr(e)}};
window.showVmRollback=(id,name,snap)=>{ modal('回滚虚拟机快照 · '+name, `<p class="sub">将把虚拟机 <b>${esc(name)}</b> 回滚到快照 <b>${esc(snap)}</b>。回滚前会自动尝试创建 <span class="code">pre_restore_*</span> 安全快照；回滚操作不可撤销。</p><label>确认文本（请输入快照名称）</label><input id="vm-rb-confirm" autocomplete="off" placeholder="${esc(snap)}"><label class="check-line"><input type="checkbox" id="vm-rb-skip"><span>若无法创建安全快照，接受风险并继续回滚</span></label><div class="form-actions"><button class="btn danger" onclick="doVmRollback(${js(id)},${js(name)},${js(snap)})">确认回滚</button></div>`); };
window.doVmRollback=async(id,name,snap)=>{ const confirm=field('vm-rb-confirm'); if(confirm!==snap) return toast('请输入快照名称以确认', 'err'); try{ const r=await api(`/vms/${id}/snapshots/${encodeURIComponent(snap)}/rollback`,{method:'POST',body:{confirm,accept_no_pre_restore:!!$('#vm-rb-skip')?.checked}}); toast(r.pre_restore?`已回滚到 ${snap}，安全快照 ${r.pre_restore}`:`已回滚到 ${snap}`, 'ok'); showVmSnaps(id,name); if(typeof loadVms2==='function') loadVms2(); else loadVms(); }catch(e){ if(e.data&&e.data.code==='LINAS-VM-PRE-RESTORE-FAILED'){ $('#vm-rb-skip').checked=true; showErr(e); } else showErr(e); } };
window.delVmSnap=async(id,name,snap)=>{ if(!await uiConfirm('确定删除快照 '+snap+'？')) return; try{ await api(`/vms/${id}/snapshots/${encodeURIComponent(snap)}`,{method:'DELETE'}); toast('快照已删除','ok'); showVmSnaps(id,name); }catch(e){showErr(e)} };
// ---------- Downloads ----------
VIEWS.downloads = async () => { setView(header('下载器','<button class="btn sm primary" onclick="showAddDownload()">新建下载</button>')+'<div class="card"><div id="dl-page">加载中…</div></div>', loadDownloads); };
async function loadDownloads(){ try{ const [r,ds]=await Promise.all([api('/downloads'),api('/files/datasets')]); window._DLDS=ds.items||[]; if(!r.available){$('#dl-page').innerHTML='<div class="empty">下载服务（aria2）当前不可用</div>';return;} const st=r.stats||{}; $('#dl-page').innerHTML=`<div class="toolbar"><span class="sub">活动中 ${st.active||0} · 等待 ${st.waiting||0} · 已完成 ${st.stopped||0} · 下载速度 ${fmtBytes(st.download_speed)}/s</span></div>`+table(['文件名','状态','进度','速度','操作'],(r.items||[]).map(d=>{const pct=d.total_length?Math.round(d.completed_length/d.total_length*100):0; return [`<div>${esc((d.filename||'').split('/').pop()||d.gid)}</div><div class="sub">${esc((d.uris||[])[0]||'')}</div>`,stateTag(d.status),`${pct}%<div class="bar"><i style="width:${pct}%"></i></div>` ,fmtBytes(d.download_speed)+'/s',`<div class="row-actions"><button class="btn sm" onclick="dlAct('pause',${js(d.gid)})">暂停</button><button class="btn sm" onclick="dlAct('unpause',${js(d.gid)})">继续</button><button class="btn sm danger" onclick="dlAct('remove',${js(d.gid)})">移除</button></div>`]; }),'暂无下载任务'); }catch(e){$('#dl-page').innerHTML=`<div class="empty">${esc(e.message)}</div>`} }
window.loadDownloads=loadDownloads;
window.showAddDownload=()=>modal('新建下载',`<label>下载 URL</label><input id="dl-url" placeholder="https://..."><label>保存数据集</label><select id="dl-ds">${(window._DLDS||[]).map(d=>`<option value="${esc(d.id)}">${esc(d.name)}</option>`).join('')}</select><label>保存子路径（可选）</label><input id="dl-path" placeholder="downloads"><label>文件名（可选）</label><input id="dl-fn"><div class="form-actions"><button class="btn primary" onclick="doAddDownload()">开始下载</button></div>`);
window.doAddDownload=async()=>{try{await api('/downloads',{method:'POST',body:{url:field('dl-url'),dataset_id:field('dl-ds'),path:field('dl-path'),filename:field('dl-fn')||null}});closeModal();toast('已加入下载队列','ok');loadDownloads();}catch(e){showErr(e)}};
window.dlAct=async(action,gid)=>{try{await api('/downloads/action',{method:'POST',body:{action,gid}});toast('已执行','ok');loadDownloads();}catch(e){showErr(e)}};

// ---------- Backup ----------
const BK_TARGETS_TABLE = t => table(['名称','类型','配置','创建时间','操作'],(t.items||[]).map(x=>[esc(x.name),tag(x.kind,'info'),`<span class="code">${esc(JSON.stringify(x.config))}</span>`,fmtDate(x.created_at),`<div class="row-actions"><button class="btn sm" onclick="showTargetSnaps(${js(x.id)},${js(x.name)})">快照</button><button class="btn sm danger" onclick="delBackupTarget(${js(x.id)})">删除</button></div>`]),'暂无备份目标');
const BK_JOBS_TABLE = j => table(['名称','目标','数据集','计划','保留份数','最近运行','状态','操作'],(j.items||[]).map(x=>[esc(x.name),esc(x.target_name||x.target_id),(x.dataset_ids||[]).length+' 个',`<span class="code">${esc(x.schedule||'手动')}</span>`,x.retention_keep_last,fmtDate(x.last_run_at),x.last_status?stateTag(x.last_status):'—',`<div class="row-actions"><button class="btn sm primary" onclick="runBackupJob(${js(x.id)},${js(x.name)})">立即备份</button><button class="btn sm" onclick="showBackupRuns(${js(x.id)},${js(x.name)})">运行记录</button><button class="btn sm" onclick="showRestore(${js(x.id)},${js(x)})">恢复</button><button class="btn sm danger" onclick="delBackupJob(${js(x.id)})">删除</button></div>`]),'暂无备份任务');
async function loadBackup(){ try{ const [t,j]=await Promise.all([api('/backup/targets'),api('/backup/jobs')]); window._BKT=t.items||[]; const tb=$('#bk-targets'), jb=$('#bk-jobs'); if(tb) tb.innerHTML=BK_TARGETS_TABLE(t); if(jb) jb.innerHTML=BK_JOBS_TABLE(j); }catch(e){ const html=`<div class="empty">${esc(e.message)}</div>`; const tb=$('#bk-targets'), jb=$('#bk-jobs'); if(tb) tb.innerHTML=html; if(jb) jb.innerHTML=html; } }
window.loadBackup=loadBackup;
VIEWS.backup = async () => { setView(header('备份目标','<button class="btn sm primary" onclick="showCreateBackupTarget()">新建备份目标</button>')+'<div class="card"><h3>备份目标（restic 仓库）</h3><div id="bk-targets"><div class="empty">加载中…</div></div></div>', loadBackup); };
VIEWS.backup__jobs = async () => { setView(header('备份任务','<button class="btn sm primary" onclick="showCreateBackupJob()">新建备份任务</button>')+'<div class="card"><h3>备份任务</h3><div id="bk-jobs"><div class="empty">加载中…</div></div></div>', loadBackup); };
VIEWS.backup__restore = async () => { setView(header('恢复作业','')+'<div id="bk-page"><div class="empty">加载中…</div></div>', ()=>bkLoadRestore().catch(e=>{ const el=$('#bk-page'); if(el) el.innerHTML=`<div class="card"><div class="empty">加载失败：${esc(e.message)}</div></div>`; })); };
VIEWS.backup__verify = async () => { setView(header('校验演练','')+'<div id="bk-page"><div class="empty">加载中…</div></div>', ()=>bkLoadVerify().catch(e=>{ const el=$('#bk-page'); if(el) el.innerHTML=`<div class="card"><div class="empty">加载失败：${esc(e.message)}</div></div>`; })); };
if(typeof window.navReplaceWithGroup==='function') window.navReplaceWithGroup('backup','备份与恢复',[['backup','备份目标'],['backup__jobs','备份任务'],['backup__restore','恢复作业'],['backup__verify','校验演练']]);
window.showCreateBackupTarget=()=>modal('新建备份目标',`<div class="form-row"><div><label>名称</label><input id="bt-name" placeholder="每周备份"></div><div><label>类型</label><select id="bt-kind" onchange="bkKindFields()"><option value="local">本地 / 外接目录</option><option value="usb">USB 目录</option><option value="s3">S3 兼容对象存储</option><option value="sftp">SFTP</option><option value="webdav">WebDAV</option></select></div></div><div id="bt-fields"></div><label>仓库加密密码（至少 8 位）</label><input id="bt-pass" type="password"><label class="acc-check"><input id="bt-offsite" type="checkbox"><span>标记为异地副本（3-2-1 必须至少一个异地副本）</span></label><label class="acc-check"><input id="bt-immutable" type="checkbox"><span>不可变副本（本地/USB 备份后 chattr +i 锁定；S3 需桶级 Object Lock）</span></label><label class="acc-check"><input id="bt-offline" type="checkbox"><span>离线可插拔副本（仅本地/USB；未挂载时拒绝写入）</span></label><div class="form-actions"><button class="btn primary" onclick="doCreateBackupTarget()">创建目标</button></div>`);
window.bkKindFields=()=>{ const k=field('bt-kind'); const html = k==='local'||k==='usb' ? `<label>仓库目录（必须位于 /system-data、/mnt 或 /media 下）</label><input id="bt-path" placeholder="/mnt/tank/backups/linas">` : k==='s3' ? `<div class="form-row"><div><label>Endpoint</label><input id="bt-endpoint" placeholder="https://s3.example.com"></div><div><label>Bucket</label><input id="bt-bucket"></div><div><label>路径前缀</label><input id="bt-path" placeholder="linas"></div></div><div class="form-row"><div><label>Access Key ID</label><input id="bt-ak"></div><div><label>Secret Access Key</label><input id="bt-sk" type="password"></div></div>` : k==='sftp' ? `<div class="form-row"><div><label>主机</label><input id="bt-host"></div><div><label>端口</label><input id="bt-port" type="number" value="22"></div><div><label>用户</label><input id="bt-user"></div><div><label>远端路径</label><input id="bt-path" placeholder="/backups/linas"></div></div><label>SSH 私钥路径（可选）</label><input id="bt-key" placeholder="/system-data/keys/backup_id_ed25519">` : `<div class="form-row"><div><label>URL</label><input id="bt-url" placeholder="https://dav.example.com/remote.php/dav/files/user"></div><div><label>用户名</label><input id="bt-user"></div></div><div class="form-row"><div><label>密码</label><input id="bt-webpass" type="password"></div><div><label>远端路径</label><input id="bt-path" placeholder="linas-backups"></div></div>`; $('#bt-fields').innerHTML=html; };
window.doCreateBackupTarget=async()=>{ const k=field('bt-kind'); let config={}; if(k==='local'||k==='usb') config={path:field('bt-path')}; else if(k==='s3') { const p=field('bt-path'); config={endpoint:field('bt-endpoint'),bucket:field('bt-bucket'),path:p||null,access_key_id:field('bt-ak'),secret_access_key:$('#bt-sk').value}; } else if(k==='sftp') { const p=field('bt-port'); config={host:field('bt-host'),port:p?Number(p):22,user:field('bt-user'),path:field('bt-path'),ssh_key_path:field('bt-key')||null}; } else config={url:field('bt-url'),user:field('bt-user'),password:$('#bt-webpass').value,path:field('bt-path')}; try{await api('/backup/targets',{method:'POST',body:{name:field('bt-name'),kind:k,config,password:$('#bt-pass').value,offsite:checked('bt-offsite'),immutable:checked('bt-immutable'),offline:checked('bt-offline')}});closeModal();toast('备份目标已创建','ok');loadBackup();}catch(e){showErr(e)} };
window.showCreateBackupJob=async()=>{ try{ const ds=await api('/files/datasets'); const targets=window._BKT||(await api('/backup/targets')).items||[]; modal('新建备份任务',`<div class="form-row"><div><label>任务名称</label><input id="bj-name" placeholder="每日备份"></div><div><label>备份目标</label><select id="bj-target">${targets.map(t=>`<option value="${esc(t.id)}">${esc(t.name)}</option>`).join('')}</select></div></div><label>备份数据集（按住 Ctrl 多选）</label><select id="bj-ds" multiple size="5" style="height:auto">${(ds.items||[]).map(d=>`<option value="${esc(d.id)}">${esc(d.name)}</option>`).join('')}</select><div class="form-row"><div><label>Cron 计划（5 段，留空手动）</label><input id="bj-cron" placeholder="0 3 * * *"></div><div><label>保留最近 N 份</label><input id="bj-keep" type="number" value="7" min="1"></div></div><label>排除模式（每行一个，如 *.tmp）</label><textarea id="bj-excl" rows="2"></textarea><div class="form-actions"><button class="btn primary" onclick="doCreateBackupJob()">创建任务</button></div>`); }catch(e){showErr(e)} };
window.doCreateBackupJob=async()=>{const ds=[...$('#bj-ds').selectedOptions].map(o=>o.value); try{await api('/backup/jobs',{method:'POST',body:{name:field('bj-name'),target_id:field('bj-target'),dataset_ids:ds,excludes:$('#bj-excl').value.split('\n').map(s=>s.trim()).filter(Boolean),schedule:field('bj-cron'),retention_keep_last:Number(field('bj-keep')||7),enabled:true}});closeModal();toast('任务已创建','ok');loadBackup();}catch(e){showErr(e)}};
window.runBackupJob=async(id,name)=>{if(!await uiConfirm('立即执行备份任务 '+name+'？'))return;try{await api(`/backup/jobs/${id}/run`,{method:'POST'});toast('备份已启动','ok');}catch(e){showErr(e)}};
window.showBackupRuns=async(id,name)=>{try{const r=await api(`/backup/jobs/${id}/runs`);modal('运行记录 · '+name,table(['开始','结束','状态','仓库快照','错误','操作'],(r.items||[]).map(x=>[fmtDate(x.started_at),fmtDate(x.finished_at),stateTag(x.status),`<span class="code">${esc((x.snapshot_id||'-').slice(0,16))}</span>`,`<span class="sub">${esc(x.error||'')}</span>`,['queued','running'].includes(x.status)?`<button class="btn sm danger" onclick="run(async()=>{ if(!await uiConfirm('取消该备份运行？')) return; await api('/backup/runs/${encodeURIComponent(x.id)}/cancel',{method:'POST',body:{}}); toast('取消请求已发送','ok'); showBackupRuns(${js(id)},${js(name)}); })">取消</button>`:'-']),'暂无运行记录'));}catch(e){showErr(e)}};
window.showRestore=async(id,job)=>{ try{
  const snapsRes=await api(`/backup/targets/${job.target_id}/snapshots`); const ds=await api('/files/datasets');
  const snaps=snapsRes.items||[]; const dsItems=(ds.items||[]).filter(d=>(job.dataset_ids||[]).includes(d.id));
  window._BK_PC=null;
  modal('从备份恢复（检查 → 执行）', `<div class="form-row"><div><label>1. 恢复点（快照）</label><select id="bk-rs-snap">${snaps.map(s=>`<option value="${esc(s.id||s.short_id)}">${esc((s.short_id||s.id||'').slice(0,12))} · ${fmtDate(s.time)}</option>`).join('')}</select></div>
    <div><label>2. 目标数据集（仅任务来源）</label><select id="bk-rs-ds">${dsItems.map(d=>`<option value="${esc(d.id)}">${esc(d.name)} · ${esc(d.mount_path)}</option>`).join('')}</select></div></div>
    <div class="form-row"><div><label>目标子路径（留空恢复至数据集根；禁止系统路径与 .linas-*）</label><input id="bk-rs-sub" placeholder="restore"></div><div><label>冲突策略</label><select id="bk-rs-conflict"><option value="rename">重命名（默认，不覆盖）</option><option value="skip">跳过已有文件</option><option value="overwrite">覆盖（旧文件备份到 restore_overwrites/作业ID）</option></select></div></div>
    <label class="acc-check"><input id="bk-rs-verify" type="checkbox" checked><span>恢复后逐文件校验 SHA-256（写入临时文件校验通过后原子替换）</span></label>
    <div class="toolbar" style="margin-top:10px"><label style="flex:1;min-width:180px">3. 浏览恢复点路径</label><input id="bk-rs-q" placeholder="搜索路径（最多返回 200 项）"><button class="btn sm" onclick="bkBrowseRestore(${js(id)})">浏览</button><button class="btn sm" onclick="bkSelectAllBrowse()">全选当前</button></div>
    <div id="bk-browse-list" class="acc-browse"><div class="sub">未选择内容时恢复数据集路径下全部内容。可先浏览勾选具体文件或目录。</div></div>
    <div id="bk-rs-err" class="sub" style="color:var(--danger)"></div>
    <div class="toolbar" style="margin-top:10px"><button class="btn primary" onclick="bkPrecheckRestore(${js(id)})">开始恢复前检查</button><span class="sub">本检查只读，不会修改任何文件；生成 10 分钟有效的 precheck_token</span></div>
    <div id="bk-rs-precheck"></div>`);
  if(!snaps.length) $('#bk-rs-snap').innerHTML='<option value="">仓库中没有恢复点</option>';
}catch(e){showErr(e)} };
window.bkBrowseRestore=async(id)=>{ const snap=field('bk-rs-snap'), ds=field('bk-rs-ds'); if(!snap) return toast('未选择恢复点','err'); const el=$('#bk-browse-list'); el.innerHTML='<div class="empty">读取恢复点中…</div>'; try{ const qs=new URLSearchParams({dataset_id:ds,q:field('bk-rs-q')}); const r=await api(`/backup/jobs/${id}/snapshots/${encodeURIComponent(snap)}/browse?${qs}`); window._BK_BROWSE=r.items||[]; el.innerHTML=r.items?.length?`<div class="sub" style="margin-bottom:6px">共 ${r.total} 项${r.truncated?'，仅显示前 200 项，请搜索缩小范围':''}</div>`+r.items.map((x,i)=>`<label class="acc-browse-row"><input type="checkbox" class="bk-br-item" value="${esc(x.path)}"><span class="code">${esc(x.path)}</span><span class="sub">${x.type==='dir'?'目录':fmtBytes(x.size||0)}</span></label>`).join(''):'<div class="empty">恢复点中没有匹配的路径</div>'; }catch(e){ el.innerHTML=`<div class="empty">${esc(e.message)}</div>`; } };
window.bkSelectAllBrowse=()=>{ const items=window._BK_BROWSE||[]; $$('.bk-br-item').forEach(cb=>{ cb.checked=true; }); if(!items.length) toast('请先浏览恢复点','err'); };
window.bkRestoreParams=()=>({snapshot:field('bk-rs-snap'),dataset_id:field('bk-rs-ds'),target_subpath:field('bk-rs-sub'),include:$$('.bk-br-item:checked').map(x=>x.value),conflict_policy:field('bk-rs-conflict'),verify_checksum:checked('bk-rs-verify')});
window.bkPrecheckRestore=async(id)=>{ const body=window.bkRestoreParams(); const errEl=$('#bk-rs-err'), box=$('#bk-rs-precheck'); errEl.textContent=''; if(!body.snapshot) return toast('未选择恢复点','err'); if(!body.dataset_id) return toast('未选择目标数据集','err'); box.innerHTML='<div class="empty">正在检查恢复点、计算空间与冲突摘要…</div>'; try{
  const r=await api(`/backup/jobs/${id}/restore/precheck`,{method:'POST',body});
  window._BK_PC={token:r.precheck_token,expires:Date.parse(r.expires_at)||(Date.now()+600000),params:JSON.stringify(body),report:r};
  const conflicts=(r.conflicts_sample||[]);
  box.innerHTML=`<section class="card" style="margin-top:10px"><div class="toolbar"><h3>检查报告</h3>${r.enough_space?tag('空间充足','ok'):tag('空间不足','err')}</div><div class="kv"><div class="k">恢复点文件</div><div>${r.files_total??0} 个 · ${fmtBytes(r.total_bytes||0)}</div><div class="k">新增 / 冲突文件</div><div>${r.files_new??0} 个新增 · ${r.files_conflict??0} 个冲突（策略 ${esc(body.conflict_policy)}）</div><div class="k">需要空间（1.1×新增 + 重命名临时开销）</div><div>${fmtBytes(r.required_bytes||0)}</div><div class="k">当前可用</div><div>${fmtBytes(r.free_bytes||0)}</div><div class="k">检查令牌有效期</div><div data-bk-pc-deadline="${esc(r.expires_at||'')}">10:00</div><div class="k">目标摘要</div><div class="code">${esc(String(r.target_digest||'').slice(0,24))}</div></div>${r.same_filesystem_warning?`<p class="sub" style="color:var(--warning)">${tag('注意','warn')} ${esc(r.same_filesystem_note||'备份仓库与恢复目标位于同一文件系统')}</p>`:''}${conflicts.length?`<h3 style="margin-top:10px">冲突样本（最多 ${conflicts.length} 条）</h3><div class="list">${conflicts.map(c=>`<div class="list-item"><div class="name"><span class="code">${esc(typeof c==='string'?c:(c.path||c.rel_path||''))}</span>${c&&c.reason?`<div class="sub">${esc(c.reason)}</div>`:''}</div></div>`).join('')}</div>`:''}<h3 style="margin-top:12px">4. 输入管理员密码并执行</h3><div class="form-row"><div><label>当前账户密码（执行前身份复核）</label><input id="bk-rs-pass" type="password" autocomplete="current-password"></div></div>${r.enough_space?'':'<p class="sub" style="color:var(--danger)">目标空间不足，请先释放空间或更改目标后重新检查。</p>'}<div class="form-actions"><button class="btn primary" ${r.enough_space?'':'disabled'} onclick="bkSubmitRestore(${js(id)})">执行恢复</button></div></section>`;
  clearInterval(window._BK_PC_TIMER); window._BK_PC_TIMER=setInterval(()=>{ const el=$('[data-bk-pc-deadline]'); if(!el) return; const left=Math.max(0,Math.floor((window._BK_PC.expires-Date.now())/1000)); el.textContent=left>0?`${Math.floor(left/60)}:${String(left%60).padStart(2,'0')}`:'已过期，请重新检查'; if(!left) clearInterval(window._BK_PC_TIMER); },1000);
}catch(e){ box.innerHTML=''; errEl.textContent=(e.code?e.code+'：':'')+(e.message||String(e)); } };
window.bkSubmitRestore=async(id)=>{ const body=window.bkRestoreParams(); const errEl=$('#bk-rs-err'); errEl.textContent=''; const pc=window._BK_PC; if(!pc) return toast('请先开始恢复前检查','err'); if(JSON.stringify(body)!==pc.params){ errEl.textContent='检查参数已变更，请重新开始恢复前检查'; return; } if(Date.now()>pc.expires){ errEl.textContent='检查结果已过期（10 分钟），请重新检查'; return; } const pass=field('bk-rs-pass'); if(!pass){ errEl.textContent='请输入当前账户密码'; return; } const conflicts=pc.report.files_conflict??0; if(body.conflict_policy==='overwrite' && !await uiConfirm('覆盖策略会替换目标中已有同名文件（旧文件会备份到 restore_overwrites），继续？')) return; if(conflicts>0 && body.conflict_policy!=='skip' && !await uiConfirm('检查发现 '+conflicts+' 个同名冲突，将按“'+body.conflict_policy+'”策略处理，确认执行？')) return; const payload={...body,precheck_token:pc.token,current_password:pass}; try{ const r=await api(`/backup/jobs/${id}/restore-jobs`,{method:'POST',body:payload}); closeModal(); clearInterval(window._BK_PC_TIMER); toast('恢复任务已创建并启动'+(r.pre_restore_snapshot?'（已创建恢复前快照）':''),'ok'); window.go && window.go('backup__restore'); }catch(e){ errEl.textContent=(e.code?e.code+'：':'')+(e.message||String(e)); } };

async function bkLoadRestore(silent){
  const r=await api('/backup/restore-jobs');
  const rows=(r.items||[]).map(x=>[`<b>${esc(x.job_name||x.job_id)}</b><div class="sub">${fmtDate(x.created_at)}${x.attempt>1?` · 第 ${x.attempt} 次尝试`:''} · 操作者 ${esc(x.created_by_name||x.created_by||'—')}</div>`,`${esc(x.dataset_name||x.dataset_id)}${x.target_subpath?' / '+esc(x.target_subpath):''}<div class="sub code">${esc((x.snapshot_id||'').slice(0,12))}</div>`,x.status==='running'?tag('运行中','info'):x.status==='success'?tag('成功','ok'):x.status==='canceled'?tag('已取消','warn'):tag('失败','err'),`${x.restored_files||0} 个 · ${fmtBytes(x.restored_bytes||0)}<div class="sub">跳过 ${x.skipped_files||0} · 失败 ${x.failed_files||0}${x.owner_remapped?` · 属主回退 ${x.owner_remapped}`:''}${x.acl_stripped?` · 移除失效权限规则 ${x.acl_stripped}`:''}</div>`,esc(x.conflict_policy),x.status==='running'?`<button class="btn sm danger" onclick="bkCancelRestore(${js(x.id)})">取消</button>`:`<div class="row-actions"><button class="btn sm" onclick="bkShowRestoreDetail(${js(x.id)})">详情</button>${x.failed_files>0?`<button class="btn sm" onclick="bkDownloadFailed(${js(x.id)},'csv')">失败清单 CSV</button>`:''}${x.status==='failed'||x.status==='canceled'?`<button class="btn sm primary" onclick="bkRetryRestore(${js(x.id)})">重试失败项</button>`:''}</div>`]);
  $('#bk-page').innerHTML=`<section class="card"><div class="toolbar"><h3>恢复作业</h3><span class="sub">恢复先写入数据集内临时目录 .linas-restore-&lt;id&gt;，校验后再移动到目标；已恢复文件在中断后保留</span></div>${table(['任务','目标','状态','结果','冲突策略','操作'],rows,'暂无恢复作业；可在“备份任务”中点击“从备份恢复”')}</section>`;
  if((r.items||[]).some(x=>x.status==='running') && typeof bkSchedulePoll==='function') bkSchedulePoll();
}
window.bkLoadRestore=bkLoadRestore;
window.bkCancelRestore=async(id)=>{ try{ await api(`/backup/restore-jobs/${id}/cancel`,{method:'POST'}); toast('已请求取消恢复','ok'); bkLoadRestore(); }catch(e){showErr(e)} };
window.bkRetryRestore=async(id)=>{ if(!await uiConfirm('创建新的恢复作业，仅重试上次失败/未完成的文件？')) return; try{ await api(`/backup/restore-jobs/${id}/retry`,{method:'POST'}); toast('重试恢复已启动','ok'); bkLoadRestore(); }catch(e){showErr(e)} };
window.bkShowRestoreDetail=async(id)=>{ try{ const x=await api(`/backup/restore-jobs/${id}`); const failed=(x.failed_items||[]).map(f=>`<div class="list-item"><div class="name"><span class="code">${esc(f.path)}</span><div class="sub">${esc(f.error)}</div></div></div>`).join(''); modal('恢复作业详情',`<div class="kv"><div class="k">状态</div><div>${x.status==='failed'&&/interrupted/i.test(x.error||'')?tag('已中断（interrupted）','warn'):stateTag(x.status)}</div><div class="k">操作者</div><div>${esc(x.created_by_name||x.created_by||'—')}</div><div class="k">恢复文件</div><div>${x.restored_files} 个 · ${fmtBytes(x.restored_bytes)}</div><div class="k">跳过 / 失败</div><div>${x.skipped_files} / ${x.failed_files}</div><div class="k">恢复前快照（保留 7 天）</div><div class="code">${esc(x.pre_restore_snapshot||'—')}</div><div class="k">属主映射回退</div><div>${x.owner_remapped||0} 个文件（原用户不存在，归 Owner 并写入 user.linas.orig_owner）</div><div class="k">移除失效权限规则</div><div>${x.acl_stripped||0} 条</div><div class="k">目标摘要</div><div class="code">${esc(x.target_digest||'—')}</div><div class="k">完成时间</div><div>${x.finished_at?fmtDate(x.finished_at):'—'}</div><div class="k">错误</div><div>${esc(x.error||'—')}</div></div>${failed?`<div class="toolbar" style="margin-top:14px"><h3>失败文件（最多显示 200 条）</h3><button class="btn sm" onclick="bkDownloadFailed(${js(id)},'csv')">下载 CSV</button><button class="btn sm" onclick="bkDownloadFailed(${js(id)},'json')">下载 JSON</button></div>${failed}`:''}<div class="form-actions"><button class="btn primary" onclick="closeModal()">关闭</button></div>`); }catch(e){showErr(e)} };
window.bkDownloadFailed=async(id,fmt)=>{ try{ const res=await fetch(`/api/v1/backup/restore-jobs/${encodeURIComponent(id)}/failed-items?format=${fmt}`,{credentials:'same-origin'}); if(!res.ok){ let d={}; try{ d=await res.json(); }catch(_){} throw new Error(d.message||d.error||('HTTP '+res.status)); } const blob=await res.blob(); const a=document.createElement('a'); a.href=URL.createObjectURL(blob); a.download=`restore-failed-${id}.${fmt}`; a.click(); setTimeout(()=>URL.revokeObjectURL(a.href),1500); }catch(e){ showErr(e); } };

async function bkLoadVerify(silent){
  const [jobs,r]=await Promise.all([api('/backup/jobs'),api('/backup/verify-reports')]);
  const byJob=new Map(); for(const x of (r.items||[])){ if(!byJob.has(x.job_id)) byJob.set(x.job_id,[]); byJob.get(x.job_id).push(x); }
  const rows=(jobs.items||[]).map(j=>{ const reps=byJob.get(j.id)||[]; const last=reps[0]; const quick=reps.find(x=>x.mode==='quick'||x.mode==='subset5'||x.mode==='full'); const drill=reps.find(x=>x.mode==='drill'); const running=reps.find(x=>x.status==='running');
    return [`<b>${esc(j.name)}</b>`,`${esc(j.target_name||j.target_id)}`,quick?`${stateTag(quick.status)}<div class="sub">${esc(quick.mode)} · ${fmtDate(quick.created_at)}</div>`:'尚未校验',drill?`${stateTag(drill.status)}<div class="sub">${fmtDate(drill.created_at)}</div>`:'尚未演练',`<div class="row-actions" style="flex-wrap:wrap">${running?tag('校验中…','info'):`<button class="btn sm" onclick="bkVerify(${js(j.id)},'quick')">快速校验</button><button class="btn sm" onclick="bkVerify(${js(j.id)},'subset5')">抽样 5%</button><button class="btn sm" onclick="bkVerify(${js(j.id)},'full')">完整校验</button><button class="btn sm primary" onclick="bkVerify(${js(j.id)},'drill')">恢复演练</button>`}<button class="btn sm" onclick="bkVerifyHistory(${js(j.id)},${js(j.name)})">报告</button></div>`]
  });
  const recent=table(['任务','模式','结果','对象数 / 数据比例','恢复成功 / 失败','耗时','摘要'],(r.items||[]).slice(0,20).map(x=>[esc(x.job_name||x.job_id),esc(x.mode),x.status==='running'?tag('运行中','info'):x.status==='success'?tag('成功','ok'):x.status==='warning'?tag('警告','warn'):tag('失败','err'),`${x.checked_objects||0} 个 · ${x.data_read_pct||0}%`,`${x.restored_ok||0} / ${x.restored_failed||0}`,x.duration_ms?`${(x.duration_ms/1000).toFixed(1)} s`:'—',`<span class="sub">${esc(x.summary||'')}</span>`]),'暂无校验报告');
  $('#bk-page').innerHTML=`<section class="card"><div class="toolbar"><h3>任务校验与恢复演练</h3><span class="sub">快速校验只读元数据；抽样 5% 读取部分数据块；完整校验读取全部数据块；恢复演练从恢复点抽取最多 20 个文件校验内容</span></div>${table(['任务','目标','最近数据校验','最近恢复演练','操作'],rows,'暂无备份任务')}</section><section class="card" style="margin-top:14px"><h3>最近报告</h3>${recent}</section>`;
  if((r.items||[]).some(x=>x.status==='running') && typeof bkSchedulePoll==='function') bkSchedulePoll();
}
window.bkLoadVerify=bkLoadVerify;
window.bkVerify=async(id,mode)=>{ if(mode==='full' && !await uiConfirm('完整校验会读取全部数据块并可能降低备份速度，且需要较长时间。继续？')) return; try{ const r=await api(`/backup/jobs/${id}/verify`,{method:'POST',body:{mode}}); toast('校验已开始','ok'); bkLoadVerify(); }catch(e){showErr(e)} };
window.bkVerifyHistory=async(id,name)=>{ try{ const r=await api(`/backup/jobs/${id}/verify-reports`); modal('校验报告 · '+name,table(['时间','模式','结果','对象 / 比例','缺失 / 校验值错误','恢复成功 / 失败','耗时','摘要'],(r.items||[]).map(x=>[fmtDate(x.created_at),esc(x.mode),x.status==='running'?tag('运行中','info'):stateTag(x.status),`${x.checked_objects||0} · ${x.data_read_pct||0}%`,`${x.missing_blobs||0} / ${x.hash_errors||0}`,`${x.restored_ok||0} / ${x.restored_failed||0}`,x.duration_ms?`${(x.duration_ms/1000).toFixed(1)} s`:'—',`<div class="sub">${esc(x.summary||'')}</div>${(x.failed_files||[]).map(f=>`<div class="sub code">${esc(f.path||f)}: ${esc(f.error||'')}</div>`).join('')}`]),'暂无校验报告')); }catch(e){showErr(e)} };

// ---------- 实时事件流（SSE） ----------
let _linasEventSource = null;
function linasOfflineBanner(show, text){
  let el=document.getElementById('linas-offline-banner');
  if(!el && show){ el=document.createElement('div'); el.id='linas-offline-banner'; el.className='offline-banner'; el.setAttribute('role','status'); document.body.appendChild(el); }
  if(el){ el.textContent=text||'实时连接中断，正在重连，写操作已暂停'; el.classList.toggle('hidden', !show); }
}
window.closeEventStream = () => { try{ _linasEventSource?.close(); }catch(_){} _linasEventSource=null; window._LINAS_OFFLINE=false; linasOfflineBanner(false); };
window.initEventStream = () => {
  if(APP_MODE || !window.EventSource) return;
  if(_linasEventSource) return;
  try {
    const es=new EventSource('/api/v1/events'); _linasEventSource=es;
    es.onopen=()=>{ window._LINAS_OFFLINE=false; linasOfflineBanner(false); };
    es.onerror=()=>{ window._LINAS_OFFLINE=true; linasOfflineBanner(true, '实时连接中断，正在重连，写操作已暂停'); };
    es.addEventListener('linas', ev=>{
      let v=null; try{ v=JSON.parse(ev.data); }catch(_){ return; }
      if(!v || v.type==='hello') return;
      window.dispatchEvent(new CustomEvent('linas-event',{detail:v}));
      if(typeof v.action==='string' && v.action.startsWith('backup.')){
        if(String(CURRENT).startsWith('backup') && typeof REFRESH==='function') { try{ REFRESH(); }catch(_){} }
      }
      if(v.action==='security.alert.created' || v.action==='alert.created') toast('新的系统告警','err');
    });
  } catch(_){ /* EventSource unavailable: polling remains active */ }
};
