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
const fmtBytes = n => { n = Number(n)||0; const u=['B','KB','MB','GB','TB','PB']; let i=0; while(n>=1024&&i<u.length-1){n/=1024;i++} return (i?n.toFixed(1):n)+' '+u[i]; };
const fmtDate = s => s ? String(s).replace('T',' ').replace(/\.\d+Z?$/,'').replace(/Z$/,'') : '—';
const fmtUptime = s => { s=Number(s)||0; const d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60); return (d?d+'天 ':'')+h+'小时 '+m+'分'; };
const tag = (text, cls='') => `<span class="tag ${esc(cls)}">${esc(text)}</span>`;
const stateTag = s => { const m={active:'ok',success:'ok',ok:'ok',pass:'ok',running:'warn',degraded:'warn',warn:'warn',failed:'err',fail:'err',critical:'err',fatal:'err'}; return tag(s, m[s]||'info'); };
let ME = null, CURRENT = 'dashboard', REFRESH = null;
const NAV_ICONS = {
  dashboard:'i-home', alerts:'i-bell', files:'i-folder', shares:'i-share', storage:'i-hard-drive',
  mounts:'i-server', iscsi:'i-database', versions:'i-history', seek:'i-image', backup:'i-archive',
  videos:'i-film', photos:'i-image', music:'i-music', apps:'i-container', compose:'i-layers', vms:'i-monitor', downloads:'i-download',
  network:'i-globe', ddns:'i-key', users:'i-users', directory:'i-server', security:'i-shield', hardware:'i-cpu',
  audit:'i-audit', tasks:'i-clock', logs:'i-terminal', ops:'i-settings', account:'i-user', sync:'i-cloud', k8s:'i-layers', ai:'i-sparkles', bandwidth:'i-activity', remote:'i-key',
  replication:'i-copy'
};
const NAV = [
  ['section','概览'],['dashboard','仪表盘'],['alerts','告警中心'],
  ['section','数据'],['files','文件管理'],['shares','共享服务'],['sync','同步与远程'],['storage','存储管理'],['mounts','外接与远程挂载'],['iscsi','iSCSI 存储'],['versions','同步与版本'],['backup','备份恢复'],['replication','存储复制'],
  ['section','影音'],['videos','影视'],['photos','相册'],['music','音乐'],
  ['section','应用'],['seek','素材库 Seek'],['apps','Docker 应用'],['compose','应用中心'],['vms','虚拟机'],['k8s','Kubernetes'],['ai','AI 与 OCR'],['downloads','下载器'],
  ['section','网络'],['network','网络与防火墙'],['bandwidth','带宽管理'],['remote','远程访问'],['ddns','DDNS 与证书'],
  ['section','系统'],['account','个人账户'],['users','用户与组'],['directory','目录服务'],['security','安全中心'],['hardware','硬件与电源'],['audit','审计日志'],['tasks','定时任务'],['logs','系统运维'],['ops','更新与运行模式']
];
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
  [/用户|成员|账户|口令|密钥/, 'i-user'], [/用户组|分组|群组/, 'i-users'],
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
function modal(title, html) {
  const backdrop = $('#modal'), titleEl = $('#modal-title'), body = $('#modal-body');
  if (!backdrop || !titleEl || !body) return;
  if (backdrop.classList.contains('hidden')) _linasModalPrev = document.activeElement;
  titleEl.textContent = title; body.innerHTML = html; backdrop.classList.remove('hidden');
  associateLabels(body);
  requestAnimationFrame(() => {
    const headBtn = backdrop.querySelector('.modal-head button');
    const first = focusableIn(body)[0] || headBtn;
    (first || headBtn)?.focus();
  });
}
window.closeModal = () => {
  const backdrop = $('#modal'); if (!backdrop || backdrop.classList.contains('hidden')) return;
  backdrop.classList.add('hidden');
  const prev = _linasModalPrev; _linasModalPrev = null;
  if (prev && document.contains(prev)) { try { prev.focus(); } catch (_) {} }
};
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
function errText(p) { if(!p) return '请求失败'; let s=p.title||p.message||'请求失败'; if(p.detail) s+='：'+p.detail; const fe=Array.isArray(p.field_errors)?p.field_errors:(Array.isArray(p.errors)?p.errors:[]); if(fe.length) s+='；'+fe.map(e=>`${e.field||''} ${e.reason||e.message||e.detail||''}`.trim()).join('；'); if(p.code) s+=`（${p.code}）`; return s; }
async function api(path, opts={}) {
  const method=String(opts.method||'GET').toUpperCase();
  if(window._LINAS_OFFLINE && method!=='GET') throw new Error('实时连接中断，正在重连，写操作已暂停');
  const init = {method, headers:{...opts.headers}, credentials:'same-origin'};
  const consoleToken=sessionStorage.getItem('linas_console'); if(consoleToken) init.headers['X-Linas-Console']=consoleToken;
  if(opts.body !== undefined && !(opts.body instanceof Blob) && typeof opts.body !== 'string') { init.headers['Content-Type']='application/json'; init.body=JSON.stringify(opts.body); }
  else if(opts.body !== undefined) init.body=opts.body;
  if(opts.raw) return fetch('/api/v1'+path, init);
  let res;
  try { res = await fetch('/api/v1'+path, init); } catch(e) { throw new Error('无法连接到 LINAS 服务'); }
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
    if(window._LINAS_SETUP.storage_ready === false && !sessionStorage.getItem('linas.storage.skip') && (ME.capabilities || []).includes('storage.manage')) return renderStorageSetup();
  }
  renderShell();
  if(!APP_MODE) initAccountPreferences();
  initEventStream();
}
function authShell(inner) { $('#app').innerHTML = `<div class="auth-wrap"><div class="auth-card">${inner}</div></div>`; }
function setupBrand() { return `<div class="setup-brand"><span class="brand-mark" aria-hidden="true"><svg viewBox="0 0 32 32" fill="none"><path d="M6 8.5 16 3l10 5.5v15L16 29 6 23.5z" stroke="currentColor" stroke-width="1.8"/><path d="M11 12.5h10M11 17h10M11 21.5h6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><circle cx="23" cy="21.5" r="1.5" fill="currentColor"/></svg></span><div><b>LINAS</b><span>私有云桌面</span></div></div>`; }
function setupSvg(name) { return `<svg class="setup-icon" aria-hidden="true"><use href="/icons.svg#${name}"></use></svg>`; }
function setupSteps(active) {
  const items = [['owner','所有者账户','身份与口令'],['verify','登录','管理员登录'],['storage','存储池','磁盘与冗余']];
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
  const l=$('#s-pass-level'); if(l) l.textContent = !v ? '口令强度' : score<=1 ? '较弱' : score===2 ? '一般' : score===3 ? '较强' : '很强';
};
window.setupEye = (id, btn) => { const i=$('#'+id); if(!i) return; const show=i.type==='password'; i.type=show?'text':'password'; if(btn){ btn.setAttribute('aria-pressed', String(show)); btn.setAttribute('aria-label', show?'隐藏口令':'显示口令'); } i.focus(); };
function renderAppSetup() {
  authShell(`<div class="brand"><div class="brand-mark" aria-hidden="true"><svg viewBox="0 0 32 32" fill="none"><path d="M6 8.5 16 3l10 5.5v15L16 29 6 23.5z" stroke="currentColor" stroke-width="1.8"/><path d="M11 12.5h10M11 17h10M11 21.5h6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><circle cx="23" cy="21.5" r="1.5" fill="currentColor"/></svg></div><div><b>LINAS ${esc(APP_LABEL||'应用')}</b><div class="sub">独立应用初始化</div></div></div>
    <h1>创建应用所有者</h1><p class="sub">该账户仅登录 LINAS ${esc(APP_LABEL||'应用')}，与主系统及其他影音应用的账户相互独立。</p>
    <label for="a-user">用户名</label><input id="a-user" placeholder="例如 cinema_owner" autocomplete="username" autofocus>
    <label for="a-name">显示名称</label><input id="a-name" placeholder="例如 家庭放映员">
    <label for="a-pass">口令</label><input id="a-pass" type="password" autocomplete="new-password" placeholder="至少 10 位">
    <label for="a-pass2">确认口令</label><input id="a-pass2" type="password" autocomplete="new-password">
    <div id="a-setup-err" class="setup-error hidden" role="alert"></div>
    <div class="form-actions"><button class="btn primary" id="a-setup-submit" style="width:100%;justify-content:center" onclick="doAppSetup()">创建应用所有者</button></div>`);
}
window.doAppSetup = async () => {
  const user=field('a-user'), name=field('a-name'), pass=$('#a-pass').value, pass2=$('#a-pass2').value;
  const errEl=$('#a-setup-err'); const fail=m=>{ if(errEl){ errEl.textContent=m; errEl.classList.remove('hidden'); } };
  if(!user) return fail('用户名不能为空');
  if(!name) return fail('显示名称不能为空');
  if(!pass) return fail('口令不能为空');
  if(pass!==pass2) return fail('两次口令不一致');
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
  if(!confirm('删除该媒体库及当前应用的索引？原文件仍保留在数据集目录中。')) return;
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
    box.innerHTML=`<div class="table-wrap"><table><thead><tr><th>用户名</th><th>显示名</th><th>角色</th><th>状态</th><th>操作</th></tr></thead><tbody>${items.map(u=>`<tr><td>${esc(u.username)}</td><td>${esc(u.display_name)}</td><td>${esc(u.role==='owner'?'所有者':'成员')}</td><td>${u.status==='active'?tag('启用','ok'):tag('停用','warn')}</td><td>${u.id===ME?.user?.id?'<span class="sub">当前账户</span>':`<button class="btn sm" onclick="appAccToggle(${js(u.id)},${js(u.status==='active')})">${u.status==='active'?'停用':'启用'}</button><button class="btn sm" onclick="appAccReset(${js(u.id)},${js(u.username)})">重置口令</button>${u.role==='owner'?'':`<button class="btn sm danger" onclick="appAccDelete(${js(u.id)},${js(u.username)})">删除</button>`}`}</td></tr>`).join('')}</tbody></table></div>
      <h3 style="margin-top:16px">新建成员账户</h3>
      <div class="grid g3"><div><label for="aa-user">用户名</label><input id="aa-user" placeholder="小写字母开头"></div><div><label for="aa-name">显示名称</label><input id="aa-name"></div><div><label for="aa-pass">初始口令</label><input id="aa-pass" type="password" autocomplete="new-password" placeholder="至少 10 位"></div></div>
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
  const pw = prompt(`为 ${username} 设置新口令（10–128 位）`); if(!pw) return;
  try { await api(`/users/${encodeURIComponent(id)}/password`,{method:'POST',body:{new_password:pw}}); toast('口令已重置，该账户的其他会话已退出','ok'); } catch(e) { showErr(e); }
};
window.appAccDelete = async (id, username) => {
  if(!confirm(`删除应用账户 ${username}？其会话将立即失效。`)) return;
  try { await api(`/users/${encodeURIComponent(id)}`,{method:'DELETE'}); toast('账户已删除','ok'); await appAccLoad(); } catch(e) { showErr(e); }
};

function renderSetup() {
  setupShell('owner', `<div class="setup-head"><span class="setup-kicker">01 / 03 · 所有者账户</span><h1>创建管理员账户</h1><p>拥有设备完整管理权限的本地所有者账户。</p></div>
    <div class="setup-form">
      <div class="setup-field"><label for="s-user">用户名</label><input id="s-user" placeholder="例如 owner" autocomplete="username" autofocus></div>
      <div class="setup-field"><label for="s-name">显示名称</label><input id="s-name" placeholder="例如 家庭管理员"></div>
      <div class="setup-field"><label for="s-pass">口令</label><div class="login-password-wrap"><input id="s-pass" type="password" autocomplete="new-password" placeholder="至少 12 位" oninput="setupPwMeter()"><button class="login-eye" type="button" aria-label="显示口令" aria-pressed="false" onclick="setupEye('s-pass',this)"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#i-eye"></use></svg></button></div></div>
      <div class="setup-meter" aria-live="polite"><span></span><span></span><span></span><span></span><em id="s-pass-level">口令强度</em></div>
      <div class="setup-field"><label for="s-pass2">确认口令</label><input id="s-pass2" type="password" autocomplete="new-password"></div>
      <div id="setup-err" class="setup-error hidden" role="alert"></div>
      <div class="setup-actions"><button class="btn primary" id="setup-submit" onclick="doSetup()">创建所有者账户</button></div>
    </div>`);
}
window.doSetup = async () => {
  const user=field('s-user'), name=field('s-name'), pass=$('#s-pass').value, pass2=$('#s-pass2').value;
  if(!user) { setupErr('用户名不能为空'); $('#s-user').focus(); return; }
  if(!name) { setupErr('显示名称不能为空'); $('#s-name').focus(); return; }
  if(!pass) { setupErr('口令不能为空'); $('#s-pass').focus(); return; }
  if(pass!==pass2) { setupErr('两次口令不一致'); $('#s-pass2').focus(); return; }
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
window.skipStorageSetup = () => { sessionStorage.setItem('linas.storage.skip','1'); toast('已跳过存储池配置'); renderShell(); };
function authOnboardStrip(active) {
  if(!window._LINAS_SETUP || window._LINAS_SETUP.storage_ready !== false) return '';
  const items=[['owner','所有者账户'],['verify','登录'],['storage','存储池']]; const cur=Math.max(0, items.findIndex(x => x[0]===active));
  return `<div class="auth-step-strip">${items.map(([id,label],i) => `<span class="${i<cur?'done':i===cur?'active':''}"><i>${i<cur?'<svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#i-check"></use></svg>':`0${i+1}`}</i>${label}</span>`).join('<b></b>')}</div>`;
}
function showLogin() {
  document.body.classList.remove('app-mode', 'app-standalone');
  const host = window._LINAS_SETUP?.hostname || location.hostname;
  authShell(`${authOnboardStrip('verify')}<div class="brand"><div class="brand-mark" aria-hidden="true"><svg viewBox="0 0 32 32" fill="none"><path d="M6 8.5 16 3l10 5.5v15L16 29 6 23.5z" stroke="currentColor" stroke-width="1.8"/><path d="M11 12.5h10M11 17h10M11 21.5h6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><circle cx="23" cy="21.5" r="1.5" fill="currentColor"/></svg></div><div><b>LINAS</b><div class="sub">${APP_LABEL ? `LINAS ${APP_LABEL} · 独立应用` : '私有云桌面'}</div></div></div>
    <h1>登录</h1><p class="sub">${APP_LABEL ? `登录后进入 LINAS ${APP_LABEL}。` : '访问这台 LINAS 设备。'}</p>
    <label for="l-user">用户名</label><input id="l-user" autocomplete="username" autofocus onkeydown="if(event.key==='Enter')document.getElementById('l-pass').focus()">
    <label for="l-pass">口令</label><div class="login-password-wrap"><input id="l-pass" type="password" autocomplete="current-password" onkeydown="if(event.key==='Enter')doLogin()"><button class="login-eye" type="button" aria-label="显示口令" aria-pressed="false" onclick="toggleLoginPassword()"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#i-eye"></use></svg></button></div>
    <div class="login-remember"><label><input id="l-remember" type="checkbox" style="width:auto;height:auto">记住此设备</label></div>
    <div class="form-actions"><button class="btn primary" style="width:100%;justify-content:center" onclick="doLogin()">登录</button></div>
    <div id="l-sso" class="login-sso"></div>
    <div id="mfa-box" class="hidden"><label for="l-code">验证码</label><input id="l-code" autocomplete="one-time-code" inputmode="numeric" placeholder="6 位动态验证码或恢复码" onkeydown="if(event.key==='Enter')doMfaLogin()"><div class="form-actions"><button class="btn primary" style="width:100%;justify-content:center" onclick="doMfaLogin()">验证并进入</button><button class="btn ghost" id="mfa-passkey-btn" style="display:none;width:100%;justify-content:center" onclick="doPasskeyLogin()">使用通行密钥验证</button><button class="btn ghost" onclick="showLogin()">返回</button></div></div>
    <div class="login-hint" id="l-hint"><span>主机 ${esc(host)} · ${esc(location.origin)}</span><span>${APP_LABEL ? `LINAS ${APP_LABEL}` : '浏览器桌面'}</span></div>`);
  loadSsoLogin();
}
window.loadSsoLogin=async()=>{ try{ const r=await api('/auth/sso/providers',{noAuthRedirect:true}); const items=r.items||[]; const el=$('#l-sso'); if(!el) return; el.innerHTML=items.length?`<div class="login-sep"><span>或使用企业身份登录</span></div>`+items.map(x=>`<a class="btn sso-btn" href="/api/v1/auth/sso/${encodeURIComponent(x.id)}/start"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#i-log-in"></use></svg>使用 ${esc(x.name)} 登录</a>`).join(''):''; }catch(_){ const el=$('#l-sso'); if(el) el.innerHTML=''; } };
window.toggleLoginPassword = () => { const i=$('#l-pass'); if(!i) return; const show=i.type==='password'; i.type=show?'text':'password'; const b=i.parentElement?.querySelector('.login-eye'); b?.setAttribute('aria-pressed',String(show)); b?.setAttribute('aria-label',show?'隐藏口令':'显示口令'); i.focus(); };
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
  authShell(`<h1>双因素认证</h1><p class="sub">管理员已要求绑定 TOTP 身份验证器；默认配置下双因素认证为可选功能。</p><div id="enroll-box"><button class="btn primary" onclick="startTotp()">生成 TOTP 密钥</button></div>`);
  startTotp();
}
window.startTotp = async () => {
  try { const r=await api('/auth/mfa/totp/setup',{method:'POST'}); $('#enroll-box').innerHTML=`<div class="card"><div class="sub">密钥</div><div class="code" style="margin:6px 0;display:block;word-break:break-all">${esc(r.secret)}</div><div class="sub">配置链接</div><a class="code" style="display:block;word-break:break-all;margin:4px 0 10px" href="${esc(r.otpauth_uri)}">${esc(r.otpauth_uri)}</a><label>6 位验证码</label><input id="enroll-code" autocomplete="one-time-code"><div class="form-actions"><button class="btn primary" onclick="enableTotp()">启用双因素认证</button></div></div>`; }
  catch(e){ showErr(e); }
};
window.enableTotp = async () => { const btn=$('#enroll-box button.primary'); if(btn){ btn.disabled=true; btn.textContent='正在启用…'; } try { const r=await api('/auth/mfa/totp/enable',{method:'POST',body:{code:field('enroll-code')}}); modal('恢复码', `<p class="sub">10 个一次性恢复码，关闭后无法再次查看。</p><pre class="log">${esc((r.recovery_codes||[]).join('\n'))}</pre><button class="btn primary" onclick="closeModal();enterApp()">继续进入 LINAS</button>`); } catch(e){ showErr(e); if(btn){ btn.disabled=false; btn.textContent='启用双因素认证'; } } };
window.enterApp = enterApp;
function renderChangePassword(must) {
  authShell(`<h1>${must?'设置新口令':'修改口令'}</h1><p class="sub">${must?'临时口令已失效，需设置新口令。':'当前口令与新口令。'}</p>
    <label>当前口令</label><input id="cp-cur" type="password"><label>新口令</label><input id="cp-new" type="password"><label>确认新口令</label><input id="cp-new2" type="password">
    <div class="form-actions"><button class="btn primary" onclick="doChangePassword()">保存</button><button class="btn ghost" onclick="logout()">退出登录</button></div>`);
}
window.doChangePassword = async () => { if($('#cp-new').value!==$('#cp-new2').value) return toast('两次新口令不一致','err'); try { await api('/account/password',{method:'POST',body:{current_password:$('#cp-cur').value,new_password:$('#cp-new').value}}); toast('口令已修改 · 需重新登录','ok'); showLogin(); }catch(e){showErr(e)} };
window.logout = async () => { closeEventStream(); try{ await api('/auth/logout',{method:'POST',noAuthRedirect:true}); }catch(_){} ME=null; try { sessionStorage.removeItem('linas.storage.skip'); } catch(_) {} showLogin(); };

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
  if (DESKTOP) return renderDesktopShell();
  const role = ME.effective_role?.label || ME.effective_role || '';
  $('#app').innerHTML = `<div class="shell"><aside class="side">
    <div class="brand"><div class="brand-mark" aria-hidden="true"><svg viewBox="0 0 32 32" fill="none"><path d="M6 8.5 16 3l10 5.5v15L16 29 6 23.5z" stroke="currentColor" stroke-width="1.8"/><path d="M11 12.5h10M11 17h10M11 21.5h6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><circle cx="23" cy="21.5" r="1.5" fill="currentColor"/></svg></div><div><b>LINAS</b><div class="sub">NAS 管理台</div></div><button class="btn sm mobile-close" style="margin-left:auto" onclick="toggleMobileNav(false)">完成</button></div>
    <nav id="nav">${NAV.map(([k,l]) => k==='section' ? `<div class="nav-sep">${l}</div>` : `<button class="nav-item" data-k="${k}" onclick="go('${k}')"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#${NAV_ICONS[k]||'i-grid'}"></use></svg><span>${l}</span></button>`).join('')}</nav>
    <div class="side-foot"><button class="account-link" onclick="go('account')"><span class="account-dot">${esc((ME.user?.display_name||ME.user?.username||'?').slice(0,1).toUpperCase())}</span><span>${esc(ME.user?.display_name||ME.user?.username||'')}<small>${esc(role)} · 个人账户</small></span></button><div style="margin-top:8px"><button class="btn sm" onclick="logout()">退出登录</button></div></div>
  </aside><div class="nav-backdrop" id="nav-backdrop" onclick="toggleMobileNav(false)"></div><nav class="mobile-tabs" aria-label="移动端导航">${[['dashboard','i-home','概览'],['files','i-folder','文件'],['storage','i-hard-drive','存储'],['apps','i-container','应用'],['__more','i-menu','更多']].map(([k,ico,l])=>`<button class="mobile-tab${k==='__more'?'':''}" data-k="${k}" ${k==='__more'?'aria-expanded="false" aria-controls="nav"':''} onclick="${k==='__more'?'toggleMobileNav(true)':`go('${k}')`}"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#${ico}"></use></svg><span>${l}</span></button>`).join('')}</nav><main class="main"><div class="topbar"><h2 id="page-title">仪表盘</h2><div class="actions"><button class="user-chip" onclick="go('account')" title="打开个人账户">${esc(ME.user?.display_name||ME.user?.username||'')}</button><button class="btn sm" onclick="reload()">刷新</button><button class="btn sm" onclick="renderChangePassword(false)">修改口令</button></div></div><div id="page"></div></main></div>`;
  if(matchMedia('(max-width:860px)').matches) $('.side')?.setAttribute('aria-hidden','true');
  const k = ((location.hash||'').replace(/^#\/?/,'').split('/')[0]) || 'dashboard';
  go(k==='media' ? 'videos' : (NAV.some(x=>x[0]===k) ? k : 'dashboard'));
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
  const mTabs = $$('.mobile-tab').filter(b=>b.dataset.k!=='__more');
  mTabs.forEach(b=>b.classList.toggle('active', b.dataset.k===k));
  $('.mobile-tab[data-k="__more"]')?.classList.toggle('active', !mTabs.some(b=>b.dataset.k===k));
  const label = NAV.find(x=>x[0]===k)?.[1] || k; const titleEl=$('#page-title'); if(titleEl) titleEl.textContent = label; const dTitle=$('#desktop-win-title'); if(dTitle) dTitle.textContent=label; const dw=$('#desktop-window'); if(dw && k!=='__launcher'){ dw.classList.remove('hidden'); }
  if(APP_MODE && window.parent!==window) window.parent.postMessage({type:'linas-app-route', app:APP_MODE, view:k}, location.origin);
  $('#page').innerHTML = '<div class="empty">加载中…</div>';
  const fn = VIEWS[k]; if(fn) fn().catch(e=>{ $('#page').innerHTML=`<div class="card"><div class="empty">加载失败：${esc(e.message)}</div></div>`; if(e.status===401) showLogin(); });
};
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
    if(shellActions && pageActions){
      const frag=document.createDocumentFragment();
      [...pageActions.children].forEach(el=>{ el.classList.add('page-action'); frag.appendChild(el); });
      shellActions.insertBefore(frag, shellActions.firstChild);
    }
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
  ]), '暂无告警');
}
window.loadAlerts=loadAlerts;
window.alertAck=async id=>{try{await api('/alerts/'+id+'/ack',{method:'POST'});toast('已确认','ok');loadAlerts()}catch(e){showErr(e)}};
window.alertResolve=async id=>{try{await api('/alerts/'+id+'/resolve',{method:'POST'});toast('已标记解决','ok');loadAlerts()}catch(e){showErr(e)}};

// ---------- Files ----------
let FILE = {datasets:[], ds:'', path:'', view:'browse', trash:[], links:[], search:null};
VIEWS.files = async () => {
  setView(header('文件管理','')+`<div class="card"><div class="toolbar"><select id="ds-select" onchange="onDatasetChange()"></select><button class="btn sm" onclick="showNewFolder()">新建文件夹</button><button class="btn sm" onclick="showUpload()">上传文件</button><button class="btn sm" onclick="showNewLink()">创建分享链接</button><button class="btn sm" onclick="showNewFileRequest()">收集文件</button><button class="btn sm" onclick="downloadCurrentDir()">打包下载</button></div><div id="file-main"></div></div>`, loadFiles);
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
window.deleteFile=async(name,isDir)=>{ if(!confirm('确定删除 '+name+'？文件将移入回收站。')) return; const path=FILE.path?FILE.path+'/'+name:name; try{await api('/files/delete',{method:'POST',body:{dataset_id:FILE.ds,path}});toast('已移入回收站','ok');renderFileArea()}catch(e){showErr(e)} };
window.renameItem=(name)=>{ modal('重命名',`<label>新名称</label><input id="rn-name" value="${esc(name)}"><div class="form-actions"><button class="btn primary" onclick="doRename(${js(name)})">保存</button></div>`); };
window.doRename=async(old)=>{ const nn=field('rn-name'); if(!nn) return; const src=FILE.path?FILE.path+'/'+old:old, dst=FILE.path?FILE.path+'/'+nn:nn; try{await api('/files/move',{method:'POST',body:{dataset_id:FILE.ds,from:src,to:dst}});closeModal();toast('已重命名','ok');renderFileArea()}catch(e){showErr(e)} };
window.restoreTrash=async id=>{try{await api('/files/trash/restore',{method:'POST',body:{dataset_id:FILE.ds,trash_id:id}});toast('已恢复','ok');renderFileArea()}catch(e){showErr(e)}};
window.purgeTrash=async id=>{ if(!confirm(id==='*'?'确定清空回收站？此操作不可恢复。':'确定彻底删除该条目？')) return; try{await api('/files/trash/purge',{method:'POST',body:{dataset_id:FILE.ds,trash_id:id}});toast('已清理','ok');renderFileArea()}catch(e){showErr(e)} };
window.showNewLink=()=>modal('创建分享链接',`<label>数据集</label><select id="sl-ds">${FILE.datasets.map(d=>`<option value="${esc(d.id)}">${esc(d.name)}</option>`).join('')}</select><label>相对路径（留空为根目录）</label><input id="sl-path" placeholder="例如 docs/readme.pdf"><div class="form-row"><div><label>权限</label><select id="sl-upload"><option value="0">仅下载</option><option value="1">允许上传</option></select></div><div><label>下载次数上限（0 不限）</label><input id="sl-max" type="number" min="0" value="0"></div></div><div class="form-row"><div><label>口令（可选）</label><input id="sl-pass" type="password"></div><div><label>过期时间（可选）</label><input id="sl-exp" type="datetime-local"></div></div><div class="form-actions"><button class="btn primary" onclick="doCreateLink()">生成链接</button></div>`);
window.doCreateLink=async()=>{ const body={dataset_id:field('sl-ds'),subpath:field('sl-path'),allow_upload:field('sl-upload')==='1',max_downloads:Number(field('sl-max')||0)||null}; if(field('sl-pass')) body.password=$('#sl-pass').value; if(field('sl-exp')) body.expires_at=new Date($('#sl-exp').value).toISOString(); try{const r=await api('/shares/links',{method:'POST',body}); modal('分享链接已创建',`<p>链接：<a href="/s/${esc(r.token)}" target="_blank">https://${esc(location.host)}/s/${esc(r.token)}</a></p>${r.password?'<p class="sub">已设置访问口令</p>':''}<button class="btn primary" onclick="closeModal()">完成</button>`); FILE.view='links'; renderFileArea(); }catch(e){ if(e.data){/*noop*/} try{/*fallback*/}catch(_){}; if(/token/.test(e.message)){ showErr(e); } else showErr(e); } };
window.deleteLink=async id=>{ if(!confirm('确定删除该分享链接？')) return; try{await api('/shares/links/'+id,{method:'DELETE'});toast('已删除','ok');renderFileArea()}catch(e){showErr(e)} };
window.downloadCurrentDir=()=>{ if(!FILE.path) return toast('当前不在子目录','err'); location.href=`/api/v1/files/archive?dataset_id=${encodeURIComponent(FILE.ds)}&path=${encodeURIComponent(FILE.path)}`; };

// ---------- Storage UI lives in storage.js; snapshot dialogs stay here ----------
window.showSnapshots=async(id,name)=>{ try{const [r, pr]=await Promise.all([api(`/storage/datasets/${id}/snapshots`),api('/storage/snapshot-policies?dataset_id='+encodeURIComponent(id))]); const pol=(pr.items||[]).map(p=>[esc(p.name_prefix),esc(p.schedule),String(p.keep),p.enabled?'已启用':'已停用',p.last_run_at?fmtDate(p.last_run_at):'从未',`<div class="row-actions"><button class="btn sm" onclick="doRunSnapPolicy(${js(p.id)},${js(id)},${js(name)})">立即执行</button><button class="btn sm danger" onclick="doDeleteSnapPolicy(${js(p.id)},${js(id)},${js(name)})">删除</button></div>`]); modal('快照 · '+name, `<div class="toolbar"><input id="sn-name" placeholder="快照名称"><input id="sn-immutable" type="number" min="0" max="3650" value="0" placeholder="不可变天数(0 不锁)" style="max-width:150px"><button class="btn sm primary" onclick="doCreateSnapshot(${js(id)})">创建快照</button></div>`+table(['名称','创建时间','不可变保护','操作'],(r.items||[]).map(s=>[esc(s.name),fmtDate(s.created_at),s.immutable?tag('不可变至 '+String(s.immutable_until||'').slice(0,10),'warn'):'<span class="sub">未设置</span>',`<div class="row-actions"><button class="btn sm" onclick="showRollbackSnapshot(${js(id)},${js(name)},${js(s.id)},${js(s.name)})">回滚</button>${s.immutable?`<button class="btn sm" onclick="showReleaseSnapshot(${js(id)},${js(name)},${js(s.id)},${js(s.name)})">释放 WORM</button><button class="btn sm danger" disabled title="需先释放 WORM 锁">删除</button>`:`<button class="btn sm" onclick="showHoldSnapshot(${js(id)},${js(name)},${js(s.id)},${js(s.name)})">设为不可变</button><button class="btn sm danger" onclick="doDeleteSnapshot(${js(id)},${js(s.id)})">删除</button>`}</div>`]),'暂无快照')+`<h3 style="margin-top:18px">计划快照策略</h3><div class="toolbar"><input id="sp-prefix" value="auto" placeholder="前缀"><select id="sp-schedule"><option value="hourly">每小时</option><option value="daily">每天</option><option value="weekly">每周</option><option value="interval:30">每 30 分钟</option></select><input id="sp-keep" type="number" value="7" min="1" max="500" style="width:90px" placeholder="保留数"><input id="sp-immutable" type="number" value="0" min="0" max="3650" style="width:130px" placeholder="不可变天数"><button class="btn sm primary" onclick="doCreateSnapPolicy(${js(id)},${js(name)})">新增策略</button></div>`+table(['前缀','计划','保留','不可变天数','状态','上次执行','操作'],pol.map((row,i)=>[row[0],row[1],row[2],String((pr.items||[])[i]?.immutable_days??0),row[3],row[4],row[5]]),'暂无策略')); }catch(e){showErr(e)} };
window.doCreateSnapPolicy=async(id,name)=>{ try{await api('/storage/snapshot-policies',{method:'POST',body:{dataset_id:id,name_prefix:field('sp-prefix'),schedule:field('sp-schedule'),keep:Number(field('sp-keep')||7),immutable_days:Number(field('sp-immutable')||0),enabled:true}});toast('策略已创建','ok');showSnapshots(id,name)}catch(e){showErr(e)} };
window.doRunSnapPolicy=async(pid,id,name)=>{ try{const r=await api('/storage/snapshot-policies/'+pid+'/run',{method:'POST',body:{}});toast('已创建快照 '+r.snapshot,'ok');showSnapshots(id,name)}catch(e){showErr(e)} };
window.doDeleteSnapPolicy=async(pid,id,name)=>{ if(!confirm('确定删除该快照策略？已生成的快照不会被删除。')) return; try{await api('/storage/snapshot-policies/'+pid,{method:'DELETE'});toast('策略已删除','ok');showSnapshots(id,name)}catch(e){showErr(e)} };
window.doCreateSnapshot=async id=>{ try{await api(`/storage/datasets/${id}/snapshots`,{method:'POST',body:{name:field('sn-name'),immutable_days:Number(field('sn-immutable')||0)}});toast('快照已创建','ok');showSnapshots(id,'');}catch(e){showErr(e)} };
window.showRollbackSnapshot=(ds,dsName,sid,snapName)=>{ modal('回滚快照', `<p class="sub">将把数据集 <b>${esc(dsName)}</b> 回滚到快照 <b>${esc(snapName)}</b>，当前状态会被替换。</p><label>确认文本（输入快照名称）</label><input id="rb-confirm" autocomplete="off"><label><input type="checkbox" id="rb-force"> 强制回滚并销毁该快照之后创建的所有快照（不可恢复）</label><div class="form-actions"><button class="btn danger" onclick="doRollback(${js(ds)},${js(dsName)},${js(sid)})">确认回滚</button></div>`); };
window.doRollback=async(ds,dsName,sid)=>{ const body={confirm:field('rb-confirm'),force:checked('rb-force')}; try{await api(`/storage/snapshots/${encodeURIComponent(sid)}/rollback`,{method:'POST',body});closeModal();toast('已回滚','ok');if(ds) showSnapshots(ds,dsName); else loadStorage();}catch(e){showErr(e)} };
window.doDeleteSnapshot=async(ds,sid)=>{ if(!confirm('确定删除快照？')) return; try{await api('/storage/snapshots/'+sid,{method:'DELETE'});toast('已删除','ok');showSnapshots(ds,'');}catch(e){showErr(e)} };
window.showHoldSnapshot=async(ds,dsName,id,name)=>{ modal('设置 WORM 不可变快照', `<p class="sub">将用 ZFS hold 锁定快照 <b>${esc(name)}</b>。保留期内无法删除，到期后仍需手动释放锁。</p><label>保留天数（1–3650）</label><input id="sh-days" type="number" min="1" max="3650" value="30"><label>确认文本（输入快照名称）</label><input id="sh-confirm" autocomplete="off"><div class="form-actions"><button class="btn primary" onclick="doHoldSnapshot(${js(ds)},${js(dsName)},${js(id)})">设置不可变</button></div>`); };
window.doHoldSnapshot=async(ds,dsName,id)=>{ try{ await api(`/storage/snapshots/${encodeURIComponent(id)}/hold`,{method:'POST',body:{days:Number(field('sh-days')||0),confirm:field('sh-confirm')}}); closeModal(); toast('已设置 WORM 不可变保留','ok'); showSnapshots(ds,dsName); }catch(e){showErr(e)} };
window.showReleaseSnapshot=async(ds,dsName,id,name)=>{ modal('释放 WORM 锁', `<p class="sub">保留期到期后释放快照 <b>${esc(name)}</b> 的不可变锁；释放后恢复删除权限。</p><label>确认文本（输入快照名称）</label><input id="sr-confirm" autocomplete="off"><div class="form-actions"><button class="btn danger" onclick="doReleaseSnapshot(${js(ds)},${js(dsName)},${js(id)})">确认释放</button></div>`); };
window.doReleaseSnapshot=async(ds,dsName,id)=>{ try{ await api(`/storage/snapshots/${encodeURIComponent(id)}/release`,{method:'POST',body:{confirm:field('sr-confirm')}}); closeModal(); toast('WORM 锁已释放','ok'); showSnapshots(ds,dsName); }catch(e){showErr(e)} };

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
window.showCreateShare=async()=>{ try{ const ds=await api('/files/datasets'); modal('新建共享',`<div class="form-row"><div><label>共享名称</label><input id="sh-name" placeholder="documents"></div><div><label>协议</label><select id="sh-proto" onchange="shareProtoChange()"><option value="smb">SMB / Samba</option><option value="nfs">NFS</option><option value="webdav">WebDAV</option><option value="ftp">FTP / FTPS</option><option value="afp">AFP（macOS 文件共享）</option><option value="rsync">rsync 守护进程</option></select><div class="sub" style="margin-top:4px">仅 SMB 支持访客访问；AFP/FTP 使用 LINAS 账户口令，rsync 使用同步的服务凭据。未配置 ACL 的共享默认不对外开放，创建后请在 ACL 中添加授权。</div></div></div><label>数据集</label><select id="sh-ds">${(ds.items||[]).map(d=>`<option value="${esc(d.id)}">${esc(d.name)}</option>`).join('')}</select><label>子路径（可选）</label><input id="sh-sub"><label>备注</label><input id="sh-comment"><div class="form-row"><div><label>权限（WORM 强制只读）</label><select id="sh-ro"><option value="0">读写</option><option value="1">只读</option></select></div><div><label>访客访问</label><select id="sh-guest"><option value="0">不允许（需认证）</option><option value="1">允许（只读）</option></select></div></div><label class="acc-check"><input id="sh-worm" type="checkbox" onchange="shareProtoChange()"><span>WORM 一次性写入不可变（仅 SMB/NFS，创建后不可更改或删除共享；文件写入后 chattr +i 锁定，禁止覆盖/删除/移动/版本恢复）</span></label><div class="form-actions"><button class="btn primary" onclick="doCreateShare()">创建并应用</button></div>`); }catch(e){showErr(e)} };
window.doCreateShare=async()=>{ const proto=field('sh-proto'), name=field('sh-name'), ds=field('sh-ds'); if(!name) return toast('请填写共享名称','err'); if(!ds) return toast('请选择数据集','err'); const guest=proto==='smb'&&field('sh-guest')==='1'; const worm=checked('sh-worm'); if(worm && !['smb','nfs'].includes(proto)) return toast('WORM 仅支持 SMB 或 NFS','err'); try{await api('/shares',{method:'POST',body:{name,protocol:proto,dataset_id:ds,subpath:field('sh-sub'),comment:field('sh-comment'),read_only:worm||field('sh-ro')==='1',guest_ok:guest,worm,enabled:true}});closeModal();toast('共享已创建','ok');loadShares();}catch(e){showErr(e)} };
window.shareProtoChange=()=>{ const proto=field('sh-proto'), guest=$('#sh-guest'), worm=$('#sh-worm'), ro=$('#sh-ro'); if(guest){ const smb=proto==='smb'; guest.disabled=!smb; if(!smb) guest.value='0'; } if(worm){ const allowed=proto==='smb'||proto==='nfs'; worm.disabled=!allowed; if(!allowed) worm.checked=false; } if(ro) ro.disabled=checked('sh-worm'); };
window.toggleShare=async s=>{ try{await api('/shares/'+s.id,{method:'PATCH',body:{enabled:!s.enabled}});toast('已更新','ok');loadShares();}catch(e){showErr(e)} };
window.deleteShare=async(id,name)=>{ if(!confirm('确定删除共享 '+name+'？')) return; try{await api('/shares/'+id,{method:'DELETE'});toast('已删除','ok');loadShares();}catch(e){showErr(e)} };
window.showShareAcls=async(id,name)=>{ try{ const r=await api('/shares'); const sh=(r.items||[]).find(x=>x.id===id); const users=await api('/users?page_size=200'); const isNfs=sh?.protocol==='nfs'; const typeOpts=(isNfs?'<option value="host">主机 / CIDR</option>':'')+'<option value="user">用户</option><option value="group">组</option>'; modal('共享 ACL · '+name, `<p class="sub">未配置 ACL 的共享默认不对外开放。${isNfs?'NFS 必须配置主机或 CIDR 后才能导出；':'请至少添加一个用户或组（SMB 访客只读共享除外）。'}</p><div class="toolbar"><select id="acl-type" onchange="shareAclTypeChange()">${typeOpts}</select><select id="acl-subject">${(users.items||[]).map(u=>`<option value="${esc(u.id)}">${esc(u.username)}</option>`).join('')}</select><input id="acl-host" class="${isNfs?'':'hidden'}" placeholder="192.168.1.0/24 或主机名" style="max-width:220px"><select id="acl-perm"><option value="ro">只读</option><option value="rw">读写</option></select><button class="btn sm primary" onclick="doAddAcl(${js(id)},${js(name)})">添加</button></div>`+table(['主体类型','主体 ID','权限','操作'],((sh?.acl)||[]).map(a=>[esc(a.subject_type),`<span class="code">${esc(a.subject_id)}</span>`,a.permission,`<button class="btn sm danger" onclick="doDeleteAcl(${js(id)},${js(a.id)},${js(name)})">移除</button>`]),'暂无 ACL 条目')); }catch(e){showErr(e)} };
window.shareAclTypeChange=()=>{ const host=field('acl-type')==='host'; $('#acl-subject')?.classList.toggle('hidden',host); $('#acl-host')?.classList.toggle('hidden',!host); };
window.doAddAcl=async(id,name='')=>{ try{ const type=field('acl-type'); const subject=type==='host'?field('acl-host').trim():field('acl-subject'); if(!subject) return toast(type==='host'?'请填写主机或 CIDR':'请选择用户或组','err'); await api(`/shares/${id}/acls`,{method:'POST',body:{subject_type:type,subject_id:subject,permission:field('acl-perm')}});toast('已添加','ok');showShareAcls(id,name);loadShares();}catch(e){showErr(e)} };
window.doDeleteAcl=async(id,acl,name='')=>{ try{await api(`/shares/${id}/acls/${acl}`,{method:'DELETE'});toast('已移除','ok');showShareAcls(id,name);loadShares();}catch(e){showErr(e)} };

// ---------- Network ----------
VIEWS.network = async () => {
  setView(header('网络与防火墙','<button class="btn sm" onclick="showUpnp()">UPnP 映射</button><button class="btn sm" onclick="showDiagnostics()">网络诊断</button>')+`<div class="tabs" id="net-tabs">${['概览与接口','防火墙','端口转发','反向代理','WireGuard','TLS 证书'].map((l,i)=>`<button class="tab ${i===0?'active':''}" onclick="netTab(${i})">${l}</button>`).join('')}</div><div id="net-page"></div>`, ()=>netTab(0));
};
window.netTab = async (i) => { $$('#net-tabs .tab').forEach((t,j)=>t.classList.toggle('active', i===j)); const el=$('#net-page'); el.innerHTML='<div class="empty">加载中…</div>';
  try {
    if(i===0) { const r=await api('/network/overview'); el.innerHTML=`<div class="grid g2">${(r.interfaces||[]).map(iface=>`<div class="card"><h3>${esc(iface.name)} ${iface.carrier?tag('已连接','ok'):tag('未连接','warn')} ${iface.wireless?tag('无线','info'):''}</h3><div class="kv"><div class="k">MAC</div><div>${esc(iface.mac||'-')}</div><div class="k">MTU</div><div>${esc(iface.mtu)}</div><div class="k">速率</div><div>${iface.speed_mbps?esc(iface.speed_mbps)+' Mbps':'-'}</div><div class="k">地址</div><div>${(iface.addresses||[]).map(a=>`${esc(a.family)} ${esc(a.address)}/${esc(a.prefixlen)}`).join('<br>')||'-'}</div><div class="k">流量</div><div>RX ${fmtBytes(iface.rx_bytes)} / TX ${fmtBytes(iface.tx_bytes)}</div><div class="k">模式</div><div>${esc(iface.config?.mode||'dhcp')}</div></div><div class="form-actions"><button class="btn sm" onclick="showEditIface(${js(iface)})">编辑配置</button></div></div>`).join('')}</div><div class="card" style="margin-top:14px"><h3>管理端口</h3><p class="sub">默认 HTTP 7666 · HTTPS 8666</p><div class="toolbar"><input id="mp-http" type="number" min="1024" max="65535" placeholder="HTTP 端口" style="max-width:150px"><input id="mp-https" type="number" min="1024" max="65535" placeholder="HTTPS 端口" style="max-width:150px"><button class="btn sm primary" onclick="saveManagementPorts()">保存端口</button></div><div id="mp-current" class="sub">正在读取当前端口…</div></div><div class="card" style="margin-top:14px" id="net-logical"></div><div class="card" style="margin-top:14px" id="net-wifi"></div><div id="net-trial"></div><div class="card" style="margin-top:14px"><h3>网络重载</h3><p class="sub">主机名：${esc(r.hostname)} · DNS：${esc((r.dns||[]).join(', ')||'-')} · IPv4 转发：${r.ip_forward?'开启':'关闭'}</p><button class="btn" onclick="reloadNetwork()">重新加载网络配置</button></div>`; try { const mp=await api('/network/management-ports'); $('#mp-http').value=mp.http_port; $('#mp-https').value=mp.https_port; $('#mp-current').textContent=`当前：HTTP ${mp.http_port} · HTTPS ${mp.https_port}`; } catch(e) {} await loadNetworkExtras(r.interfaces||[]); }
    else if(i===1) { const [r,mgRaw]=await Promise.all([api('/network/firewall'),api('/network/management-access')]); const mg=mgRaw.settings||mgRaw; el.innerHTML=`<div class="card" style="margin-bottom:14px"><h3>管理入口访问控制</h3><p class="sub">管理端口默认仅允许私网来源（RFC1918、回环、链路本地）。修改后立即重写 nftables；白名单为空时管理端口拒绝所有来源。</p><div class="form-row"><div><label>策略</label><select id="ma-mode"><option value="private_only" ${mg.mode!=='allow_all'?'selected':''}>仅允许白名单网段</option><option value="allow_all" ${mg.mode==='allow_all'?'selected':''}>允许所有来源（不推荐）</option></select></div><div><label>允许来源 CIDR（每行一个，最多 64 个）</label><textarea id="ma-cidrs" rows="3">${esc((mg.cidrs||[]).join('\n'))}</textarea></div></div><div class="form-actions"><button class="btn sm primary" onclick="saveManagementAccess()">保存并应用防火墙</button></div></div><div class="toolbar"><input id="fw-name" placeholder="规则名称"><select id="fw-action"><option value="accept">允许</option><option value="drop">拒绝</option></select><select id="fw-proto"><option value="tcp">TCP</option><option value="udp">UDP</option><option value="any">任意</option></select><input id="fw-port" placeholder="端口或起始端口" style="max-width:130px"><input id="fw-port2" placeholder="结束端口（可选）" style="max-width:130px"><input id="fw-src" placeholder="来源 CIDR（可选）"><button class="btn primary sm" onclick="addFirewall()">添加规则</button></div>`+table(['名称','动作','协议','端口','来源','状态','操作'],(r.items||[]).map(x=>[esc(x.name),stateTag(x.action==='accept'?'允许':'拒绝'),esc(x.protocol),`${x.port_start||''}${x.port_end?'-'+x.port_end:''}`,esc(x.source||'任意'),x.enabled?tag('启用','ok'):tag('停用','warn'),`<button class="btn sm danger" onclick="delFirewall(${js(x.id)})">删除</button>`]),'暂无自定义规则'); }
    else if(i===2) { const r=await api('/network/port-forwards'); el.innerHTML=`<div class="toolbar"><input id="pf-name" placeholder="名称"><select id="pf-proto"><option>tcp</option><option>udp</option></select><input id="pf-ext" type="number" placeholder="外部端口" style="max-width:120px"><input id="pf-ip" placeholder="内网 IP"><input id="pf-int" type="number" placeholder="内部端口" style="max-width:120px"><button class="btn primary sm" onclick="addForward()">添加转发</button></div>`+table(['名称','协议','外部端口','目标','状态','操作'],(r.items||[]).map(x=>[esc(x.name),esc(x.protocol),x.external_port,`${esc(x.internal_ip)}:${x.internal_port}`,x.enabled?tag('启用','ok'):tag('停用','warn'),`<button class="btn sm danger" onclick="delForward(${js(x.id)})">删除</button>`]),'暂无端口转发'); }
    else if(i===3) { const r=await api('/network/proxies'); el.innerHTML=`<div class="toolbar"><input id="px-host" placeholder="域名，如 app.example.com"><input id="px-up" placeholder="上游，如 http://192.168.1.10:8080"><button class="btn primary sm" onclick="addProxy()">添加反向代理</button></div>`+table(['域名','上游','TLS','状态','操作'],(r.items||[]).map(x=>[esc(x.hostname),`<span class="code">${esc(x.upstream)}</span>`,x.tls?tag('HTTPS','ok'):tag('HTTP','warn'),x.enabled?tag('启用','ok'):tag('停用','warn'),`<button class="btn sm danger" onclick="delProxy(${js(x.id)})">删除</button>`]),'暂无反向代理'); }
    else if(i===4) { const r=await api('/network/wireguard'); const c=r.config||{}; el.innerHTML=`<div class="card"><h3>WireGuard 服务端</h3><p class="sub">状态：${r.active?tag('运行中','ok'):tag('未运行','warn')} · 可用工具：${r.available?'是':'否'}</p><div class="form-row"><div><label>启用</label><select id="wg-en"><option value="0" ${!c.enabled?'selected':''}>停用</option><option value="1" ${c.enabled?'selected':''}>启用</option></select></div><div><label>服务端地址（CIDR）</label><input id="wg-addr" value="${esc(c.address||'10.66.0.1/24')}"></div><div><label>监听端口</label><input id="wg-port" type="number" value="${esc(c.listen_port||51820)}"></div></div><label>私钥（留空由服务端生成/保持）</label><textarea id="wg-key" rows="2" placeholder="自动生成">${esc(c.private_key||'')}</textarea><div class="form-actions"><button class="btn" onclick="genWgKey()">生成密钥</button><button class="btn primary" onclick="saveWg()">保存并重启 WireGuard</button></div><h3 style="margin-top:22px">对等端（Peers）</h3><div id="wg-peers">${(c.peers||[]).map((p,i)=>`<div class="card" style="margin-bottom:8px"><div class="form-row"><div><label>名称</label><input id="wg-pn-${i}" value="${esc(p.name||'')}"></div><div><label>公钥</label><input id="wg-pk-${i}" value="${esc(p.public_key||'')}"></div><div><label>AllowedIPs</label><input id="wg-pa-${i}" value="${esc(p.allowed_ips||'')}"></div></div></div>`).join('')||'<div class="sub">暂无对等端</div>'}</div></div>`; }
    else if(i===5) { const r=await api('/network/certificates'); el.innerHTML=`<div class="card"><h3>当前 TLS 证书</h3><div class="kv"><div class="k">主题</div><div>${esc(r.subject||'-')}</div><div class="k">有效期至</div><div>${esc(r.not_after||'-')}</div><div class="k">指纹</div><div class="code">${esc(r.fingerprint||r.sha256||'-')}</div></div></div><div class="card" style="margin-top:14px"><h3>安装新证书</h3><label>证书（PEM）</label><textarea id="cert-pem" rows="6" placeholder="-----BEGIN CERTIFICATE-----"></textarea><label>私钥（PEM）</label><textarea id="cert-key" rows="6" placeholder="-----BEGIN PRIVATE KEY-----"></textarea><div class="form-actions"><button class="btn primary" onclick="installCert()">校验并安装</button></div></div>`; }
  } catch(e){ el.innerHTML=`<div class="card"><div class="empty">${esc(e.message)}</div></div>`; }
};
window.showEditIface=iface=>{ const c=iface.config||{}; modal('编辑接口 '+iface.name,`<label>模式</label><select id="if-mode"><option value="dhcp" ${c.mode!=='static'?'selected':''}>DHCP</option><option value="static" ${c.mode==='static'?'selected':''}>静态</option></select><label>地址（CIDR，多个用逗号分隔）</label><input id="if-addr" value="${esc(Array.isArray(c.address)?c.address.join(', '):(c.address||''))}" placeholder="192.168.1.50/24"><label>网关</label><input id="if-gw" value="${esc(c.gateway||'')}"><label>DNS（逗号分隔）</label><input id="if-dns" value="${esc(Array.isArray(c.dns)?c.dns.join(', '):(c.dns||''))}"><label>MTU</label><input id="if-mtu" type="number" value="${esc(iface.mtu||1500)}"><div class="form-actions"><button class="btn primary" onclick="saveIface(${js(iface.name)})">应用</button></div>`); };
window.saveIface=async name=>{ const mode=field('if-mode'); const body={mode,mtu:Number(field('if-mtu')||1500),address:mode==='static'?field('if-addr'):null,gateway:mode==='static'?field('if-gw'):null,dns:field('if-dns')?field('if-dns').split(',').map(x=>x.trim()).filter(Boolean):null}; try{const r=await api('/network/interfaces/'+encodeURIComponent(name),{method:'PUT',body});closeModal();toast('配置已暂存 · 120 秒内确认','ok');netTab(0);}catch(e){showErr(e)} };
window.reloadNetwork=async()=>{try{await api('/network/reload',{method:'POST'});toast('网络配置已重载','ok');}catch(e){showErr(e)}};
window.addFirewall=async()=>{ const p=field('fw-port'), p2=field('fw-port2'); const body={name:field('fw-name'),action:field('fw-action'),protocol:field('fw-proto'),source:field('fw-src'),port_start:p?Number(p):null,port_end:p2?Number(p2):null,enabled:true}; try{await api('/network/firewall',{method:'POST',body});toast('防火墙规则已添加并应用','ok');netTab(1);}catch(e){showErr(e)} };
window.delFirewall=async id=>{if(!confirm('删除该规则？'))return;try{await api('/network/firewall/'+id,{method:'DELETE'});toast('已删除','ok');netTab(1)}catch(e){showErr(e)}};
window.saveManagementAccess=async()=>{ const mode=field('ma-mode'); const cidrs=$('#ma-cidrs').value.split('\n').map(x=>x.trim()).filter(Boolean); if(!confirm('将立即重写管理端口访问控制，确认继续？')) return; try{ await api('/network/management-access',{method:'PUT',body:{mode,cidrs}}); toast('管理入口访问控制已应用','ok'); netTab(1); }catch(e){showErr(e)} };
window.addForward=async()=>{try{await api('/network/port-forwards',{method:'POST',body:{name:field('pf-name'),protocol:field('pf-proto'),external_port:Number(field('pf-ext')),internal_ip:field('pf-ip'),internal_port:Number(field('pf-int')),enabled:true}});toast('已添加','ok');netTab(2);}catch(e){showErr(e)}};
window.delForward=async id=>{if(!confirm('删除该端口转发？'))return;try{await api('/network/port-forwards/'+id,{method:'DELETE'});toast('已删除','ok');netTab(2)}catch(e){showErr(e)}};
window.addProxy=async()=>{try{await api('/network/proxies',{method:'POST',body:{hostname:field('px-host'),upstream:field('px-up'),tls:true,enabled:true}});toast('已添加','ok');netTab(3);}catch(e){showErr(e)}};
window.delProxy=async id=>{if(!confirm('删除该反向代理？'))return;try{await api('/network/proxies/'+id,{method:'DELETE'});toast('已删除','ok');netTab(3)}catch(e){showErr(e)}};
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
window.deleteApp=async(id,name)=>{if(!confirm('删除应用 '+name+'？容器将被移除。'))return;try{await api('/apps/'+id,{method:'DELETE'});toast('已删除','ok');loadApps();}catch(e){showErr(e)}};
window.showAppLogs=async(id,name)=>{try{const r=await api(`/apps/${id}/logs?lines=300`);modal('日志 · '+name,`<pre class="log">${esc(r.logs||r.text||'')}</pre>`);}catch(e){showErr(e)}};
window.showImages=async()=>{try{const r=await api('/apps/images'); modal('Docker 镜像',`<div class="toolbar"><input id="img-ref" placeholder="拉取镜像，如 redis:7"><button class="btn sm primary" onclick="pullImage()">拉取</button></div>`+table(['镜像','标签','ID','大小','操作'],(r.items||[]).map(i=>[esc(i.repository||i.name||i.image||'-'),esc(i.tag||'-'),`<span class="code">${esc((i.id||'').slice(0,16))}</span>`,fmtBytes(i.size),`<button class="btn sm danger" onclick="removeImage(${js(i.id)})">删除</button>`]),'暂无镜像'));}catch(e){showErr(e)}};
window.pullImage=async()=>{const image=field('img-ref'); if(!image)return; toast('正在拉取 '+image+'…'); try{await api('/apps/images/pull',{method:'POST',body:{image}});toast('镜像拉取完成','ok');showImages();}catch(e){showErr(e)}};
window.removeImage=async id=>{if(!confirm('删除该镜像？'))return;try{await api('/apps/images/'+encodeURIComponent(id),{method:'DELETE'});toast('已删除','ok');showImages();}catch(e){showErr(e)}};

// ---------- VMs ----------
VIEWS.vms = async () => { setView(header('虚拟机','<button class="btn sm primary" onclick="showCreateVm()">创建虚拟机</button>')+'<div id="vms-page">加载中…</div>', loadVms); };
async function loadVms(){ try{ const [r,isos]=await Promise.all([api('/vms'),api('/vms/isos')]); const isosHtml=(isos.items||[]).length?`<div class="card" style="margin-top:14px"><h3>可用 ISO</h3>${table(['名称','路径','大小'],(isos.items||[]).map(i=>[esc(i.name),`<span class="code">${esc(i.path)}</span>`,fmtBytes(i.size)]))}</div>`:''; $('#vms-page').innerHTML=(r.kvm_available?`<div class="card stat" style="margin-bottom:14px"><span class="label">KVM 状态</span> ${tag('硬件虚拟化可用','ok')}</div>`:`<div class="card" style="margin-bottom:14px">${tag('KVM 不可用（未安装或未开启虚拟化）','warn')}</div>`)+table(['名称','CPU/内存/磁盘','ISO','网络','状态','控制台','操作'],(r.items||[]).map(v=>[esc(v.name),`${v.vcpus} vCPU / ${v.memory_mb} MB / ${v.disk_gb} GB`,`<span class="code">${esc(v.iso_path||'-')}</span>`,esc(v.network),stateTag(v.state),v.vnc_port?`<span class="code">127.0.0.1:${v.vnc_port}</span>`:'-',`<div class="row-actions">${v.state==='running'?`<button class="btn sm" onclick="vmAct(${js(v.id)},'shutdown')">关机</button><button class="btn sm" onclick="vmAct(${js(v.id)},'destroy')">强制停止</button><button class="btn sm" onclick="vmAct(${js(v.id)},'reboot')">重启</button>`:`<button class="btn sm" onclick="vmAct(${js(v.id)},'start')">启动</button>`}<button class="btn sm" onclick="showVmSnaps(${js(v.id)},${js(v.name)})">快照</button><button class="btn sm danger" onclick="deleteVm(${js(v.id)},${js(v.name)})">删除</button></div>`]),'暂无虚拟机')+isosHtml; }catch(e){$('#vms-page').innerHTML=`<div class="empty">${esc(e.message)}</div>`} }
window.loadVms=loadVms;
let vmWizCaps={}; window.vmWizStep=1;
window.vmWizGo=n=>{ window.vmWizStep=Math.max(1,Math.min(5,n)); document.querySelectorAll('.vm-step-panel').forEach(el=>el.classList.toggle('is-active',Number(el.dataset.step)===vmWizStep)); document.querySelectorAll('.vm-step-btn').forEach(el=>{const on=Number(el.dataset.step)===vmWizStep; el.classList.toggle('is-active',on); el.setAttribute('aria-current',on?'step':'false');}); const prev=$('#vm-wiz-prev'), nextBtn=$('#vm-wiz-next'), submit=$('#vm-wiz-submit'); if(prev) prev.style.display=vmWizStep>1?'':'none'; if(nextBtn) nextBtn.style.display=vmWizStep<5?'':'none'; if(submit) submit.style.display=vmWizStep===5?'':'none'; vmWizSummary(); };
window.vmWizSummary=()=>{ const el=$('#vm-wiz-summary'); if(!el) return; const v=id=>($('#'+id)?.value||'').trim(); const os=v('vm-ostype'); const osName={linux:'Linux',windows:'Windows',windows11:'Windows 11',bsd:'BSD',other:'其他'}[os]||os; const tpm=$('#vm-tpm'); el.innerHTML=`<div><span>名称</span><b>${esc(v('vm-name')||'未命名')}</b></div><div><span>系统</span><b>${esc(osName)}</b></div><div><span>计算</span><b>${esc(v('vm-cpu')||'1')} vCPU / ${esc(v('vm-mem')||'512')} MiB</b></div><div><span>存储</span><b>${esc(v('vm-disk')||'0')} GiB · qcow2 · virtio</b></div><div><span>网络</span><b>${esc(v('vm-net')||'default')}</b></div><div><span>高级</span><b>${esc((v('vm-firmware')||'uefi').toUpperCase())} · TPM ${tpm&&tpm.checked?'2.0（已启用）':'未启用（默认）'}</b></div>`; };
window.showCreateVm=async()=>{ try{ const [isos,caps]=await Promise.all([api('/vms/isos'),api('/vms/host/capabilities').catch(()=>({}))]); vmWizCaps=caps||{}; const swtpm=vmWizCaps.tpm2===true; const memLimit=Number(vmWizCaps.memory_limit_mb||0)||4096; const vcpuMax=Number(vmWizCaps.vcpus||0)||16; modal('创建虚拟机',`<div class="vm-wizard"><nav class="vm-wizard-steps" aria-label="创建步骤"><button type="button" class="vm-step-btn is-active" data-step="1" onclick="vmWizGo(1)"><i>1</i>基础</button><button type="button" class="vm-step-btn" data-step="2" onclick="vmWizGo(2)"><i>2</i>计算</button><button type="button" class="vm-step-btn" data-step="3" onclick="vmWizGo(3)"><i>3</i>存储</button><button type="button" class="vm-step-btn" data-step="4" onclick="vmWizGo(4)"><i>4</i>网络</button><button type="button" class="vm-step-btn" data-step="5" onclick="vmWizGo(5)"><i>5</i>高级</button></nav><div class="vm-wizard-body"><div class="vm-wizard-fields"><section class="vm-step-panel is-active" data-step="1"><h4>基础</h4><div class="form-grid"><label>名称<input id="vm-name" placeholder="ubuntu-server" autocomplete="off"></label><label>OS 类型<select id="vm-ostype" onchange="vmWizSummary()"><option value="linux">Linux</option><option value="windows">Windows</option><option value="windows11">Windows 11</option><option value="bsd">BSD</option><option value="other">其他</option></select></label></div><label>安装 ISO（可选）</label><select id="vm-iso"><option value="">无（空盘）</option>${isos.items.map(i=>`<option value="${esc(i.path)}">${esc(i.name)}</option>`).join('')}</select><p class="sub" id="vm-os-hint">Windows 11 通常会建议 UEFI 与 TPM 2.0，但两者均为可选项，不会强制启用。</p></section><section class="vm-step-panel" data-step="2"><h4>计算</h4><div class="form-grid"><label>vCPU（1–${vcpuMax}）<input id="vm-cpu" type="number" value="2" min="1" max="${vcpuMax}" oninput="vmWizSummary()"></label><label>内存 MiB（上限 ${memLimit}）<input id="vm-mem" type="number" value="2048" min="256" max="${Math.max(memLimit,256)}" oninput="vmWizSummary()"></label><label>CPU 模式<select id="vm-cpumode"><option value="host-passthrough">host-passthrough（性能优先）</option><option value="host-model">host-model（兼容优先）</option></select></label><label>机型<select id="vm-machine"><option value="q35">q35（推荐）</option><option value="i440fx">i440fx</option></select></label></div></section><section class="vm-step-panel" data-step="3"><h4>存储</h4><div class="form-grid"><label>系统盘容量 GiB<input id="vm-disk" type="number" value="20" min="1" max="4096" oninput="vmWizSummary()"></label></div><p class="sub">系统盘使用 qcow2 + virtio，路径由 LINAS 管理。磁盘剩余空间不足时创建会被阻止。</p></section><section class="vm-step-panel" data-step="4"><h4>网络</h4><div class="form-grid"><label>libvirt 网络<input id="vm-net" value="default" oninput="vmWizSummary()"></label></div><p class="sub">默认使用 NAT 网络 default；也可填写已创建的桥接网络名称。</p></section><section class="vm-step-panel" data-step="5"><h4>高级</h4><div class="form-grid"><label>固件<select id="vm-firmware" onchange="vmWizSummary()"><option value="uefi">UEFI</option><option value="bios">BIOS</option></select></label></div><div class="check-grid"><label class="check-line"><input type="checkbox" id="vm-tpm" ${swtpm?'':'disabled'} onchange="vmWizSummary()"><span>可选：TPM 2.0 模拟器${swtpm?'（需要 swtpm）':'（宿主机缺少 swtpm，已禁用）'}</span></label><label class="check-line"><input type="checkbox" id="vm-auto"><span>宿主机启动后自动启动</span></label><label class="check-line"><input type="checkbox" id="vm-start" checked><span>创建后立即启动</span></label></div><p class="sub">${swtpm?'TPM 2.0 默认不启用，仅按需勾选。':'宿主机未提供 swtpm：可继续创建不使用 TPM 的虚拟机，不影响普通创建流程。'}</p></section></div><aside class="vm-wizard-summary"><h4>配置摘要</h4><div class="vm-summary-list" id="vm-wiz-summary"></div><p class="sub">${vmWizCaps.kvm===false?'当前主机未检测到 /dev/kvm，创建时后端会拒绝。':'创建后可在虚拟机选择“高级治理 → 扩展配置”继续调整固件、TPM 与直通。'}</p></aside></div><div class="form-actions vm-wizard-actions"><button type="button" class="btn" id="vm-wiz-prev" style="display:none" onclick="vmWizGo(vmWizStep-1)">上一步</button><button type="button" class="btn" id="vm-wiz-next" onclick="vmWizGo(vmWizStep+1)">下一步</button><button type="button" class="btn primary" id="vm-wiz-submit" style="display:none" onclick="doCreateVm()">创建虚拟机</button></div></div>`); vmWizGo(1); }catch(e){showErr(e)} };
window.doCreateVm=async()=>{ try{ const name=($('#vm-name')?.value||'').trim(); if(!/^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$/.test(name)) throw new Error('名称需以字母或数字开头，仅允许字母、数字、-、_，最长 40 字符'); const vcpus=Number($('#vm-cpu')?.value||0), mem=Number($('#vm-mem')?.value||0), disk=Number($('#vm-disk')?.value||0); if(!Number.isInteger(vcpus)||vcpus<1||vcpus>64) throw new Error('vCPU 需为 1–64 的整数'); if(!Number.isInteger(mem)||mem<256) throw new Error('内存至少 256 MiB'); if(!Number.isInteger(disk)||disk<1) throw new Error('磁盘容量至少 1 GiB'); if(vmWizCaps.vcpus&&vcpus>vmWizCaps.vcpus) throw new Error('vCPU 不能超过宿主机可用核数 '+vmWizCaps.vcpus); if(vmWizCaps.memory_limit_mb&&mem>vmWizCaps.memory_limit_mb) throw new Error('内存超过 80% 宿主机建议上限 '+vmWizCaps.memory_limit_mb+' MiB'); if(($('#vm-tpm')?.checked)&&vmWizCaps.tpm2===false) throw new Error('宿主机缺少 swtpm，无法启用 TPM 2.0；可不启用 TPM 继续创建'); await api('/vms',{method:'POST',body:{name,vcpus,memory_mb:mem,disk_gb:disk,iso_path:($('#vm-iso')?.value||''),network:($('#vm-net')?.value||'default').trim()||'default',os_type:$('#vm-ostype')?.value||'linux',firmware:$('#vm-firmware')?.value||'uefi',machine:$('#vm-machine')?.value||'q35',cpu_mode:$('#vm-cpumode')?.value||'host-passthrough',tpm:!!$('#vm-tpm')?.checked,autostart:!!$('#vm-auto')?.checked,start:!!$('#vm-start')?.checked}}); closeModal(); toast('虚拟机已创建','ok'); (typeof loadVms2==='function'?loadVms2():loadVms()); }catch(e){showErr(e)} };

window.vmAct=async(id,action)=>{if(action==='destroy'&&!confirm('强制停止可能丢失数据，继续？'))return;try{await api(`/vms/${id}/action`,{method:'POST',body:{action}});toast('已执行','ok');loadVms();}catch(e){showErr(e)}};
window.deleteVm=async(id,name)=>{if(!confirm('删除虚拟机 '+name+' 及其磁盘？'))return;try{await api('/vms/'+id,{method:'DELETE'});toast('已删除','ok');loadVms();}catch(e){showErr(e)}};
window.showVmSnaps=async(id,name)=>{try{const r=await api(`/vms/${id}/snapshots`); const items=(r.items||r.snapshots||[]).map(s=>String(s.name||s)); modal('虚拟机快照 · '+name,`<div class="toolbar"><input id="vms-name" placeholder="快照名称"><label class="sub"><input type="checkbox" id="vms-quiesce"> 可选：尝试 guest-agent 静默冻结（需客户机内已安装并运行 agent）</label><button class="btn sm primary" onclick="doVmSnap(${js(id)},${js(name)})">创建</button></div><p class="sub">每台虚拟机最多 16 个快照。回滚前需先停止虚拟机，输入快照名确认后执行。</p>`+table(['快照','操作'],items.map(sn=>[`<span class="code">${esc(sn)}</span>`,`<div class="row-actions"><button class="btn sm" onclick="showVmRollback(${js(id)},${js(name)},${js(sn)})">回滚</button><button class="btn sm danger" onclick="delVmSnap(${js(id)},${js(name)},${js(sn)})">删除</button></div>`]),'暂无快照'));}catch(e){showErr(e)}};
window.doVmSnap=async(id,name)=>{try{await api(`/vms/${id}/snapshots`,{method:'POST',body:{name:field('vms-name'),quiesce:!!$('#vms-quiesce')?.checked}});toast('快照已创建','ok');showVmSnaps(id,name);}catch(e){showErr(e)}};
window.showVmRollback=(id,name,snap)=>{ modal('回滚虚拟机快照 · '+name, `<p class="sub">将把虚拟机 <b>${esc(name)}</b> 回滚到快照 <b>${esc(snap)}</b>。回滚前会自动尝试创建 <span class="code">pre_restore_*</span> 安全快照；回滚操作不可撤销。</p><label>确认文本（请输入快照名称）</label><input id="vm-rb-confirm" autocomplete="off" placeholder="${esc(snap)}"><label class="check-line"><input type="checkbox" id="vm-rb-skip"><span>若无法创建安全快照，接受风险并继续回滚</span></label><div class="form-actions"><button class="btn danger" onclick="doVmRollback(${js(id)},${js(name)},${js(snap)})">确认回滚</button></div>`); };
window.doVmRollback=async(id,name,snap)=>{ const confirm=field('vm-rb-confirm'); if(confirm!==snap) return toast('请输入快照名称以确认', 'err'); try{ const r=await api(`/vms/${id}/snapshots/${encodeURIComponent(snap)}/rollback`,{method:'POST',body:{confirm,accept_no_pre_restore:!!$('#vm-rb-skip')?.checked}}); toast(r.pre_restore?`已回滚到 ${snap}，安全快照 ${r.pre_restore}`:`已回滚到 ${snap}`, 'ok'); showVmSnaps(id,name); if(typeof loadVms2==='function') loadVms2(); else loadVms(); }catch(e){ if(e.data&&e.data.code==='LINAS-VM-PRE-RESTORE-FAILED'){ $('#vm-rb-skip').checked=true; showErr(e); } else showErr(e); } };
window.delVmSnap=async(id,name,snap)=>{ if(!confirm('确定删除快照 '+snap+'？')) return; try{ await api(`/vms/${id}/snapshots/${encodeURIComponent(snap)}`,{method:'DELETE'}); toast('快照已删除','ok'); showVmSnaps(id,name); }catch(e){showErr(e)} };
// ---------- Downloads ----------
VIEWS.downloads = async () => { setView(header('下载器','<button class="btn sm primary" onclick="showAddDownload()">新建下载</button>')+'<div class="card"><div id="dl-page">加载中…</div></div>', loadDownloads); };
async function loadDownloads(){ try{ const [r,ds]=await Promise.all([api('/downloads'),api('/files/datasets')]); window._DLDS=ds.items||[]; if(!r.available){$('#dl-page').innerHTML='<div class="empty">下载服务（aria2）当前不可用</div>';return;} const st=r.stats||{}; $('#dl-page').innerHTML=`<div class="toolbar"><span class="sub">活动中 ${st.active||0} · 等待 ${st.waiting||0} · 已完成 ${st.stopped||0} · 下载速度 ${fmtBytes(st.download_speed)}/s</span></div>`+table(['文件名','状态','进度','速度','操作'],(r.items||[]).map(d=>{const pct=d.total_length?Math.round(d.completed_length/d.total_length*100):0; return [`<div>${esc((d.filename||'').split('/').pop()||d.gid)}</div><div class="sub">${esc((d.uris||[])[0]||'')}</div>`,stateTag(d.status),`${pct}%<div class="bar"><i style="width:${pct}%"></i></div>` ,fmtBytes(d.download_speed)+'/s',`<div class="row-actions"><button class="btn sm" onclick="dlAct('pause',${js(d.gid)})">暂停</button><button class="btn sm" onclick="dlAct('unpause',${js(d.gid)})">继续</button><button class="btn sm danger" onclick="dlAct('remove',${js(d.gid)})">移除</button></div>`]; }),'暂无下载任务'); }catch(e){$('#dl-page').innerHTML=`<div class="empty">${esc(e.message)}</div>`} }
window.loadDownloads=loadDownloads;
window.showAddDownload=()=>modal('新建下载',`<label>下载 URL</label><input id="dl-url" placeholder="https://..."><label>保存数据集</label><select id="dl-ds">${(window._DLDS||[]).map(d=>`<option value="${esc(d.id)}">${esc(d.name)}</option>`).join('')}</select><label>保存子路径（可选）</label><input id="dl-path" placeholder="downloads"><label>文件名（可选）</label><input id="dl-fn"><div class="form-actions"><button class="btn primary" onclick="doAddDownload()">开始下载</button></div>`);
window.doAddDownload=async()=>{try{await api('/downloads',{method:'POST',body:{url:field('dl-url'),dataset_id:field('dl-ds'),path:field('dl-path'),filename:field('dl-fn')||null}});closeModal();toast('已加入下载队列','ok');loadDownloads();}catch(e){showErr(e)}};
window.dlAct=async(action,gid)=>{try{await api('/downloads/action',{method:'POST',body:{action,gid}});toast('已执行','ok');loadDownloads();}catch(e){showErr(e)}};

// ---------- Backup ----------
VIEWS.backup = async () => { setView(header('备份与恢复','<button class="btn sm primary" onclick="showCreateBackupTarget()">新建备份目标</button><button class="btn sm" onclick="showCreateBackupJob()">新建备份任务</button>')+'<div class="card"><h3>备份目标（restic 仓库）</h3><div id="bk-targets"></div></div><div class="card" style="margin-top:14px"><h3>备份任务</h3><div id="bk-jobs"></div></div>', loadBackup); };
async function loadBackup(){ try{ const [t,j]=await Promise.all([api('/backup/targets'),api('/backup/jobs')]); window._BKT=t.items||[]; $('#bk-targets').innerHTML=table(['名称','类型','配置','创建时间','操作'],(t.items||[]).map(x=>[esc(x.name),tag(x.kind,'info'),`<span class="code">${esc(JSON.stringify(x.config))}</span>`,fmtDate(x.created_at),`<div class="row-actions"><button class="btn sm" onclick="showTargetSnaps(${js(x.id)},${js(x.name)})">快照</button><button class="btn sm danger" onclick="delBackupTarget(${js(x.id)})">删除</button></div>`]),'暂无备份目标'); $('#bk-jobs').innerHTML=table(['名称','目标','数据集','计划','保留份数','最近运行','状态','操作'],(j.items||[]).map(x=>[esc(x.name),esc(x.target_name||x.target_id),(x.dataset_ids||[]).length+' 个',`<span class="code">${esc(x.schedule||'手动')}</span>`,x.retention_keep_last,fmtDate(x.last_run_at),x.last_status?stateTag(x.last_status):'—',`<div class="row-actions"><button class="btn sm primary" onclick="runBackupJob(${js(x.id)},${js(x.name)})">立即备份</button><button class="btn sm" onclick="showBackupRuns(${js(x.id)},${js(x.name)})">运行记录</button><button class="btn sm" onclick="showRestore(${js(x.id)},${js(x)})">恢复</button><button class="btn sm danger" onclick="delBackupJob(${js(x.id)})">删除</button></div>`]),'暂无备份任务'); }catch(e){$('#bk-targets').innerHTML=`<div class="empty">${esc(e.message)}</div>`} }
window.loadBackup=loadBackup;
window.showCreateBackupTarget=()=>modal('新建备份目标',`<div class="form-row"><div><label>名称</label><input id="bt-name" placeholder="每周备份"></div><div><label>类型</label><select id="bt-kind" onchange="bkKindFields()"><option value="local">本地 / 外接目录</option><option value="usb">USB 目录</option><option value="s3">S3 兼容对象存储</option><option value="sftp">SFTP</option><option value="webdav">WebDAV</option></select></div></div><div id="bt-fields"></div><label>仓库加密口令（至少 8 位）</label><input id="bt-pass" type="password"><label class="acc-check"><input id="bt-offsite" type="checkbox"><span>标记为异地副本（3-2-1 必须至少一个异地副本）</span></label><label class="acc-check"><input id="bt-immutable" type="checkbox"><span>不可变副本（本地/USB 备份后 chattr +i 锁定；S3 需桶级 Object Lock）</span></label><label class="acc-check"><input id="bt-offline" type="checkbox"><span>离线可插拔副本（仅本地/USB；未挂载时拒绝写入）</span></label><div class="form-actions"><button class="btn primary" onclick="doCreateBackupTarget()">创建目标</button></div>`);
window.bkKindFields=()=>{ const k=field('bt-kind'); const html = k==='local'||k==='usb' ? `<label>仓库目录（必须位于 /system-data、/mnt 或 /media 下）</label><input id="bt-path" placeholder="/mnt/tank/backups/linas">` : k==='s3' ? `<div class="form-row"><div><label>Endpoint</label><input id="bt-endpoint" placeholder="https://s3.example.com"></div><div><label>Bucket</label><input id="bt-bucket"></div><div><label>路径前缀</label><input id="bt-path" placeholder="linas"></div></div><div class="form-row"><div><label>Access Key ID</label><input id="bt-ak"></div><div><label>Secret Access Key</label><input id="bt-sk" type="password"></div></div>` : k==='sftp' ? `<div class="form-row"><div><label>主机</label><input id="bt-host"></div><div><label>端口</label><input id="bt-port" type="number" value="22"></div><div><label>用户</label><input id="bt-user"></div><div><label>远端路径</label><input id="bt-path" placeholder="/backups/linas"></div></div><label>SSH 私钥路径（可选）</label><input id="bt-key" placeholder="/system-data/keys/backup_id_ed25519">` : `<div class="form-row"><div><label>URL</label><input id="bt-url" placeholder="https://dav.example.com/remote.php/dav/files/user"></div><div><label>用户名</label><input id="bt-user"></div></div><div class="form-row"><div><label>密码</label><input id="bt-webpass" type="password"></div><div><label>远端路径</label><input id="bt-path" placeholder="linas-backups"></div></div>`; $('#bt-fields').innerHTML=html; };
window.doCreateBackupTarget=async()=>{ const k=field('bt-kind'); let config={}; if(k==='local'||k==='usb') config={path:field('bt-path')}; else if(k==='s3') { const p=field('bt-path'); config={endpoint:field('bt-endpoint'),bucket:field('bt-bucket'),path:p||null,access_key_id:field('bt-ak'),secret_access_key:$('#bt-sk').value}; } else if(k==='sftp') { const p=field('bt-port'); config={host:field('bt-host'),port:p?Number(p):22,user:field('bt-user'),path:field('bt-path'),ssh_key_path:field('bt-key')||null}; } else config={url:field('bt-url'),user:field('bt-user'),password:$('#bt-webpass').value,path:field('bt-path')}; try{await api('/backup/targets',{method:'POST',body:{name:field('bt-name'),kind:k,config,password:$('#bt-pass').value,offsite:checked('bt-offsite'),immutable:checked('bt-immutable'),offline:checked('bt-offline')}});closeModal();toast('备份目标已创建','ok');bkTab('targets');}catch(e){showErr(e)} };
window.showCreateBackupJob=async()=>{ try{ const ds=await api('/files/datasets'); const targets=window._BKT||(await api('/backup/targets')).items||[]; modal('新建备份任务',`<div class="form-row"><div><label>任务名称</label><input id="bj-name" placeholder="每日备份"></div><div><label>备份目标</label><select id="bj-target">${targets.map(t=>`<option value="${esc(t.id)}">${esc(t.name)}</option>`).join('')}</select></div></div><label>备份数据集（按住 Ctrl 多选）</label><select id="bj-ds" multiple size="5" style="height:auto">${(ds.items||[]).map(d=>`<option value="${esc(d.id)}">${esc(d.name)}</option>`).join('')}</select><div class="form-row"><div><label>Cron 计划（5 段，留空手动）</label><input id="bj-cron" placeholder="0 3 * * *"></div><div><label>保留最近 N 份</label><input id="bj-keep" type="number" value="7" min="1"></div></div><label>排除模式（每行一个，如 *.tmp）</label><textarea id="bj-excl" rows="2"></textarea><div class="form-actions"><button class="btn primary" onclick="doCreateBackupJob()">创建任务</button></div>`); }catch(e){showErr(e)} };
window.doCreateBackupJob=async()=>{const ds=[...$('#bj-ds').selectedOptions].map(o=>o.value); try{await api('/backup/jobs',{method:'POST',body:{name:field('bj-name'),target_id:field('bj-target'),dataset_ids:ds,excludes:$('#bj-excl').value.split('\n').map(s=>s.trim()).filter(Boolean),schedule:field('bj-cron'),retention_keep_last:Number(field('bj-keep')||7),enabled:true}});closeModal();toast('任务已创建','ok');loadBackup();}catch(e){showErr(e)}};
window.runBackupJob=async(id,name)=>{if(!confirm('立即执行备份任务 '+name+'？'))return;try{await api(`/backup/jobs/${id}/run`,{method:'POST'});toast('备份已启动','ok');}catch(e){showErr(e)}};
window.showBackupRuns=async(id,name)=>{try{const r=await api(`/backup/jobs/${id}/runs`);modal('运行记录 · '+name,{html:''}.html+table(['开始','结束','状态','仓库快照','错误'],(r.items||[]).map(x=>[fmtDate(x.started_at),fmtDate(x.finished_at),stateTag(x.status),`<span class="code">${esc((x.snapshot_id||'-').slice(0,16))}</span>`,`<span class="sub">${esc(x.error||'')}</span>`]),'暂无运行记录'));}catch(e){showErr(e)}};
window.showRestore=async(id,job)=>{ try{ const targets=window._BKT||(await api('/backup/targets')).items||[]; const ds=await api('/files/datasets'); let snaps=[]; if(job.target_id){ const sr=await api(`/backup/targets/${job.target_id}/snapshots`); snaps=sr.items||[]; } modal('从备份恢复', `<label>仓库快照</label><select id="rs-snap">${snaps.map(s=>`<option value="${esc(s.id||s.short_id||s)}">${esc((s.short_id||s.id||String(s)).slice(0,12))} · ${fmtDate(s.time)}</option>`).join('')}</select><label>目标数据集（数据将写入该数据集）</label><select id="rs-ds">${(ds.items||[]).map(d=>`<option value="${esc(d.id)}">${esc(d.name)}</option>`).join('')}</select><label>恢复子路径（可选）</label><input id="rs-path" placeholder="restore"><label>仅包含（每行一个路径，可选）</label><textarea id="rs-inc" rows="2"></textarea><p class="sub">目标仓库无可用快照时列表为空</p><div class="form-actions"><button class="btn primary" onclick="doRestore(${js(id)})">开始恢复</button></div>`); }catch(e){showErr(e)} };
window.doRestore=async id=>{const snap=field('rs-snap'); if(!snap)return toast('未选择快照','err'); if(!confirm('恢复会覆盖目标路径下同名文件，继续？'))return; try{await api(`/backup/jobs/${id}/restore`,{method:'POST',body:{snapshot:snap,dataset_id:field('rs-ds'),path:field('rs-path'),include:$('#rs-inc').value.split('\n').map(s=>s.trim()).filter(Boolean)}});closeModal();toast('恢复完成','ok');}catch(e){showErr(e)}};
window.showTargetSnaps=async(id,name)=>{try{const r=await api(`/backup/targets/${id}/snapshots`);modal('备份仓库快照 · '+name,table(['快照 ID','时间','路径'],(r.items||[]).map(s=>[`<span class="code">${esc(s.short_id||s.id||'')}</span>`,fmtDate(s.time),`<span class="sub">${esc((s.paths||[]).join(', '))}</span>`]),'仓库为空'));}catch(e){showErr(e)}};
window.delBackupTarget=async id=>{if(!confirm('删除该备份目标配置（不删除远端备份数据）？'))return;try{await api('/backup/targets/'+id,{method:'DELETE'});toast('已删除','ok');loadBackup();}catch(e){showErr(e)}};
window.delBackupJob=async id=>{if(!confirm('删除该备份任务？'))return;try{await api('/backup/jobs/'+id,{method:'DELETE'});toast('已删除','ok');loadBackup();}catch(e){showErr(e)}};

// ---------- Users ----------
VIEWS.users = async () => {
  setView(header('用户与组','<button class="btn sm primary" onclick="showCreateUser()">新建用户</button><button class="btn sm" onclick="showCreateGroup()">新建组</button>')+`<div class="card"><h3>用户</h3><div id="users-page">加载中…</div></div><div class="card" style="margin-top:14px"><h3>用户组</h3><div id="groups-page"></div></div>`, loadUsers);
};
async function loadUsers(){ try{ const [r,g]=await Promise.all([api('/users?page_size=200&sort=username:asc'),api('/groups')]); $('#users-page').innerHTML=table(['用户名','显示名','角色','来源','状态','MFA','配额','最近登录','操作'],(r.items||[]).map(u=>[`<b>${esc(u.username)}</b>`,`${esc(u.display_name)}<div class="sub code">${esc(u.id)}</div>`,esc(u.role?.label||u.role?.name||u.role?.value||JSON.stringify(u.role)),esc(u.auth_source),u.status==='active'?tag('正常','ok'):tag(u.status,'warn'),(u.mfa_methods||[]).length?tag((u.mfa_methods||[]).join(', '),'ok'):tag('未配置','warn'),u.quota_bytes?fmtBytes(u.quota_bytes):'不限',fmtDate(u.last_login_at),`<div class="row-actions">${u.role?.value!=='owner' && u.role!=='owner'?`<button class="btn sm" onclick="showEditUserQuota(${js(u.id)},${js(u.username)},${Number(u.quota_bytes||0)},${Number(u.version||0)})">配额</button><button class="btn sm" onclick="resetUserPwd(${js(u.id)},${js(u.username)})">重置口令</button>${u.status==='active'?`<button class="btn sm" onclick="userStatus(${js(u.id)},'disable')">停用</button>`:`<button class="btn sm" onclick="userStatus(${js(u.id)},'enable')">启用</button>`}<button class="btn sm danger" onclick="userLogout(${js(u.id)})">强制下线</button><button class="btn sm danger" onclick="showDeleteUser(${js(u.id)},${js(u.username)})">删除</button>`:''}</div>`]),'暂无用户'); $('#groups-page').innerHTML=table(['名称','描述','角色','操作'],(g.items||[]).map(x=>[esc(x.name),esc(x.description||''),esc(x.role_binding?.role||x.role_binding||'-'),`<div class="row-actions"><button class="btn sm" onclick="showGroupManage(${js(x.id)},${js(x.name)})">成员与角色</button>${x.kind!=='builtin'?`<button class="btn sm danger" onclick="deleteGroup(${js(x.id)},${js(x.name)})">删除</button>`:''}</div>`]),'暂无用户组'); window._ALL_USERS=r.items||[]; }catch(e){$('#users-page').innerHTML=`<div class="empty">${esc(e.message)}</div>`} }
window.loadUsers=loadUsers;
window.showCreateUser=()=>modal('新建用户',`<div class="form-row"><div><label>用户名</label><input id="nu-user" placeholder="小写字母开头，3–32 位"></div><div><label>显示名称</label><input id="nu-name"></div><div><label>角色</label><select id="nu-role"><option value="user">User</option><option value="operator">Operator</option><option value="admin">Admin</option></select></div></div><div class="form-row"><div><label>初始口令（可选，留空生成一次性临时口令）</label><input id="nu-pass" type="password" autocomplete="new-password" placeholder="10–128 位"></div><div><label>主目录配额 GB（可选，0 为不限）</label><input id="nu-quota" type="number" min="0" step="1" value="0"></div></div><p class="sub">存在可用存储池时会自动创建主目录 Dataset；未设置初始口令时首次登录需修改临时口令。</p><div class="form-actions"><button class="btn primary" onclick="doCreateUser()">创建</button></div>`);
window.doCreateUser=async()=>{try{const pass=field('nu-pass'); const quotaGb=Number(field('nu-quota')||0); const body={username:field('nu-user'),display_name:field('nu-name'),role:field('nu-role'),quota_bytes:Math.max(0,Math.round(quotaGb*1024*1024*1024)),create_home:true}; if(pass) body.password=pass; const r=await api('/users',{method:'POST',body}); modal('用户已创建', `<div class="kv"><div class="k">用户名</div><div>${esc(r.username)}</div><div class="k">口令</div><div class="code">${esc(r.temporary_password)}</div>${r.temp_password_expires_at?`<div class="k">临时口令有效期至</div><div>${esc(r.temp_password_expires_at)}</div>`:''}<div class="k">主目录 Dataset</div><div>${r.home_mount_path?esc(r.home_mount_path):'未创建（无可用存储池）'}</div><div class="k">系统账户</div><div>${r.os_account_synced?'已同步':'未同步 · 系统工具不可用'}</div></div><p class="sub">${r.must_change_password?'临时口令仅显示一次；首次登录需修改口令。':'初始口令已设置。'}</p><button class="btn primary" onclick="closeModal();loadUsers()">完成</button>`);}catch(e){showErr(e)}};
window.resetUserPwd=async(id,name)=>{if(!confirm('重置 '+name+' 的登录口令？将生成临时口令并强制下线。'))return;try{const r=await api(`/users/${id}/reset-password`,{method:'POST'});modal('临时口令',`<div class="kv"><div class="k">用户</div><div>${esc(r.username)}</div><div class="k">临时口令</div><div class="code">${esc(r.temporary_password)}</div><div class="k">过期时间</div><div>${esc(r.temp_password_expires_at)}</div></div>`);}catch(e){showErr(e)}};
window.userStatus=async(id,act)=>{try{await api(`/users/${id}/${act}`,{method:'POST'});toast('已更新','ok');loadUsers();}catch(e){showErr(e)}};
window.userLogout=async id=>{if(!confirm('强制该用户所有会话下线？'))return;try{await api(`/users/${id}/revoke-sessions`,{method:'POST'});toast('已下线','ok');}catch(e){showErr(e)}};
window.showEditUserQuota=(id,username,quotaBytes,version)=>modal('用户配额 · '+username, `<label>主目录配额 GB（0 表示不限制）</label><input id="uq-gb" type="number" min="0" step="1" value="${quotaBytes?Math.round(quotaBytes/1073741824*10)/10:0}"><p class="sub">配额会同步到该用户的主目录 Dataset（ZFS quota）；用户没有主目录时仅保存账户配额，创建主目录后生效。</p><div class="form-actions"><button class="btn primary" onclick="doEditUserQuota(${js(id)},${Number(version||0)})">保存配额</button></div>`);
window.doEditUserQuota=async(id,version)=>{try{const gb=Math.max(0,Number(field('uq-gb')||0)); await api('/users/'+encodeURIComponent(id),{method:'PATCH',headers:{'If-Match':String(version)},body:{quota_bytes:Math.round(gb*1024*1024*1024)}}); closeModal(); toast('配额已更新','ok'); loadUsers();}catch(e){showErr(e)}};
window.showDeleteUser=(id,username)=>modal('删除用户 · '+username, `<p class="sub">将撤销该用户的会话与 API 令牌、移除组成员和直接共享授权，并注销本地系统账户。Owner 与当前登录账户不可删除。</p><label>确认用户名（输入 <b>${esc(username)}</b>）</label><input id="du-confirm" autocomplete="off"><label>管理员口令</label><input id="du-pass" type="password" autocomplete="current-password"><label class="check-line"><input type="checkbox" id="du-keep" checked><span>保留主目录 Dataset 并生成 retained-${esc(username)}-YYYYMMDD 共享（取消勾选将删除主目录数据）</span></label><div class="form-actions"><button class="btn danger" onclick="doDeleteUser(${js(id)},${js(username)})">确认删除</button></div>`);
window.doDeleteUser=async(id,username)=>{ const confirm_username=field('du-confirm'), admin_password=$('#du-pass')?.value||''; if(!confirm_username){return toast('请输入确认用户名','err')} if(!admin_password){return toast('请输入管理员口令','err')} try{ const r=await api(`/users/${encodeURIComponent(id)}`,{method:'DELETE',body:{confirm_username,admin_password,keep_home:!!$('#du-keep')?.checked}}); closeModal(); toast(r.retained_share?`用户已删除，已保留共享 ${r.retained_share}`:'用户已删除','ok'); loadUsers(); }catch(e){showErr(e)} };
window.showCreateGroup=()=>modal('新建用户组',`<label>组名</label><input id="ng-name"><label>描述</label><input id="ng-desc"><div class="form-actions"><button class="btn primary" onclick="doCreateGroup()">创建</button></div>`);
window.doCreateGroup=async()=>{try{await api('/groups',{method:'POST',body:{name:field('ng-name'),description:field('ng-desc')}});closeModal();toast('组已创建','ok');loadUsers();}catch(e){showErr(e)}};
window.deleteGroup=async(id,name)=>{if(!confirm('删除用户组 '+name+'？'))return;try{await api('/groups/'+id,{method:'DELETE'});toast('已删除','ok');loadUsers();}catch(e){showErr(e)}};
window.showGroupManage=async(id,name)=>{ try{ const g=await api('/groups/'+id); window._GROUP_OPEN={id,name,version:g.version}; const members=g.members||[]; const memberIds=new Set(members.map(m=>m.id)); const users=window._ALL_USERS||[]; const available=users.filter(u=>!memberIds.has(u.id)); const binding=g.role_binding?.role||''; modal('成员与角色 · '+name, `<div class="grid g2"><section><h3>当前成员</h3>`+table(['用户','有效角色','操作'],members.map(m=>[`${esc(m.display_name||m.username)}<div class="sub code">${esc(m.username)}</div>`,esc(typeof m.effective_role==='string'?m.effective_role:(m.effective_role?.name||JSON.stringify(m.effective_role))),g.id?`<button class="btn sm danger" onclick="removeGroupMember(${js(g.id)},${js(m.id)},${js(name)})">移除</button>`:'—']),'组内暂无成员')+`</section><section><h3>添加成员</h3><label>选择用户</label><select id="gm-user"><option value="">请选择</option>${available.map(u=>`<option value="${esc(u.id)}">${esc(u.display_name||u.username)} (${esc(u.username)})</option>`).join('')}</select><div class="form-actions"><button class="btn primary" onclick="addGroupMember(${js(g.id)},${js(name)})">加入用户组</button></div><h3 style="margin-top:var(--space-4)">系统角色绑定</h3><label>绑定角色</label><select id="gm-role"><option value="">不绑定</option><option value="admin" ${binding==='admin'?'selected':''}>Admin</option><option value="operator" ${binding==='operator'?'selected':''}>Operator</option></select><p class="sub">用户组绑定系统角色后，组内成员将继承对应权限。</p><div class="form-actions"><button class="btn primary" onclick="saveGroupRole(${js(g.id)},${js(name)},${g.version})">保存角色绑定</button></div></section></div>`); }catch(e){showErr(e)} };
window.addGroupMember=async(id,name)=>{ const user_id=field('gm-user'); if(!user_id) return toast('请选择用户','err'); try{ await api(`/groups/${id}/members`,{method:'POST',body:{user_id}}); toast('已加入用户组','ok'); showGroupManage(id,name); }catch(e){showErr(e)} };
window.removeGroupMember=async(id,uid,name)=>{ if(!confirm('从用户组移除该成员？')) return; try{ await api(`/groups/${id}/members/${uid}`,{method:'DELETE'}); toast('已移除','ok'); showGroupManage(id,name); }catch(e){showErr(e)} };
window.saveGroupRole=async(id,name,version)=>{ const role=field('gm-role'); try{ if(role){ await api(`/groups/${id}/role`,{method:'PUT',headers:{'If-Match':String(version)},body:{role}}); } else { await api(`/groups/${id}/role`,{method:'DELETE',headers:{'If-Match':String(version)}}); } closeModal(); toast('角色绑定已更新','ok'); loadUsers(); }catch(e){showErr(e)} };


// ---------- Security ----------
VIEWS.security = async () => {
  setView(header('安全中心','')+`<div class="tabs" id="sec-tabs">${['安全概览','API 令牌','SSH','Webhook'].map((l,i)=>`<button class="tab ${i===0?'active':''}" onclick="secTab(${i})">${l}</button>`).join('')}</div><div id="sec-page"></div>`, ()=>secTab(0));
};
window.secTab=async i=>{ $$('#sec-tabs .tab').forEach((t,j)=>t.classList.toggle('active',i===j)); const el=$('#sec-page'); el.innerHTML='<div class="empty">加载中…</div>';
  try{ if(i===0){ const r=await api('/security/overview'); const s=r.summary; window._SEC=r; el.innerHTML=`<div class="grid g4">${[['活跃会话',s.active_sessions],['活跃 API 令牌',s.active_api_tokens],['启用用户',s.users_total],['已配置 MFA',s.users_mfa],['24h 失败事件',s.failed_24h]].map(([l,v])=>`<div class="card stat"><div class="label">${l}</div><div class="value">${v}</div></div>`).join('')}</div><div class="card" style="margin-top:14px"><h3>安全基线检查</h3>${(r.checks||[]).map(c=>`<div class="list-item"><div class="name"><b>${esc(c.title)}</b><div class="sub">${esc(c.detail)}</div></div>${stateTag(c.status)}</div>`).join('')}</div>`; }
    else if(i===1){ const r=await api('/security/tokens'); el.innerHTML=`<div class="card"><div class="toolbar"><input id="tk-name" placeholder="令牌名称"><input id="tk-exp" type="date" title="过期日期（留空默认 90 天）" style="max-width:160px"><button class="btn primary sm" onclick="createToken()">创建令牌</button></div><p class="sub">令牌默认继承当前账户全部权限；令牌仅创建时显示一次。</p>`+table(['名称','作用域','过期','最近使用','状态','操作'],(r.items||[]).map(t=>[esc(t.name),`<span class="sub">${esc((t.scopes||[]).join(', '))}</span>`,fmtDate(t.expires_at),fmtDate(t.last_used_at),t.active?tag('有效','ok'):tag('已失效','warn'),t.active?`<button class="btn sm danger" onclick="revokeToken(${js(t.id)})">吊销</button>`:'—']),'暂无 API 令牌')+'</div>'; }
    else if(i===2){ const r=await api('/security/ssh'); el.innerHTML=`<div class="card"><h3>SSH 服务</h3><div class="kv"><div class="k">运行状态</div><div>${stateTag(r.service_state)}</div><div class="k">当前端口</div><div>${r.port}</div><div class="k">口令登录</div><div>${r.password_authentication?'允许':'禁止（仅公钥）'}</div><div class="k">配置路径</div><div class="code">${esc(r.config_path)}</div></div><div class="form-row" style="margin-top:14px"><div><label>启用 SSH</label><select id="ssh-en"><option value="1" ${r.enabled?'selected':''}>启用</option><option value="0" ${!r.enabled?'selected':''}>停用</option></select></div><div><label>端口</label><input id="ssh-port" type="number" value="${r.port}"></div><div><label>口令登录</label><select id="ssh-pw"><option value="0" ${!r.password_authentication?'selected':''}>禁止（推荐，仅公钥）</option><option value="1" ${r.password_authentication?'selected':''}>允许</option></select></div></div><div class="form-actions"><button class="btn primary" onclick="saveSsh()">应用 SSH 配置</button></div></div>`; }
    else { const r=await api('/security/webhooks'); el.innerHTML=`<div class="card"><div class="toolbar"><input id="wh-name" placeholder="名称"><input id="wh-url" placeholder="https://hooks.example.com/linas"><input id="wh-secret" placeholder="签名密钥（至少 8 位）"><button class="btn primary sm" onclick="createWebhook()">添加 Webhook</button></div>`+table(['名称','URL','事件','状态','操作'],(r.items||[]).map(w=>[esc(w.name),`<span class="code">${esc(w.url)}</span>`,(w.events||[]).join(', '),w.enabled?tag('启用','ok'):tag('停用','warn'),`<div class="row-actions"><button class="btn sm" onclick="testWebhook(${js(w.id)},${js(w.name)})">发送测试</button><button class="btn sm danger" onclick="delWebhook(${js(w.id)})">删除</button></div>`]),'暂无 Webhook')+'</div>'; }
  }catch(e){ el.innerHTML=`<div class="card"><div class="empty">${esc(e.message)}</div></div>`; }
};
window.createToken=async()=>{ const exp=field('tk-exp'); const body={name:field('tk-name'),expires_at:exp?new Date(exp+'T23:59:59Z').toISOString():new Date(Date.now()+90*86400000).toISOString()}; try{const r=await api('/security/tokens',{method:'POST',body}); modal('API 令牌已创建',`<p class="sub">关闭后无法再次查看：</p><pre class="log">${esc(r.token)}</pre><button class="btn primary" onclick="closeModal();secTab(1)">我已保存</button>`);}catch(e){showErr(e)} };
window.revokeToken=async id=>{if(!confirm('吊销该 API 令牌？'))return;try{await api('/security/tokens/'+id,{method:'DELETE'});toast('已吊销','ok');secTab(1);}catch(e){showErr(e)}};
window.saveSsh=async()=>{try{await api('/security/ssh',{method:'PUT',body:{enabled:field('ssh-en')==='1',port:Number(field('ssh-port')),password_authentication:field('ssh-pw')==='1'}});toast('SSH 配置已应用','ok');secTab(2);}catch(e){showErr(e)}};
window.createWebhook=async()=>{try{await api('/security/webhooks',{method:'POST',body:{name:field('wh-name'),url:field('wh-url'),secret:$('#wh-secret').value}});toast('Webhook 已添加','ok');secTab(3);}catch(e){showErr(e)}};
window.testWebhook=async(id,name)=>{toast('正在发送测试…');try{const r=await api(`/security/webhooks/${id}/test`,{method:'POST'});modal('Webhook 测试 · '+name,`<p>HTTP 状态：<b>${esc(r.http_status)}</b> ${r.ok?tag('成功','ok'):tag('失败','err')}</p>${r.stderr?`<pre class="log">${esc(r.stderr)}</pre>`:''}`);}catch(e){showErr(e)}};
window.delWebhook=async id=>{if(!confirm('删除该 Webhook？'))return;try{await api('/security/webhooks/'+id,{method:'DELETE'});toast('已删除','ok');secTab(3);}catch(e){showErr(e)}};

// ---------- Audit ----------
VIEWS.audit = async () => { setView(header('审计日志','<button class="btn sm" onclick="verifyAudit()">校验哈希链</button><button class="btn sm" onclick="exportAudit()">导出 JSON</button>')+`<div class="card"><div class="toolbar"><input id="au-action" placeholder="动作，如 storage.pool"><select id="au-outcome"><option value="">全部结果</option><option value="success">success</option><option value="failure">failure</option><option value="denied">denied</option></select><button class="btn sm primary" onclick="loadAudit()">筛选</button></div><div id="audit-page">加载中…</div></div>`, loadAudit); };
async function loadAudit(){ try{ const qs=new URLSearchParams(); if(field('au-action'))qs.set('action',field('au-action')); if(field('au-outcome'))qs.set('outcome',field('au-outcome')); qs.set('limit','200'); const r=await api('/audit/events?'+qs); $('#audit-page').innerHTML=table(['时间','操作者','动作','资源','结果','来源 IP','详情'],(r.items||[]).map(a=>[fmtDate(a.ts),`${esc(a.actor_username||a.actor_id||a.actor_type)}<div class="sub">${esc(a.actor_type)}</div>`,`<span class="code">${esc(a.action)}</span>`,`${esc(a.resource_type)} ${esc(a.resource_id||'')}`,stateTag(a.outcome),esc(a.source_ip||'-'),`<span class="sub">${esc(JSON.stringify(a.metadata||{}))}</span>`]),'暂无审计记录'); }catch(e){$('#audit-page').innerHTML=`<div class="empty">${esc(e.message)}</div>`} }
window.loadAudit=loadAudit;
window.verifyAudit=async()=>{try{const r=await api('/audit/verify');modal('审计哈希链校验',`<p>${r.valid?tag('链完整','ok'):tag('发现篡改/断链','err')} 共 ${r.total} 条，已校验 ${r.checked} 条。</p>${r.first_bad_id?`<p>首个异常事件 ID：<span class="code">${esc(r.first_bad_id)}</span></p>`:''}<p class="sub">链头哈希：<span class="code">${esc(r.head_hash)}</span></p>`);}catch(e){showErr(e)}};
window.exportAudit=async()=>{try{const r=await api('/audit/events?limit=500'); const blob=new Blob([JSON.stringify(r,null,2)],{type:'application/json'}); const a=document.createElement('a'); a.href=URL.createObjectURL(blob); a.download='linas-audit-events.json'; a.click(); URL.revokeObjectURL(a.href);}catch(e){showErr(e)}};

// ---------- Scheduled tasks ----------
VIEWS.tasks = async () => { setView(header('定时任务','<button class="btn sm primary" onclick="showCreateTask()">新建定时任务</button><button class="btn sm" onclick="geOpen(\'tasks\')">Shell、风扇与任务治理</button>')+'<div class="card"><div id="tasks-page">加载中…</div></div>', loadTasks); };
async function loadTasks(){ try{ const r=await api('/system/tasks'); $('#tasks-page').innerHTML=table(['名称','动作','计划','参数','状态','上次运行','上次结果','操作'],(r.items||[]).map(t=>[esc(t.name),`<span class="code">${esc(t.action)}</span>`,`<span class="code">${esc(t.schedule)}</span>`,`<span class="sub">${esc(JSON.stringify(t.payload))}</span>`,t.enabled?tag('启用','ok'):tag('停用','warn'),fmtDate(t.last_run_at),t.last_status?stateTag(t.last_status):'—',`<div class="row-actions"><button class="btn sm" onclick="runTask(${js(t.id)})">立即运行</button><button class="btn sm danger" onclick="delTask(${js(t.id)})">删除</button></div>`]),'暂无定时任务'); }catch(e){$('#tasks-page').innerHTML=`<div class="empty">${esc(e.message)}</div>`} }
window.loadTasks=loadTasks;
window.showCreateTask=async()=>{ try{ const [ds,jobs,pools]=await Promise.all([api('/files/datasets'),api('/backup/jobs'),api('/storage/overview')]); modal('新建定时任务',`<div class="form-row"><div><label>名称</label><input id="st-name" placeholder="每日快照"></div><div><label>动作</label><select id="st-action" onchange="taskFields()"><option value="backup_job">执行备份任务</option><option value="snapshot">创建 ZFS 快照</option><option value="scrub">存储池 Scrub</option></select></div></div><label>Cron 计划（5 段：分 时 日 月 周，UTC；如 0 2 * * *）</label><input id="st-cron" placeholder="0 2 * * *"><div id="st-fields"></div><div class="form-actions"><button class="btn primary" onclick="doCreateTask()">创建任务</button></div>`); window._TDS=ds.items||[]; window._TJOBS=jobs.items||[]; window._TPOOLS=pools.pools||[]; taskFields(); }catch(e){showErr(e)} };
window.taskFields=()=>{ const a=field('st-action'); const h = a==='backup_job' ? `<label>备份任务</label><select id="st-job">${(window._TJOBS||[]).map(j=>`<option value="${esc(j.id)}">${esc(j.name)}</option>`).join('')}</select>` : a==='snapshot' ? `<div class="form-row"><div><label>数据集</label><select id="st-ds">${(window._TDS||[]).map(d=>`<option value="${esc(d.id)}">${esc(d.name)}</option>`).join('')}</select></div><div><label>快照名称</label><input id="st-snap" placeholder="daily"></div></div>` : `<label>存储池</label><select id="st-pool">${(window._TPOOLS||[]).map(p=>`<option value="${esc(p.name)}">${esc(p.name)}</option>`).join('')}</select>`; $('#st-fields').innerHTML=h; };
window.doCreateTask=async()=>{ const a=field('st-action'); let payload={}; if(a==='backup_job')payload={job_id:field('st-job')}; else if(a==='snapshot')payload={dataset_id:field('st-ds'),name:field('st-snap')}; else payload={pool:field('st-pool')}; try{await api('/system/tasks',{method:'POST',body:{name:field('st-name'),schedule:field('st-cron'),action:a,payload,enabled:true}});closeModal();toast('任务已创建','ok');loadTasks();}catch(e){showErr(e)} };
window.runTask=async id=>{toast('正在执行…');try{await api(`/system/tasks/${id}/run`,{method:'POST'});toast('执行完成','ok');loadTasks();}catch(e){showErr(e)}};
window.delTask=async id=>{if(!confirm('删除该定时任务？'))return;try{await api('/system/tasks/'+id,{method:'DELETE'});toast('已删除','ok');loadTasks();}catch(e){showErr(e)}};

// ---------- System maintenance ----------
VIEWS.logs = async () => {
  setView(header('系统维护','')+`<div class="tabs" id="sys-tabs">${['系统日志','诊断与更新','时间设置','电源管理'].map((l,i)=>`<button class="tab ${i===0?'active':''}" onclick="sysTab(${i})">${l}</button>`).join('')}</div><div id="sys-page"></div>`, ()=>sysTab(0));
};
window.sysTab=async i=>{ $$('#sys-tabs .tab').forEach((t,j)=>t.classList.toggle('active',i===j)); const el=$('#sys-page'); el.innerHTML='<div class="empty">加载中…</div>';
  try{ if(i===0){ el.innerHTML=`<div class="card"><div class="toolbar"><select id="log-unit">${['linasd','linasd-priv','nginx','chrony','smbd','nfs-server','docker','libvirtd','ssh','systemd-networkd','linas-tls-init','nftables','wg-quick@wg0','linas-webdav'].map(u=>`<option>${u}</option>`).join('')}</select><select id="log-lines"><option>200</option><option>500</option><option>1000</option></select><button class="btn sm primary" onclick="loadLogs()">读取日志</button></div><pre id="log-out" class="log">尚无日志输出</pre></div>`; }
    else if(i===1){ const r=await api('/updates/status'); el.innerHTML=`<div class="card"><h3>系统更新</h3><div class="kv"><div class="k">当前版本</div><div>${esc(r.version)}</div><div class="k">活动根槽位</div><div>${esc(r.active_slot)}</div><div class="k">根设备</div><div class="code">${esc(r.root_device)}</div><div class="k">A/B 槽位</div><div>A: ${r.slots?.A?.present?'存在':'缺失'} · B: ${r.slots?.B?.present?'存在':'缺失'}</div><div class="k">更新通道</div><div>${r.update_channel?.configured?tag('已配置','ok'):tag('未配置','warn')} ${esc(r.update_channel?.note||'')}</div></div></div><div class="card" style="margin-top:14px"><h3>诊断包</h3><p class="sub">打包系统指标、最近 1000 行日志、失败单元；口令、令牌、手机号、身份证号与邮箱已脱敏，诊断包保留 24 小时后自动清理。</p><div class="toolbar"><button class="btn primary" onclick="downloadDiagnostics()">生成并下载诊断包</button><button class="btn sm" onclick="loadDiagPkgs()">刷新列表</button></div><div id="diag-pkgs"></div></div>`; loadDiagPkgs(); }
    else if(i===2){ const [tz,ntp]=await Promise.all([api('/settings/timezone'),api('/settings/ntp')]); el.innerHTML=`<div class="grid g2"><div class="card"><h3>时区</h3><label>IANA 时区</label><input id="tz-val" value="${esc(tz.value||tz.timezone||'')}" placeholder="Asia/Shanghai"><p class="sub">当前版本：${esc(tz.version||'-')}（写入时自动携带 If-Match）</p><div class="form-actions"><button class="btn primary" onclick="saveTimezone(${js(tz.version||'')})">保存时区</button></div></div><div class="card"><h3>NTP 时间同步</h3><label>启用 NTP</label><select id="ntp-en"><option value="1" ${ntp.enabled?'selected':''}>启用</option><option value="0" ${!ntp.enabled?'selected':''}>停用</option></select><label>NTP 服务器（每行一个）</label><textarea id="ntp-srv" rows="4">${esc((ntp.servers||[]).join('\n'))}</textarea><div class="form-actions"><button class="btn primary" onclick="saveNtp(${js(ntp.version||'')})">保存 NTP</button><button class="btn" onclick="syncNtp()">立即同步</button></div></div></div>`; }
    else { el.innerHTML=`<div class="card"><h3>电源操作</h3><p class="sub">重启或关机将中断全部服务与共享连接。</p><div class="form-row"><div><label>操作</label><select id="pw-action"><option value="reboot">重启</option><option value="poweroff">关机</option></select></div><div><label>确认文本（输入 REBOOT 或 POWEROFF）</label><input id="pw-confirm"></div></div><div class="form-actions"><button class="btn danger" onclick="doPower()">执行电源操作</button></div></div>`; }
  }catch(e){ el.innerHTML=`<div class="card"><div class="empty">${esc(e.message)}</div></div>`; }
};
window.sysTab=sysTab;
window.loadLogs=async()=>{const out=$('#log-out'); out.textContent='加载中…'; try{const r=await api(`/system/logs?unit=${encodeURIComponent(field('log-unit'))}&lines=${field('log-lines')}`); out.textContent=r.text||'(空)';}catch(e){out.textContent=e.message;}};
window.downloadDiagnostics=async()=>{toast('正在生成诊断包…'); try{const res=await api('/system/diagnostics',{raw:true}); if(!res.ok) throw new Error('HTTP '+res.status); const blob=await res.blob(); const a=document.createElement('a'); a.href=URL.createObjectURL(blob); a.download='linas-diagnostics.zip'; a.click(); URL.revokeObjectURL(a.href); toast('诊断包已开始下载','ok'); loadDiagPkgs(); }catch(e){showErr(e)}};
window.loadDiagPkgs=async()=>{const box=$('#diag-pkgs'); if(!box) return; try{const r=await api('/system/diagnostics/packages'); box.innerHTML=(r.items||[]).length?table(['文件名','大小','SHA-256','创建时间','到期时间','操作'],(r.items||[]).map(p=>[esc(p.filename),fmtBytes(p.size_bytes),`<span class="code" title="${esc(p.sha256)}">${esc((p.sha256||'').slice(0,16))}…</span>`,fmtDate(p.created_at),fmtDate(p.expires_at),`<div class="row-actions"><a class="btn sm" href="/api/v1/system/diagnostics/packages/${encodeURIComponent(p.id)}/download" target="_blank">下载</a><button class="btn sm danger" onclick="deleteDiagPkg(${js(p.id)})">删除</button></div>`]),'暂无诊断包'):'<div class="empty">暂无诊断包。</div>';}catch(e){box.innerHTML=`<div class="empty">${esc(e.message)}</div>`}};
window.deleteDiagPkg=async id=>{if(!confirm('确定删除该诊断包？')) return; try{await api('/system/diagnostics/packages/'+id,{method:'DELETE'});toast('已删除','ok');loadDiagPkgs()}catch(e){showErr(e)}};
window.saveTimezone=async v=>{try{await api('/settings/timezone',{method:'PUT',headers:v?{'If-Match':'"'+v+'"'}:{},body:{timezone:field('tz-val')}});toast('时区已更新','ok');sysTab(2);}catch(e){showErr(e)}};
window.saveNtp=async v=>{try{await api('/settings/ntp',{method:'PUT',headers:v?{'If-Match':'"'+v+'"'}:{},body:{enabled:field('ntp-en')==='1',servers:$('#ntp-srv').value.split('\n').map(s=>s.trim()).filter(Boolean)}});toast('NTP 配置已保存','ok');sysTab(2);}catch(e){showErr(e)}};
window.syncNtp=async()=>{try{await api('/system/ntp/sync',{method:'POST'});toast('已触发立即同步','ok');}catch(e){showErr(e)}};
window.doPower=async()=>{const action=field('pw-action'); if(!confirm('确定执行 '+action+'？'))return; try{await api('/system/power',{method:'POST',body:{action,confirm:field('pw-confirm')}});toast('电源操作已下发，设备将很快离线','ok');}catch(e){showErr(e)}};

// ---------- Public share ----------
let PUBLIC = {token:'', pass:''};
async function renderPublic(token){
  PUBLIC={token,pass:''};
  $('#app').innerHTML=`<div class="auth-wrap"><div class="auth-card"><div class="brand"><div class="brand-mark" aria-hidden="true"><svg viewBox="0 0 32 32" fill="none"><path d="M6 8.5 16 3l10 5.5v15L16 29 6 23.5z" stroke="currentColor" stroke-width="1.8"/><path d="M11 12.5h10M11 17h10M11 21.5h6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><circle cx="23" cy="21.5" r="1.5" fill="currentColor"/></svg></div><div><b>LINAS 分享</b><div class="sub">加密文件分享</div></div></div><div id="pub-box">正在打开分享…</div></div></div>`;
  try{ const info=await api('/public/links/'+token,{noAuthRedirect:true}); drawPublic(info); }catch(e){ $('#pub-box').innerHTML=`<div class="empty">${esc(e.message)}</div>`; }
}
function drawPublic(info){ const pwReq=info.requires_password;
  $('#pub-box').innerHTML=`<h1>${esc(info.name||'分享文件')}</h1><p class="sub">${info.kind==='directory'?'目录':'文件'} · ${info.kind==='directory'?'':fmtBytes(info.size)}${info.expires_at?' · 有效期至 '+fmtDate(info.expires_at):''}</p>
    ${pwReq?`<label>访问密码</label><input id="pub-pass" type="password" placeholder="分享密码"><div class="form-actions"><button class="btn primary" onclick="publicOpen(${js(info)})">验证并打开</button></div>`:`<div class="form-actions"><button class="btn primary" onclick="publicOpen(${js(info)})">下载文件</button></div>`}
    ${info.allow_upload?`<hr class="rule"><h3>上传文件</h3><input id="pub-file" type="file"><div class="form-actions"><button class="btn" onclick="publicUpload()">上传到该分享</button></div>`:''}`;
}
window.publicOpen=async info=>{ PUBLIC.pass=$('#pub-pass')?.value||''; const qs=PUBLIC.pass?'?password='+encodeURIComponent(PUBLIC.pass):''; if(info.kind==='directory'){ window.open(`/api/v1/public/links/${PUBLIC.token}/download${qs}`,'_blank'); return; } location.href=`/api/v1/public/links/${PUBLIC.token}/download${qs}`; };
window.publicUpload=async()=>{ const f=$('#pub-file').files[0]; if(!f) return toast('未选择文件','err'); const qs='?name='+encodeURIComponent(f.name)+(PUBLIC.pass?'&password='+encodeURIComponent(PUBLIC.pass):''); try{ const res=await fetch(`/api/v1/public/links/${PUBLIC.token}/upload${qs}`,{method:'POST',body:f}); if(!res.ok){ const d=await res.json().catch(()=>({})); throw new Error(errText(d)); } toast('上传成功','ok'); }catch(e){showErr(e)} };

// ---------- File requests ----------
let PUBLIC_FR = {slug:'', password:''};
window.showNewFileRequest=()=>{ if(!FILE.ds) return toast('未选择数据集','err'); modal('收集文件', `<label>标题</label><input id="fr-title" maxlength="120" placeholder="例如：合同收集"><label>说明（可选）</label><textarea id="fr-desc" rows="2" maxlength="1024"></textarea><div class="form-row"><div><label>目标数据集</label><select id="fr-ds">${FILE.datasets.map(d=>`<option value="${esc(d.id)}" ${d.id===FILE.ds?'selected':''}>${esc(d.name)}</option>`).join('')}</select></div><div><label>收件子目录</label><input id="fr-inbox" value="上传收件箱"></div></div><div class="form-row"><div><label>有效期（1–90 天）</label><input id="fr-days" type="number" min="1" max="90" value="7"></div><div><label>最多文件数</label><input id="fr-maxfiles" type="number" min="1" max="10000" value="20"></div><div><label>最大总容量（MB）</label><input id="fr-maxtotal" type="number" min="1" value="2048"></div></div><div class="form-row"><div><label>访问密码（可选，≥6 位）</label><input id="fr-pass" type="password"></div><div><label>允许扩展名（逗号分隔，留空不限）</label><input id="fr-exts" placeholder="pdf,jpg,png"></div></div><div class="form-actions"><button class="btn primary" onclick="doCreateFileRequest()">创建文件请求</button></div>`); };
window.doCreateFileRequest=async()=>{ const body={dataset_id:field('fr-ds'),subpath:FILE.path,inbox:field('fr-inbox')||'上传收件箱',title:field('fr-title'),description:field('fr-desc'),expires_in_days:Number(field('fr-days')||7),max_files:Number(field('fr-maxfiles')||20),max_total_bytes:Math.max(1,Number(field('fr-maxtotal')||2048))*1024*1024,allowed_extensions:(field('fr-exts')||'').split(',').map(x=>x.trim()).filter(Boolean)}; if(field('fr-pass')) body.password=$('#fr-pass').value; try{ const r=await api('/file-requests',{method:'POST',body}); const url=location.origin+'/r/'+r.slug; modal('文件请求已创建',`<p>公开上传链接：<a href="${esc(url)}" target="_blank">${esc(url)}</a></p><p class="sub">收件目录：${esc(r.subpath)} · 有效期至 ${fmtDate(r.expires_at)}</p><div class="form-actions"><button class="btn" onclick="navigator.clipboard&&navigator.clipboard.writeText(${js(url)});toast('已复制链接','ok')">复制链接</button><button class="btn primary" onclick="closeModal();FILE.view='requests';renderFileArea()">查看文件请求</button></div>`); }catch(e){showErr(e)} };
window.copyFileRequestUrl=slug=>{ const url=location.origin+'/r/'+slug; if(navigator.clipboard) navigator.clipboard.writeText(url).then(()=>toast('已复制链接','ok')).catch(()=>toast(url)); else toast(url); };
window.revokeFileRequest=async id=>{ if(!confirm('确定撤销该文件请求？撤销后访客将无法继续上传，已收文件会保留。')) return; try{await api('/file-requests/'+id+'/revoke',{method:'POST',body:{}});toast('已撤销','ok');renderFileArea()}catch(e){showErr(e)} };

async function renderFileRequest(slug){
  PUBLIC_FR={slug,password:''};
  $('#app').innerHTML=`<div class="auth-wrap"><div class="auth-card"><div class="brand"><div class="brand-mark" aria-hidden="true"><svg viewBox="0 0 32 32" fill="none"><path d="M6 8.5 16 3l10 5.5v15L16 29 6 23.5z" stroke="currentColor" stroke-width="1.8"/><path d="M11 12.5h10M11 17h10M11 21.5h6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><circle cx="23" cy="21.5" r="1.5" fill="currentColor"/></svg></div><div><b>LINAS 文件收集</b><div class="sub">仅上传 · 不泄露目录</div></div></div><div id="fr-public-box">正在加载…</div></div></div>`;
  try{ const r=await api('/public/file-requests/'+encodeURIComponent(slug),{noAuthRedirect:true}); drawFileRequest(r); }catch(e){ $('#fr-public-box').innerHTML=`<div class="empty">${esc(e.message)}</div>`; }
}
function drawFileRequest(r){ const it=r.item||{}; const exts=it.allowed_extensions||[];
  const closed = !r.active;
  $('#fr-public-box').innerHTML=`<h1>${esc(it.title||'文件收集')}</h1>${it.description?`<p class="sub fr-desc">${esc(it.description)}</p>`:''}<p class="sub">剩余 ${it.remaining_files} 个文件 · ${fmtBytes(it.remaining_bytes)} · 单文件上限 ${fmtBytes(it.max_file_bytes)} · 有效期至 ${fmtDate(it.expires_at)}</p>${exts.length?`<p class="sub">允许类型：${exts.map(e=>esc(e)).join('、')}</p>`:''}${closed?`<div class="empty">${it.state==='revoked'?'该文件请求已撤销':it.state==='expired'?'该文件请求已过期':'该文件请求已收满'}</div>`:`${it.requires_password?`<label>访问密码</label><input id="fr-pub-pass" type="password" autocomplete="off" placeholder="访问密码">`:''}<label>选择文件（可多选）</label><input id="fr-pub-files" type="file" multiple ${exts.length?`accept="${exts.map(e=>'.'+esc(e)).join(',')}"`:''}><div id="fr-pub-progress" class="sub"></div><div class="form-actions"><button class="btn primary" id="fr-pub-btn" onclick="publicFrUpload()">开始上传</button></div>`}`;
}
window.publicFrUpload=async()=>{ const input=$('#fr-pub-files'); const files=[...input.files]; if(!files.length) return toast('未选择文件','err'); const pass=$('#fr-pub-pass')?.value||''; PUBLIC_FR.password=pass; const prog=$('#fr-pub-progress'); const btn=$('#fr-pub-btn'); btn.disabled=true; let ok=0; const errs=[];
  for(let i=0;i<files.length;i++){ const f=files[i]; prog.textContent=`正在上传 ${i+1}/${files.length}：${f.name}（${fmtBytes(f.size)}）`; try{ const qs='?name='+encodeURIComponent(f.name)+(pass?'&password='+encodeURIComponent(pass):''); const res=await fetch(`/api/v1/public/file-requests/${encodeURIComponent(PUBLIC_FR.slug)}/files${qs}`,{method:'POST',body:f,headers:pass?{'X-Request-Password':pass}:{}}); const d=await res.json().catch(()=>({})); if(!res.ok) throw new Error(errText(d)); ok++; }catch(e){ errs.push(`${f.name}：${e.message}`); } }
  btn.disabled=false; prog.textContent=`完成：成功 ${ok} 个${errs.length?'，失败 '+errs.length+' 个：'+errs.join('；'):''}`; if(ok) toast('上传完成','ok'); try{ const nr=await api('/public/file-requests/'+encodeURIComponent(PUBLIC_FR.slug),{noAuthRedirect:true}); const keep=nr.item?.requires_password; drawFileRequest(nr); if(keep){ const p=$('#fr-pub-pass'); if(p)p.value=pass; } const pr=$('#fr-pub-progress'); if(pr)pr.textContent=prog.textContent; }catch(_){}
};

// alias page names
VIEWS.maintenance = VIEWS.logs;
window.addEventListener('hashchange', ()=>{ const k=((location.hash||'').replace(/^#\/?/,'').split('/')[0]); if(ME && k && k!==CURRENT) go(k); });

// ================= Extended NAS feature views =================
function rememberMedia(items){ const map = window._MEDIA_CACHE || (window._MEDIA_CACHE = new Map()); (items||[]).forEach(x=>{ if(x && x.id) map.set(x.id, x); }); window._MEDIA_PHOTOS=[...map.values()]; return window._MEDIA_PHOTOS; }
function refreshMediaViews(){ return loadMedia(); }
window.refreshMediaViews=refreshMediaViews;
window.openSiblingApp = k => {
  if(k === 'media') k = 'videos';
  if(window.parent!==window && typeof window.parent.osOpen==='function') return window.parent.osOpen(k);
  if(window.__LINAS_STANDALONE_APP){
    const entry = {videos:'/apps/cinema/', photos:'/apps/photos/', music:'/apps/music/'}[k];
    const dedicatedPorts = {videos:'8005', photos:'8006', music:'8007'};
    if(entry && Object.values(dedicatedPorts).includes(location.port)){
      location.href = `${location.protocol}//${location.hostname}:${dedicatedPorts[k]}/`;
      return;
    }
    if(entry){ location.href = entry; return; }
  }
  go(k);
};
function albumCards(items){ if(!items.length) return '<div class="empty">还没有相册。新建相册后，把照片与视频按主题收拢在一起。</div>'; return '<div class="album-grid">'+items.map(a=>`<article class="album-card"><div class="album-cover"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#i-image"></use></svg></div><div class="album-meta"><b>${esc(a.name)}</b><span>${a.item_count||0} 项 · ${a.mine?'我的相册':esc(a.description||'共享相册')}</span><div class="row-actions"><button class="btn sm" onclick="showAlbumItems(${js(a.id)})">浏览</button>${(a.mine||a.owner_id==='')?`<button class="btn sm" onclick="addAlbumItem(${js(a.id)})">添加</button><button class="btn sm" onclick="shareAlbum(${js(a.id)})">共享</button><button class="btn sm danger" onclick="delAlbum(${js(a.id)})">删除</button>`:''}</div></div></article>`).join('')+'</div>'; }
window.showCreateAlbum=()=>{ modal('新建相册', '<label>相册名称</label><input id="album-name" maxlength="64" placeholder="例如：家庭旅行"><p class="sub">相册只保存媒体引用，不会移动原文件。</p><div class="form-actions"><button class="btn primary" onclick="addAlbum()">创建相册</button></div>'); setTimeout(()=>$('#album-name')?.focus(),30); };

VIEWS.media = async () => { if(typeof go==='function') go('videos'); };
async function loadMediaHub() {
  try {
    const [libs, recent, dlna] = await Promise.all([api('/media/libraries'), api('/media/photos?page_size=24'), api('/media/dlna')]);
    window._MEDIA_LIBS = libs.items || [];
    $('#media-libs').innerHTML = table(['名称','数据集','子路径','状态','操作'], (libs.items||[]).map(l=>[esc(l.name), `<span class="code">${esc(l.dataset_name||l.dataset_id)}</span>`, esc(l.subpath||'/'), l.enabled?tag('启用','ok'):tag('停用','warn'), `<div class="row-actions"><button class="btn sm" onclick="scanMediaLib(${js(l.id)})">扫描</button><button class="btn sm danger" onclick="delMediaLib(${js(l.id)})">删除</button></div>`]), '暂无媒体库');
    $('#media-recent').innerHTML = mediaPhotoGrid(recent.items||[],'暂无已索引媒体');
    const d = dlna.config || {};
    $('#media-dlna').innerHTML = table(['启用','端口','媒体库','用户组','服务状态','操作'], [[d.enabled?tag('已启用','ok'):tag('未启用','warn'), d.port||8200, (d.library_ids||[]).length, (d.user_groups||[]).join(', ')||'-', stateTag(dlna.service_state||'unknown'), `<button class="btn sm" onclick="editDlna()">配置</button>`]]);
  } catch(e) { if($('#media-libs')) $('#media-libs').innerHTML = '<div class="empty">'+esc(e.message)+'</div>'; }
}
function loadMedia(){ const k=CURRENT; if(k==='photos') return loadPhotosPage(); if(k==='videos') return loadVideosPage(); if(k==='music') return loadMusicPage(); return loadMediaHub(); }

VIEWS.photos = async () => {
  setView(header('相册','<button class="btn sm primary" onclick="showCreateAlbum()">新建相册</button><button class="btn sm" onclick="showMediaDuplicates()">查找重复项</button><button class="btn sm" onclick="loadPhotosPage()">刷新</button>')+'<div id="photos-page"><div class="empty">加载中…</div></div>', loadPhotosPage);
};
async function loadPhotosPage(){
  const root=$('#photos-page'); if(!root) return;
  try {
    const [albums, people, favorites] = await Promise.all([api('/media/albums'), api('/media/people'), api('/media/photos?favorite=1&page_size=24')]);
    rememberMedia(favorites.items||[]);
    const peopleHtml=(people.items||[]).length ? '<div class="photo-grid">'+(people.items||[]).map(p=>`<article class="photo-card"><div class="photo-thumb">${p.cover_photo_id?`<img loading="lazy" src="/api/v1/media/photos/${encodeURIComponent(p.cover_photo_id)}/stream" alt="${esc(p.name)}">`:`<svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#i-user"></use></svg>`}</div><b>${esc(p.name)}</b><div class="sub">${p.face_count} 张人脸样本</div><div class="row-actions"><button class="btn sm" onclick="renamePerson(${js(p.id)},${js(p.name)})">重命名</button><button class="btn sm" onclick="mergePerson(${js(p.id)})">合并</button><button class="btn sm" onclick="hidePerson(${js(p.id)})">隐藏</button></div></article>`).join('')+'</div>' : '<div class="empty">尚无人物索引</div>';
    root.innerHTML = `<section class="card"><div class="section-head"><div><h3>我的相册</h3><p class="sub">按主题整理照片与视频，可共享给其他成员。</p></div></div>${albumCards(albums.items||[])}</section>
      <section class="card" style="margin-top:18px"><div class="section-head"><div><h3>人物</h3><p class="sub">由本地 YuNet + SFace 模型离线提取，照片不会离开设备。</p></div></div>${peopleHtml}</section>
      <section class="card" style="margin-top:18px"><div class="section-head"><div><h3>收藏</h3><p class="sub">在照片或视频上点按收藏后会出现在这里。</p></div></div>${mediaPhotoGrid(favorites.items||[],'还没有收藏的照片或视频')}</section>`;
  } catch(e){ root.innerHTML='<div class="card"><div class="empty">'+esc(e.message)+'</div></div>'; }
}

VIEWS.videos = async () => {
  setView(header('视频','<button class="btn sm" onclick="loadVideosPage()">刷新</button>')+'<div id="videos-page"><div class="empty">加载中…</div></div>', loadVideosPage);
};
async function loadVideosPage(){
  const root=$('#videos-page'); if(!root) return;
  try {
    const [progress, videos] = await Promise.all([api('/media/progress?continue=1'), api('/media/photos?page_size=96&media_type=video')]);
    rememberMedia(videos.items||[]);
    const progressHtml = (progress.items||[]).length ? '<div class="video-progress-list">'+(progress.items||[]).map(p=>{ (window._VIDEO_PROGRESS||(window._VIDEO_PROGRESS={}))[p.photo_id]=p.position_seconds||0; return `<div class="video-progress-item"><div><b>${esc(p.title||p.filename)}</b><span class="sub">${fmtDuration(p.position_seconds)} / ${fmtDuration(p.duration_seconds)}</span><div class="bar"><i style="width:${p.duration_seconds?Math.min(100,Math.round(p.position_seconds/p.duration_seconds*100)):0}%"></i></div></div><button class="btn sm" onclick="playVideo(${js(p.photo_id)})">继续播放</button></div>`; }).join('')+'</div>' : '<div class="empty">暂时没有未看完的视频</div>';
    root.innerHTML = `<section class="card"><div class="section-head"><div><h3>继续观看</h3><p class="sub">从上次停下的位置继续播放视频。</p></div></div>${progressHtml}</section>
      <section class="card" style="margin-top:18px"><div class="section-head"><div><h3>视频库</h3><p class="sub">媒体库中已索引的视频文件。</p></div></div>${mediaPhotoGrid(videos.items||[],'还没有索引到视频')}</section><div class="media-player-wrap"><video id="video-player" class="media-video hidden" controls playsinline></video><div class="sub" id="video-now"></div></div>`;
  } catch(e){ root.innerHTML='<div class="card"><div class="empty">'+esc(e.message)+'</div></div>'; }
}

VIEWS.music = async () => {
  setView(header('音乐','<button class="btn sm primary" onclick="showCreatePlaylist()">新建歌单</button><button class="btn sm" onclick="loadMusicPage()">刷新</button>')+'<div id="music-page"><div class="empty">加载中…</div></div>', loadMusicPage);
};
window.showCreatePlaylist=()=>{ modal('新建歌单', '<label>歌单名称</label><input id="playlist-name" maxlength="64" placeholder="例如：夜间轻音乐"><label class="check-inline"><input id="playlist-public" type="checkbox">公开给音乐库用户</label><div class="form-actions"><button class="btn primary" onclick="addPlaylist()">创建歌单</button></div>'); setTimeout(()=>$('#playlist-name')?.focus(),30); };
async function loadMusicPage(){
  const root=$('#music-page'); if(!root) return;
  try {
    const [playlists, tracks] = await Promise.all([api('/media/playlists'), api('/media/photos?page_size=96&media_type=audio')]);
    rememberMedia(tracks.items||[]);
    root.innerHTML = `<section class="card"><div class="section-head"><div><h3>歌单</h3><p class="sub">按场景整理本地音乐，可公开给音乐库用户。</p></div></div><div id="media-playlists"></div><div id="media-playlist-tracks" style="margin-top:14px"></div></section>
      <section class="card" style="margin-top:18px"><div class="section-head"><div><h3>音乐库</h3><p class="sub">媒体库中已索引的音频文件。</p></div></div>${mediaPhotoGrid(tracks.items||[],'还没有索引到音乐')}</section><div class="media-player-wrap"><audio id="media-player" controls class="hidden" style="width:100%"></audio><div class="sub" id="media-now"></div></div>`;
    $('#media-playlists').innerHTML = table(['名称','可见性','曲目','操作'], (playlists.items||[]).map(p=>[esc(p.name), p.is_public?tag('公开','ok'):tag('私有','info'), p.track_count||0, `<div class="row-actions"><button class="btn sm" onclick="openPlaylist(${js(p.id)})">查看曲目</button>${p.mine?`<button class="btn sm danger" onclick="delPlaylist(${js(p.id)})">删除</button>`:''}</div>`]), '暂无歌单');
  } catch(e){ root.innerHTML='<div class="card"><div class="empty">'+esc(e.message)+'</div></div>'; }
}
window.addMediaLib = async () => { try { const ds = await api('/files/datasets'); const items = ds.items || []; if(!items.length) return toast('尚未创建 ZFS 数据集','err'); const dsid = prompt('数据集 ID：\n' + items.map(x=>x.id+' · '+x.name).join('\n')); if(!dsid) return; const name = prompt('媒体库名称'); if(!name) return; const subpath = prompt('子路径（可留空）','') || ''; await api('/media/libraries',{method:'POST',body:{name,dataset_id:dsid,subpath}}); toast('媒体库已创建','ok'); loadMedia(); } catch(e){showErr(e)} };
window.scanMediaLib = async id => { try { const r=await api('/media/libraries/'+id+'/scan',{method:'POST'}); toast('扫描完成：发现 '+r.files_indexed+' 个媒体文件','ok'); loadMedia(); } catch(e){showErr(e)} };
window.delMediaLib = async id => { if(!confirm('删除媒体库及其索引？')) return; try { await api('/media/libraries/'+id,{method:'DELETE'}); loadMedia(); } catch(e){showErr(e)} };
window.aiIndexMedia = async () => { try { const r=await api('/media/photos/ai-index',{method:'POST'}); toast('AI 索引完成：'+JSON.stringify(r),'ok'); loadMedia(); } catch(e){showErr(e)} };
window.addAlbum = async () => { const name=field('album-name'); if(!name) return toast('相册名称','err'); try { await api('/media/albums',{method:'POST',body:{name,description:''}}); closeModal(); toast('相册已创建','ok'); loadMedia(); } catch(e){showErr(e)} };
window.delAlbum = async id => { if(!confirm('删除相册？')) return; try { await api('/media/albums/'+id,{method:'DELETE'}); loadMedia(); } catch(e){showErr(e)} };
window.addAlbumItem = async id => { const pid=prompt('输入照片 ID'); if(!pid) return; try { await api('/media/albums/'+id+'/items',{method:'POST',body:{photo_id:pid}}); toast('已添加','ok'); } catch(e){showErr(e)} };
window.editDlna = async () => { try { const r=await api('/media/dlna'); const c=r.config||{}; const port=prompt('DLNA 端口', String(c.port||8200)); const libs=prompt('媒体库 ID（逗号分隔）', (c.library_ids||[]).join(',')); const groups=prompt('允许访问的用户组（ID 或名称，逗号分隔）', (c.user_groups||[]).join(',')); const clients=prompt('允许访问的客户端 IP/CIDR（逗号分隔；留空默认局域网）', (c.allowed_clients||[]).join(',')); const enabled=confirm('启用 DLNA？'); await api('/media/dlna',{method:'PUT',body:{enabled,port:Number(port),library_ids:(libs||'').split(',').map(s=>s.trim()).filter(Boolean),user_groups:(groups||'').split(',').map(s=>s.trim()).filter(Boolean),allowed_clients:(clients||'').split(',').map(s=>s.trim()).filter(Boolean)}}); toast('DLNA 已更新','ok'); loadMedia(); } catch(e){showErr(e)} };

VIEWS.iscsi = async () => {
  setView(header('iSCSI 存储','<button class="btn sm primary" onclick="addIscsiTarget()">新建目标</button>')+'<div class="card"><h3>iSCSI 状态</h3><div id="iscsi-summary"></div></div><div class="card" style="margin-top:14px"><h3>iSCSI 目标</h3><div id="iscsi-list"></div></div>', loadIscsi);
};
async function loadIscsi(){ try { const [s,t] = await Promise.all([api('/iscsi/summary'),api('/iscsi/targets')]); window._ISCSI=s; $('#iscsi-summary').innerHTML = table(['目标数','LUN 数','Initiator 数','targetcli','默认拒绝未知 Initiator'], [[s.targets,s.luns,s.initiators,s.targetcli_available?tag('可用','ok'):tag('不可用','err'),s.default_deny_unknown?tag('是','ok'):tag('否','err')]]); $('#iscsi-list').innerHTML = (t.items||[]).map(x=>`<div class="card"><h3>${esc(x.name)} <span class="code">${esc(x.iqn)}</span></h3><p class="sub">${esc(x.description||'')}</p><div class="row-actions"><button class="btn sm" onclick="addIscsiLun(${js(x.id)})">添加 LUN</button><button class="btn sm" onclick="addIscsiInit(${js(x.id)})">添加 Initiator</button><button class="btn sm danger" onclick="delIscsiTarget(${js(x.id)})">删除目标</button></div>`+table(['LUN','名称','容量','操作'],(x.luns||[]).map(l=>[l.lun,esc(l.name),fmtBytes(l.size_bytes),`<button class="btn sm danger" onclick="delIscsiLun(${js(x.id)},${js(l.id)})">删除</button>`]),'暂无 LUN')+table(['Initiator IQN','CHAP','双向 CHAP','操作'],(x.initiators||[]).map(i=>[`<span class="code">${esc(i.iqn)}</span>`,i.chap_enabled?tag('启用','ok'):tag('未启用','warn'),i.mutual_chap?tag('启用','ok'):'-',`<button class="btn sm danger" onclick="delIscsiInit(${js(x.id)},${js(i.id)})">删除</button>`]),'暂无 Initiator')+'</div>').join('') || '<div class="empty">暂无 iSCSI 目标</div>'; } catch(e){$('#iscsi-list').innerHTML='<div class="empty">'+esc(e.message)+'</div>';} }
window.addIscsiTarget = async () => { const name=prompt('目标名称（字母数字 - _）'); if(!name) return; const description=prompt('描述','') || ''; try { await api('/iscsi/targets',{method:'POST',body:{name,description}}); toast('已创建 iSCSI 目标','ok'); loadIscsi(); } catch(e){showErr(e)} };
window.delIscsiTarget = async id => { if(!confirm('删除 iSCSI 目标及其 LUN？')) return; try { await api('/iscsi/targets/'+id,{method:'DELETE'}); loadIscsi(); } catch(e){showErr(e)} };
window.addIscsiLun = async id => { const name=prompt('LUN 名称'); if(!name) return; const size=Number(prompt('容量（GB）','10')); try { await api('/iscsi/targets/'+id+'/luns',{method:'POST',body:{name,size_gb:size}}); toast('LUN 已创建','ok'); loadIscsi(); } catch(e){showErr(e)} };
window.delIscsiLun = async (id,lid) => { if(!confirm('删除 LUN 及其后端文件？')) return; try { await api('/iscsi/targets/'+id+'/luns/'+lid,{method:'DELETE'}); loadIscsi(); } catch(e){showErr(e)} };
window.addIscsiInit = async id => { const iqn=prompt('Initiator IQN（如 iqn.2026-12.local.client:init1）'); if(!iqn) return; const chap=confirm('启用单向 CHAP？'); const user=chap?prompt('CHAP 用户名'):null; const pass=chap?prompt('CHAP 口令（至少 8 位）'):null; const mutual=chap?confirm('启用双向 CHAP？'):false; const muser=mutual?prompt('Mutual 用户名'):null; const mpass=mutual?prompt('Mutual 口令（至少 8 位）'):null; const body={iqn,chap_user:user,chap_password:pass,mutual_user:muser,mutual_password:mpass}; try { await api('/iscsi/targets/'+id+'/initiators',{method:'POST',body}); toast('Initiator 已添加','ok'); loadIscsi(); } catch(e){showErr(e)} };
window.delIscsiInit = async (id,iid) => { if(!confirm('移除该 Initiator 访问权限？')) return; try { await api('/iscsi/targets/'+id+'/initiators/'+iid,{method:'DELETE'}); loadIscsi(); } catch(e){showErr(e)} };

VIEWS.mounts = async () => {
  setView(header('外接与远程挂载','<button class="btn sm primary" onclick="addRemoteMount()">添加远程挂载</button>')+'<div class="card"><h3>外接存储设备</h3><div id="ext-devices"></div></div><div class="card" style="margin-top:14px"><h3>已挂载外接卷</h3><div id="ext-mounts"></div></div><div class="card" style="margin-top:14px"><h3>远程挂载（SMB / NFS）</h3><div id="remote-mounts"></div></div>', loadMounts);
};
async function loadMounts(){ try { const [e,r]=await Promise.all([api('/storage/external'),api('/storage/remote-mounts')]); window._EXT=e; window._REMOTE=r; $('#ext-devices').innerHTML=table(['设备','文件系统','标签','容量','挂载点','支持','操作'],(e.devices||[]).map(d=>[`<span class="code">${esc(d.device)}</span>`,esc(d.fs_type||'未格式化'),esc(d.label||'-'),fmtBytes(d.size_bytes),esc(d.mountpoint||'-'),d.supported?tag('支持','ok'):tag('不支持','warn'),d.supported?`<button class="btn sm primary" onclick="mountExt(${js(d.device)})">挂载</button>`:'-'])); $('#ext-mounts').innerHTML=table(['设备','文件系统','挂载点','只读','自动挂载','状态','操作'],(e.mounts||[]).map(m=>[`<span class="code">${esc(m.device)}</span>`,esc(m.fs_type),esc(m.mount_path),m.readonly?tag('只读','info'):tag('读写','ok'),m.auto_mount?tag('已开启','ok'):tag('关闭','warn'),m.mounted?tag('已挂载','ok'):tag('已卸载','warn'),`<div class="row-actions">${m.mounted?`<button class="btn sm danger" onclick="unmountExt(${js(m.mount_path)})">卸载</button>`:''}<button class="btn sm" onclick="toggleExtAuto(${js(m.mount_path)},${m.auto_mount?'false':'true'})">${m.auto_mount?'关闭自动挂载':'开启自动挂载'}</button></div>`]),'暂无外接卷'); $('#remote-mounts').innerHTML=table(['名称','协议','源','挂载点','状态','操作'],(r.items||[]).map(m=>[esc(m.name),tag(m.protocol,'info'),`<span class="code">${esc(m.source)}</span>`,esc(m.mount_path),m.mounted?tag('已挂载','ok'):tag('未挂载','warn'),`<div class="row-actions">${m.mounted?`<button class="btn sm" onclick="remoteAct(${js(m.id)},'unmount')">卸载</button>`:`<button class="btn sm" onclick="remoteAct(${js(m.id)},'mount')">挂载</button>`}<button class="btn sm danger" onclick="delRemote(${js(m.id)})">删除</button></div>`]),'暂无远程挂载'); } catch(e){$('#ext-devices').innerHTML='<div class="empty">'+esc(e.message)+'</div>';} }
window.mountExt = async device => { const ro=confirm('以只读方式挂载？'); const auto=confirm('以后插入该磁盘时自动挂载？'); try { const r=await api('/storage/external/mount',{method:'POST',body:{device,readonly:ro,auto_mount:auto}}); toast('已挂载到 '+r.mount_path+(auto?'（已开启自动挂载）':''),'ok'); loadMounts(); } catch(e){showErr(e)} };
window.toggleExtAuto = async (mount_path, auto) => { try { await api('/storage/external/auto-mount',{method:'PUT',body:{mount_path,auto_mount:auto}}); toast(auto?'已开启插入自动挂载':'已关闭自动挂载','ok'); loadMounts(); } catch(e){showErr(e)} };
window.unmountExt = async mount_path => { try { await api('/storage/external/unmount',{method:'POST',body:{mount_path}}); toast('已卸载','ok'); loadMounts(); } catch(e){showErr(e)} };
window.addRemoteMount = async () => { const name=prompt('挂载名称（字母数字 - _）'); if(!name) return; const protocol=confirm('选择 SMB？取消为 NFS'); const source=prompt(protocol?'SMB 源 //host/share':'NFS 源 host:/path'); if(!source) return; const username=protocol?prompt('用户名（可留空）','')||'':' '; const password=protocol?prompt('密码','')||'':null; const options=prompt('挂载选项（可留空）','')||''; try { await api('/storage/remote-mounts',{method:'POST',body:{name,protocol:protocol?'smb':'nfs',source,username:username.trim(),password,options,mount_now:true}}); toast('远程挂载已创建','ok'); loadMounts(); } catch(e){showErr(e)} };
window.remoteAct = async (id,act) => { try { await api('/storage/remote-mounts/'+id+'/'+act,{method:'POST'}); toast('操作成功','ok'); loadMounts(); } catch(e){showErr(e)} };
window.delRemote = async id => { if(!confirm('删除远程挂载配置？')) return; try { await api('/storage/remote-mounts/'+id,{method:'DELETE'}); loadMounts(); } catch(e){showErr(e)} };

VIEWS.ddns = async () => {
  setView(header('DDNS 与 ACME 证书','<button class="btn sm primary" onclick="addDdns()">新增 DDNS</button><button class="btn sm" onclick="requestAcme()">申请证书</button>')+'<div class="card"><h3>动态 DNS</h3><div id="ddns-list"></div></div><div class="card" style="margin-top:14px"><h3>Let\'s Encrypt 证书</h3><div id="acme-list"></div></div>', loadDdns);
};
async function loadDdns(){ try { const [d,a]=await Promise.all([api('/ddns'),api('/acme')]); $('#ddns-list').innerHTML=table(['服务商','域名','上次 IP','状态','上次运行','操作'],(d.items||[]).map(x=>[esc(x.provider),esc(x.domain),esc(x.last_ip||'-'),`<span class="sub">${esc(x.last_status||'-')}</span>`,fmtDate(x.last_run_at),`<div class="row-actions"><button class="btn sm" onclick="runDdns(${js(x.id)})">立即更新</button><button class="btn sm danger" onclick="delDdns(${js(x.id)})">删除</button></div>`]),'暂无 DDNS 配置'); $('#acme-list').innerHTML=table(['域名','邮箱','状态','到期时间','错误','操作'],(a.items||[]).map(x=>[esc(x.domain),esc(x.email),stateTag(x.status),fmtDate(x.expires_at),esc(x.last_error||''),`<button class="btn sm" onclick="renewAcme(${js(x.id)})">续期</button>`]),'暂无证书'); } catch(e){$('#ddns-list').innerHTML='<div class="empty">'+esc(e.message)+'</div>';} }
window.addDdns = async () => { const provider=prompt('服务商：duckdns / dynv6 / noip / cloudflare / custom','duckdns'); if(!provider) return; const domain=prompt('域名'); if(!domain) return; const username=prompt('用户名（NoIP/Cloudflare Zone ID，可留空）','')||''; const password=prompt('令牌或密码'); if(!password) return; const update_url=provider==='custom'?prompt('自定义更新 URL（支持 {ip} {domain} {username} {password}）'):''; try { await api('/ddns',{method:'POST',body:{provider,domain,username,password,update_url,enabled:true}}); toast('DDNS 已创建','ok'); loadDdns(); } catch(e){showErr(e)} };
window.runDdns = async id => { try { const r=await api('/ddns/'+id+'/run',{method:'POST'}); toast('DDNS 更新成功：'+r.ip,'ok'); loadDdns(); } catch(e){showErr(e)} };
window.delDdns = async id => { if(!confirm('删除 DDNS 配置？')) return; try { await api('/ddns/'+id,{method:'DELETE'}); loadDdns(); } catch(e){showErr(e)} };
window.requestAcme = async () => { const domain=prompt('域名（需解析到本机 80 端口）'); if(!domain) return; const email=prompt('ACME 邮箱'); if(!email) return; try { await api('/acme',{method:'POST',body:{domain,email,auto_renew:true}}); toast('证书申请已提交','ok'); loadDdns(); } catch(e){showErr(e)} };
window.renewAcme = async id => { try { await api('/acme/'+id+'/renew',{method:'POST'}); toast('续期任务已提交','ok'); loadDdns(); } catch(e){showErr(e)} };

VIEWS.compose = async () => {
  setView(header('应用中心','<button class="btn sm primary" onclick="showCreateCompose()">新建 Compose 项目</button><button class="btn sm" onclick="showAddAppRepo()">添加签名仓库</button>')+'<div class="card"><h3>应用仓库与签名目录</h3><div id="repo-list"></div><div id="catalog-list" style="margin-top:10px"></div></div><div class="card"><h3>应用模板</h3><div id="tpl-list"></div></div><div class="card" style="margin-top:14px"><h3>Compose 项目</h3><div id="compose-list"></div></div>', loadCompose);
};
async function loadCompose(){ try { const [r,repos,cat]=await Promise.all([api('/apps/compose'),api('/apps/repositories'),api('/apps/catalog')]); window._TPL=r.templates||[]; $('#repo-list').innerHTML=table(['名称','类型','状态','应用数','签名指纹','操作'],(repos.items||[]).map(p=>[esc(p.name),p.kind==='official'?tag('官方','ok'):tag('自定义','warn'),stateTag(p.status||'never'),p.app_count||0,`<span class="code">${esc((p.fingerprint||'').slice(0,23))}…</span>`,`<div class="row-actions"><button class="btn sm" onclick="refreshAppRepo(${js(p.id)})">刷新</button>${p.deletable?`<button class="btn sm danger" onclick="delAppRepo(${js(p.id)})">删除</button>`:''}</div>`]),'尚未配置应用仓库；可添加 HTTPS 签名仓库'); $('#catalog-list').innerHTML=table(['应用','版本','仓库','状态','操作'],(cat.items||[]).map(c=>[`<b>${esc(c.name)}</b><div class="sub">${esc(c.app_key)} · ${esc(c.description||'')}</div>`,esc(c.version)+(c.installed?`<div class="sub">已安装 ${esc(c.installed_version||'-')}</div>`:''),esc(c.repo_name),c.quarantined?tag('已隔离','err'):c.update_available?tag('可升级','warn'):c.installed?tag('已安装','ok'):c.breaking?tag('破坏性变更','warn'):tag('可安装','ok'),`<button class="btn sm primary" onclick="installCatalog(${js(c.id)},${c.breaking?1:0})" ${c.quarantined?'disabled':''}>${c.installed?(c.update_available?'升级到 '+esc(c.version):'已是最新'):'安装'}</button>`]),'目录为空'); $('#tpl-list').innerHTML=table(['模板','分类','说明','端口','操作'],(r.templates||[]).map(t=>[`<b>${esc(t.name)}</b>`,`<span class="sub code">${esc(t.id)}</span>`,esc(t.description), (t.ports||[]).join(', '), `<button class="btn sm primary" onclick="deployTpl(${js(t.id)})">部署</button>`])); $('#compose-list').innerHTML=table(['名称','状态','更新时间','操作'],(r.items||[]).map(p=>[esc(p.name),stateTag(p.status),fmtDate(p.updated_at),`<div class="row-actions"><button class="btn sm" onclick="composeAct(${js(p.id)},'up')">启动</button><button class="btn sm" onclick="composeAct(${js(p.id)},'restart')">重启</button><button class="btn sm" onclick="composeAct(${js(p.id)},'down')">停止</button><button class="btn sm" onclick="showComposeLogs(${js(p.id)},${js(p.name)})">日志</button><button class="btn sm danger" onclick="delCompose(${js(p.id)},${js(p.name)})">删除</button></div>`]),'暂无 Compose 项目'); } catch(e){$('#compose-list').innerHTML='<div class="empty">'+esc(e.message)+'</div>';} }
window.deployTpl = async id => { const t=(window._TPL||[]).find(x=>x.id===id); const name=prompt('项目名称（小写字母/数字/-/_）', id.toLowerCase()); if(!name) return; try { await api('/apps/templates/'+id+'/deploy',{method:'POST',body:{name,yaml:''}}); toast('模板已部署','ok'); loadCompose(); } catch(e){showErr(e)} };
window.showCreateCompose = () => { modal('新建 Compose 项目', `<label>项目名称</label><input id="cmp-name" placeholder="myapp"><label>docker-compose.yml</label><textarea id="cmp-yaml" rows="14" placeholder="services:\n  web:\n    image: nginx:latest\n    ports:\n      - &quot;8080:80&quot;"></textarea><p class="sub">安全策略：拒绝 privileged、host 网络/PID/IPC、cap_add、宿主 devices、关闭 seccomp/AppArmor、挂载 Docker 套接字或敏感宿主路径（/、/etc、/proc、/sys、/dev 等）。</p><div class="form-actions"><button class="btn primary" onclick="doCreateCompose()">创建</button></div>`); };
window.doCreateCompose = async () => { try { await api('/apps/compose',{method:'POST',body:{name:field('cmp-name'),yaml:$('#cmp-yaml').value}}); closeModal(); toast('Compose 项目已创建','ok'); loadCompose(); } catch(e){showErr(e)} };
window.composeAct = async (id,act) => { try { const r=await api('/apps/compose/'+id+'/'+act,{method:'POST'}); toast('操作完成：'+r.status,'ok'); loadCompose(); } catch(e){showErr(e)} };
window.showComposeLogs = async (id,name) => { try { const r=await api('/apps/compose/'+id+'/logs'); modal('Compose 日志 · '+name,`<pre class="log">${esc(r.logs||'暂无日志')}</pre>`); } catch(e){showErr(e)} };
window.delCompose = async (id,name) => { if(!confirm('停止并删除 Compose 项目 '+name+'？')) return; try { await api('/apps/compose/'+id,{method:'DELETE'}); loadCompose(); } catch(e){showErr(e)} };

// Enhanced VM view: console, ISO upload, GPU
VIEWS.vms = async () => { setView(header('虚拟机','<button class="btn sm primary" onclick="showCreateVm()">创建虚拟机</button><button class="btn sm" onclick="geOpen(\'vms\')">硬件/网络/直通治理</button>')+'<div class="card" style="margin-bottom:14px"><h3>上传 ISO</h3><div class="toolbar"><input type="file" id="iso-file" accept=".iso" aria-label="选择 ISO 镜像文件"><button class="btn sm" onclick="uploadIso()">上传</button></div><div class="sub">最大 20 GiB；上传完成后可在创建虚拟机时选择。</div></div><div id="vms-page">加载中…</div><div class="card" style="margin-top:14px"><h3>GPU 与直通</h3><div id="gpu-list"></div></div>', loadVms2); };
async function loadVms2(){ try{ const [r,isos,g]=await Promise.all([api('/vms'),api('/vms/isos'),api('/system/gpus')]); window._VMS=r.items||[]; window._GPUS=g; const isosHtml=(isos.items||[]).length?`<div class="card" style="margin-top:14px"><h3>可用 ISO</h3>${table(['名称','路径','大小','操作'],(isos.items||[]).map(i=>[esc(i.name),`<span class="code">${esc(i.path)}</span>`,fmtBytes(i.size),`<button class="btn sm danger" onclick="delIso(${js(i.path)})">删除</button>`]))}</div>`:''; $('#vms-page').innerHTML=(r.kvm_available?`<div class="card stat" style="margin-bottom:14px"><span class="label">KVM 状态</span> ${tag('硬件虚拟化可用','ok')}</div>`:`<div class="card" style="margin-bottom:14px">${tag('KVM 不可用','warn')}</div>`)+table(['名称','规格','ISO','网络','状态','控制台','操作'],(r.items||[]).map(v=>[esc(v.name),`${v.vcpus} vCPU / ${v.memory_mb} MB / ${v.disk_gb} GB`,`<span class="code">${esc(v.iso_path||'-')}</span>`,esc(v.network),stateTag(v.state),v.state==='running'?`<button class="btn sm primary" onclick="openConsole(${js(v.id)})">浏览器控制台</button>`:'-',`<div class="row-actions">${v.state==='running'?`<button class="btn sm" onclick="vmAct(${js(v.id)},'shutdown')">关机</button><button class="btn sm" onclick="vmAct(${js(v.id)},'stop')">强制停止</button><button class="btn sm" onclick="vmAct(${js(v.id)},'reboot')">重启</button>`:`<button class="btn sm" onclick="vmAct(${js(v.id)},'start')">启动</button>`}<button class="btn sm" onclick="showVmSnaps(${js(v.id)},${js(v.name)})">快照</button><button class="btn sm" onclick="showVmBackups(${js(v.id)},${js(v.name)})">整机备份</button><button class="btn sm" onclick="assignGpu(${js(v.id)})">GPU 直通</button><button class="btn sm danger" onclick="deleteVm(${js(v.id)},${js(v.name)})">删除</button></div>`]),'暂无虚拟机')+isosHtml;
  const gpus=g.items||[], assigns=g.assignments||[]; $('#gpu-list').innerHTML = `<div class="sub" style="margin-bottom:8px">IOMMU：${g.iommu_enabled?tag('可用','ok'):tag('未启用（需内核开启 intel_iommu=on / amd_iommu=on）','warn')}</div>`+table(['PCI 地址','厂商/设备','驱动','类型','已分配','操作'],gpus.map(x=>{const a=assigns.find(y=>y.pci_address===x.pci_address); return [`<span class="code">${esc(x.pci_address)}</span>`,`${esc(x.vendor_id)}:${esc(x.device_id)}`,esc(x.driver||'vfio-pci'),x.is_vga?tag('VGA','info'):tag('3D/加速','info'),a?`${esc(a.assigned_type)}:${esc(a.assigned_id)}`:tag('未分配','warn'),a&&a.assigned_type==='vm'?`<button class="btn sm danger" onclick="releaseGpu(${js(a.assigned_id)})">释放</button>`:'-'];}),'未检测到 GPU') + (gpus.length?'':'');
} catch(e){$('#vms-page').innerHTML='<div class="empty">'+esc(e.message)+'</div>';} }
window.loadVms=loadVms2;
window.uploadIso=async()=>{ const f=$('#iso-file')?.files?.[0]; if(!f) return toast('未选择 .iso 文件','err'); if(!f.name.toLowerCase().endsWith('.iso')) return toast('仅支持 .iso 文件','err'); try { toast('正在上传 '+f.name); const r=await api('/vms/isos/upload/'+encodeURIComponent(f.name),{method:'POST',body:f}); toast('ISO 已上传：'+fmtBytes(r.size_bytes),'ok'); loadVms2(); } catch(e){showErr(e)} };
window.delIso=async path=>{ if(!confirm('删除 ISO '+path+'？')) return; try { await api('/vms/isos/delete',{method:'POST',body:{path}}); loadVms2(); } catch(e){showErr(e)} };
window.openConsole=async id=>{ try { const s=await api('/vms/console/session',{method:'POST',body:{vm_id:id}}); const p='/api/v1/vms/'+encodeURIComponent(id)+'/console/ws?token='+encodeURIComponent(s.token); window.open('/novnc/vnc.html?autoconnect=true&resize=scale&path='+encodeURIComponent(p),'_blank','noopener'); } catch(e){showErr(e)} };
window.assignGpu=async vm_id=>{ const g=window._GPUS||{}; const free=(g.items||[]).filter(x=>!(g.assignments||[]).some(a=>a.pci_address===x.pci_address)).map(x=>x.pci_address).join(', '); const pci=prompt('输入要直通的 GPU PCI 地址（空闲：'+free+'）'); if(!pci) return; try { await api('/vms/'+vm_id+'/gpu',{method:'POST',body:{pci_address:pci}}); toast('GPU 已附加（下次启动生效）','ok'); loadVms2(); } catch(e){showErr(e)} };
window.releaseGpu=async vm_id=>{ if(!confirm('从该虚拟机释放 GPU？')) return; try { await api('/vms/'+vm_id+'/gpu',{method:'DELETE'}); toast('GPU 已释放','ok'); loadVms2(); } catch(e){showErr(e)} };

VIEWS.security = async () => { setView(header('安全中心','<button class="btn sm" onclick="geOpen(\'security\')">高级安全治理</button>')+`<div class="tabs" id="sec-tabs">${['安全概览','API 令牌','SSH','Webhook','病毒扫描','安全基线','通知渠道','告警规则','安全事件','远程日志','升级检查','认证策略'].map((l,i)=>`<button class="tab ${i===0?'active':''}" onclick="secTab(${i})">${l}</button>`).join('')}</div><div id="sec-page"></div>`, ()=>secTab(0)); };
window.secTab=async i=>{ $$('#sec-tabs .tab').forEach((t,j)=>t.classList.toggle('active',i===j)); const el=$('#sec-page'); el.innerHTML='<div class="empty">加载中…</div>'; try {
  if(i===0){ const r=await api('/security/overview'); el.innerHTML=`<div class="grid g3">${[['防火墙',r.firewall?.active?tag('已启用','ok'):tag('未启用','warn')],['SSH 密码登录',r.ssh?.password_authentication?tag('允许','warn'):tag('已禁用','ok')],['MFA',r.mfa?.owner_enrolled?tag('已启用','ok'):tag('未启用','warn')],['TLS 证书',r.tls?.not_after?tag('有效至 '+fmtDate(r.tls.not_after),'ok'):tag('无证书','warn')],['活跃会话',r.sessions?.active||0,''],['失败日志',r.audit?.failed_24h||0,'']].map(([k,v,h])=>`<div class="card"><div class="label sub">${k}</div><div class="value" style="margin:6px 0">${v}</div><div class="sub">${h}</div></div>`).join('')}</div>`; }
  else if(i===1){ const r=await api('/security/tokens'); el.innerHTML='<div class="toolbar"><input id="tk-name" placeholder="令牌名称"><button class="btn sm primary" onclick="createApiToken()">创建令牌</button></div>'+table(['名称','前缀','权限','创建时间','最近使用','操作'],(r.items||[]).map(t=>[esc(t.name),`<span class="code">${esc(t.prefix)}</span>`,(t.scopes||[]).join(', '),fmtDate(t.created_at),fmtDate(t.last_used_at),`<button class="btn sm danger" onclick="revokeToken(${js(t.id)})">撤销</button>`]),'暂无 API 令牌'); }
  else if(i===2){ const r=await api('/security/ssh'); el.innerHTML=table(['服务状态','端口','密码登录','配置文件','操作'],[[stateTag(r.service_state||'unknown'),r.port,r.password_authentication?tag('允许','warn'):tag('禁用','ok'),`<span class="code">${esc(r.config_path||'')}</span>`,`<button class="btn sm" onclick="toggleSshPassword(${r.password_authentication?'false':'true'})">${r.password_authentication?'禁用密码登录':'启用密码登录'}</button>`]]); }
  else if(i===3){ const r=await api('/security/webhooks'); el.innerHTML='<div class="toolbar"><input id="wh-url" placeholder="https://example.com/hook"><input id="wh-secret" placeholder="签名密钥"><button class="btn sm primary" onclick="createWebhook()">新增 Webhook</button></div>'+table(['名称','URL','状态','操作'],(r.items||[]).map(w=>[esc(w.name||w.url),`<span class="code">${esc(w.url)}</span>`,w.enabled?tag('启用','ok'):tag('停用','warn'),`<div class="row-actions"><button class="btn sm" onclick="testWebhook(${js(w.id)})">测试</button><button class="btn sm danger" onclick="delWebhook(${js(w.id)})">删除</button></div>`]),'暂无 Webhook'); }
  else if(i===4){ const [c,s]=await Promise.all([api('/security/clamav'),api('/security/scans')]); el.innerHTML=`<div class="card"><h3>ClamAV 状态</h3>${table(['可用','引擎','扫描模式','守护进程','病毒库','操作'],[[c.available?tag('可用','ok'):tag('不可用','err'),`<span class="code">${esc(c.engine||'')}</span>`,esc(c.scan_command||''),stateTag(c.daemon_state||'unknown'),c.signature_db?.present?tag(fmtBytes(c.signature_db.size_bytes)+' · '+fmtDate(c.signature_db.modified_at),'ok'):tag('未下载','warn'),`<button class="btn sm" onclick="updateClamav()">更新病毒库</button>`]])}</div><div class="card" style="margin-top:14px"><h3>发起扫描</h3><div class="toolbar"><input id="scan-path" placeholder="/mnt/数据集路径 或 /system-data"><button class="btn sm primary" onclick="startScan()">开始扫描</button></div></div><div class="card" style="margin-top:14px"><h3>扫描任务</h3>${table(['路径','状态','发现威胁','开始时间','完成时间','错误'],(s.items||[]).map(x=>[`<span class="code">${esc(x.path)}</span>`,stateTag(x.status),x.infected?tag(x.infected,'err'):'0',fmtDate(x.started_at),fmtDate(x.finished_at),esc(x.error||'')]),'暂无扫描任务')}</div><div class="card" style="margin-top:14px"><h3>隔离区</h3>${table(['原始路径','特征','大小','隔离时间','操作'],(s.quarantine||[]).map(q=>[`<span class="code">${esc(q.original_path)}</span>`,esc(q.signature),fmtBytes(q.size_bytes),fmtDate(q.created_at),`<div class="row-actions"><button class="btn sm" onclick="restoreQuarantine(${js(q.id)})">恢复</button><button class="btn sm danger" onclick="deleteQuarantine(${js(q.id)})">永久删除</button></div>`]),'隔离区为空')}</div>`; }
  else if(i===5){ const r=await api('/security/baseline'); el.innerHTML=`<p>${r.passed?tag('全部通过','ok'):tag('存在未通过项','warn')} 通过 ${r.passed_count}/${r.total} · 检测时间 ${fmtDate(r.checked_at)}</p>`+table(['检测项','状态','详情'],(r.checks||[]).map(c=>[esc(c.title)+(c.recommendation?` ${tag('建议项','info')}`:''),c.status?tag('通过','ok'):tag('未通过','err'),esc(c.detail||'')])); }
  else if(i===6){ const r=await api('/notifications'); el.innerHTML='<div class="toolbar"><button class="btn sm primary" onclick="addNotification()">添加通知渠道</button></div>'+table(['名称','类型','最低级别','状态','创建时间','操作'],(r.items||[]).map(n=>[esc(n.name),tag(n.kind,'info'),esc(n.min_severity),n.enabled?tag('启用','ok'):tag('停用','warn'),fmtDate(n.created_at),`<div class="row-actions"><button class="btn sm" onclick="testNotification(${js(n.id)})">测试</button><button class="btn sm danger" onclick="delNotification(${js(n.id)})">删除</button></div>`]),'暂无通知渠道')+'<div class="card" style="margin-top:14px"><h3>通知记录</h3>'+table(['时间','级别','标题','状态','错误'],(r.events||[]).map(e=>[fmtDate(e.created_at),stateTag(e.severity),esc(e.title),stateTag(e.status),esc(e.error||'')]),'暂无记录')+'</div>'; }
  else if(i===7){ const r=await api('/alerts/rules'); el.innerHTML='<div class="toolbar"><button class="btn sm primary" onclick="addAlertRule()">新增规则</button></div>'+table(['指标','条件','持续时间','级别','状态','操作'],(r.items||[]).map(x=>[`<span class="code">${esc(x.metric)}</span>`,`${esc(x.operator)} ${x.threshold}`,`${x.duration_seconds}s`,stateTag(x.severity),x.enabled?tag('启用','ok'):tag('停用','warn'),`<button class="btn sm danger" onclick="delAlertRule(${js(x.id)})">删除</button>`]),'暂无自定义告警规则'); }
  else if(i===8){ const r=await api('/security/incidents'); el.innerHTML='<div class="card"><h3>安全事件</h3>'+table(['时间','级别','事件','次数','状态','操作'],(r.items||[]).map(x=>[fmtDate(x.last_seen_at),stateTag(x.severity),`<b>${esc(x.summary)}</b><div class="sub">${esc(x.details?.event_type||x.rule_id)} · ${esc(JSON.stringify(x.details?.source_ip||''))}</div>`,x.occurrence_count,stateTag(x.state),`<div class="row-actions">${x.state==='active'?`<button class="btn sm" onclick="ackIncident(${js(x.id)})">确认</button>`:''}${x.state!=='resolved'?`<button class="btn sm" onclick="resolveIncident(${js(x.id)})">解决</button>`:''}${x.details?.source_ip?`<button class="btn sm danger" onclick="banIncidentIp(${js(x.id)},${js(x.details.source_ip)})">封禁来源 IP</button>`:''}</div>`]),'当前无安全事件')+'</div><div class="card" style="margin-top:14px"><h3>临时封禁</h3>'+table(['IP','事件','防火墙规则','到期时间','操作'],(r.bans||[]).map(b=>[`<span class="code">${esc(b.ip)}</span>`,`<span class="code">${esc(b.incident_id)}</span>`,`<span class="code">${esc(b.firewall_rule_id)}</span>`,fmtDate(b.expires_at),`<button class="btn sm danger" onclick="unbanIp(${js(b.id)})">解除封禁</button>`]),'当前没有临时封禁')+'</div>'; }  else if(i===9){ const rRaw=await api('/security/syslog'); const r=rRaw.settings||rRaw; el.innerHTML=`<div class="card"><h3>远程 Syslog 转发</h3><p class="sub">审计事件在本地哈希链写入后异步转发到远程 syslog；失败不影响主业务。支持 RFC3164 / RFC5424。</p><div class="form-row"><div><label>启用</label><select id="sl-en"><option value="0" ${!r.enabled?'selected':''}>停用</option><option value="1" ${r.enabled?'selected':''}>启用</option></select></div><div><label>主机（IP 或域名）</label><input id="sl-host" value="${esc(r.host||'')}" placeholder="10.0.0.20"></div><div><label>端口</label><input id="sl-port" type="number" min="1" max="65535" value="${esc(r.port||514)}"></div></div><div class="form-row"><div><label>协议</label><select id="sl-proto"><option value="udp" ${r.protocol==='udp'?'selected':''}>UDP</option><option value="tcp" ${r.protocol==='tcp'?'selected':''}>TCP</option></select></div><div><label>Facility</label><select id="sl-fac">${['user','daemon','auth','authpriv','local0','local1','local2','local3','local4','local5','local6','local7'].map(f=>`<option ${f===(r.facility||'local0')?'selected':''}>${f}</option>`).join('')}</select></div><div><label>格式</label><select id="sl-fmt"><option value="rfc5424" ${r.format!=='rfc3164'?'selected':''}>RFC5424</option><option value="rfc3164" ${r.format==='rfc3164'?'selected':''}>RFC3164</option></select></div></div><div class="form-actions"><button class="btn primary" onclick="saveSyslog()">保存并测试</button><button class="btn" onclick="testSyslog()">发送测试消息</button></div><div id="sl-result" class="sub" style="margin-top:8px"></div></div>`; }
  else if(i===10){ const [aRaw,c]=await Promise.all([api('/updates/auto'),api('/updates/check').catch(e=>({error:e.message}))]); const a=aRaw.config||aRaw; const st=aRaw.last_check||{}; el.innerHTML=`<div class="card"><h3>自动更新检查</h3><p class="sub">仅通过 HTTPS 获取签名清单；发现新版本只记录事件并通知，实际安装仍需验签更新包与 Owner 确认。</p><div class="form-row"><div><label>启用定时检查</label><select id="au-en"><option value="0" ${!a.enabled?'selected':''}>停用</option><option value="1" ${a.enabled?'selected':''}>启用</option></select></div><div><label>清单 URL（HTTPS）</label><input id="au-url" value="${esc(a.manifest_url||'')}" placeholder="https://updates.example.com/linas.json"></div><div><label>检查间隔（小时，1–168）</label><input id="au-int" type="number" min="1" max="168" value="${esc(a.interval_hours||24)}"></div><div><label>通道</label><select id="au-ch"><option value="stable" ${a.channel!=='beta'?'selected':''}>stable</option><option value="beta" ${a.channel==='beta'?'selected':''}>beta</option></select></div></div><div class="form-actions"><button class="btn primary" onclick="saveAutoUpdate()">保存配置</button><button class="btn" onclick="checkUpdatesNow()">立即检查</button></div></div><div class="card" style="margin-top:14px"><h3>最近检查结果</h3><div class="kv"><div class="k">当前版本</div><div>${esc(a.current_version||c.current_version||'-')}</div><div class="k">签名要求</div><div>${a.signature_required?'必须验签':'未要求'}</div><div class="k">最近检查</div><div>${esc(st.checked_at||c.checked_at||'尚未检查')}</div><div class="k">最新版本</div><div>${esc(st.latest_version||c.latest_version||'-')} ${(st.update_available||c.update_available)?tag('有可用更新','warn'):tag('已是最新','ok')}</div><div class="k">说明</div><div>${esc(st.notes||c.notes||'')}</div></div><pre class="log" style="margin-top:10px">${esc(JSON.stringify(c,null,2))}</pre></div>`; }
  else if(i===11){ const r=await api('/settings/auth-policy'); const pol=r.policy||{}; window._AUTH_POLICY_VERSION=r.version; const cb=(id,label,val,help)=>`<label class="acc-check"><input id="${id}" type="checkbox" ${val?'checked':''}><span>${label}${help?`<span class="sub"> · ${help}</span>`:''}</span></label>`; const num=(id,label,val,min,max)=>`<div><label>${label}（${min}–${max}）</label><input id="${id}" type="number" min="${min}" max="${max}" value="${esc(val)}"></div>`; el.innerHTML=`<div class="card"><h3>认证策略 <span class="sub">版本 ${esc(r.version)}</span></h3><p class="sub">Owner 本地解锁为固定项；保存需要 15 分钟内完成 MFA 重验。默认要求管理员必须注册 MFA。</p>${cb('ap-admin-mfa','管理员强制 MFA',pol.admin_mfa_required,'Owner/Admin')}${cb('ap-op-mfa','运维员强制 MFA',pol.operator_mfa_required)}${cb('ap-user-mfa','普通用户强制 MFA',pol.user_mfa_required)}${cb('ap-passkey','允许 Passkey',pol.passkey_enabled)}${cb('ap-token','允许 API 令牌',pol.api_token_enabled)}${cb('ap-token-never','允许 API 令牌永不过期',pol.api_token_allow_never_expire,'不推荐')}<div class="form-row" style="margin-top:10px">${num('ap-threshold','登录失败阈值',pol.login_failure_threshold,3,10)}${num('ap-lock','锁定时长（分钟）',pol.lock_minutes,5,60)}${num('ap-web-idle','Web 空闲超时（分钟）',pol.web_idle_minutes,10,120)}${num('ap-desk-idle','桌面空闲锁屏（分钟）',pol.desktop_idle_minutes,1,120)}</div><div class="form-row" style="margin-top:10px">${num('ap-session','会话绝对有效期（小时）',pol.session_absolute_hours,4,24)}${num('ap-remember','记住设备天数',pol.remember_device_days,1,30)}${num('ap-concurrent','最大并发会话',pol.max_concurrent_sessions,1,32)}${num('ap-token-days','API 令牌最长有效期（天）',pol.api_token_max_validity_days,30,365)}</div><div class="form-actions"><button class="btn primary" onclick="saveAuthPolicy()">保存认证策略</button></div></div>`; }
} catch(e){ el.innerHTML='<div class="empty">'+esc(e.message)+'</div>'; } };
window.saveAuthPolicy=async()=>{ const body={login_failure_threshold:Number(field('ap-threshold')),lock_minutes:Number(field('ap-lock')),owner_local_unlock:true,admin_mfa_required:checked('ap-admin-mfa'),operator_mfa_required:checked('ap-op-mfa'),user_mfa_required:checked('ap-user-mfa'),passkey_enabled:checked('ap-passkey'),web_idle_minutes:Number(field('ap-web-idle')),desktop_idle_minutes:Number(field('ap-desk-idle')),session_absolute_hours:Number(field('ap-session')),remember_device_days:Number(field('ap-remember')),max_concurrent_sessions:Number(field('ap-concurrent')),api_token_enabled:checked('ap-token'),api_token_max_validity_days:Number(field('ap-token-days')),api_token_allow_never_expire:checked('ap-token-never')}; try{ await api('/settings/auth-policy',{method:'PUT',headers:{'If-Match':'\"'+window._AUTH_POLICY_VERSION+'\"'},body}); toast('认证策略已保存','ok'); secTab(11); }catch(e){ if(e.status===409){ toast('策略已被修改，请刷新后重试','err'); } else showErr(e); } };
window.saveSyslog=async()=>{ const body={enabled:field('sl-en')==='1',host:field('sl-host'),port:Number(field('sl-port')||514),protocol:field('sl-proto'),facility:field('sl-fac'),format:field('sl-fmt')}; try{ const r=await api('/security/syslog',{method:'PUT',body}); toast(r.test?.ok===false?'已保存，但测试发送失败：'+(r.test.error||''):'远程 Syslog 已保存并测试通过',r.test?.ok===false?'err':'ok'); if($('#sl-result')) $('#sl-result').textContent=JSON.stringify(r.test||{}); }catch(e){showErr(e)} };
window.testSyslog=async()=>{ try{ const r=await api('/security/syslog/test',{method:'POST',body:{}}); toast(r.ok?'测试消息已发送':'测试发送失败：'+(r.error||''),r.ok?'ok':'err'); }catch(e){showErr(e)} };
window.saveAutoUpdate=async()=>{ try{ await api('/updates/auto',{method:'PUT',body:{enabled:field('au-en')==='1',manifest_url:field('au-url'),interval_hours:Number(field('au-int')||24),channel:field('au-ch')}}); toast('自动更新配置已保存','ok'); secTab(10); }catch(e){showErr(e)} };
window.checkUpdatesNow=async()=>{ toast('正在检查更新清单…'); try{ const r=await api('/updates/check',{method:'POST',body:{}}); toast(r.update_available?'发现新版本 '+r.latest_version:'当前已是最新版本',r.update_available?'ok':'ok'); secTab(10); }catch(e){showErr(e)} };
window.createApiToken=async()=>{ const name=field('tk-name'); if(!name) return toast('填写令牌名称','err'); try{ const r=await api('/security/tokens',{method:'POST',body:{name,scopes:['read']}}); modal('API 令牌（仅显示一次）',`<pre class="log">${esc(r.token||JSON.stringify(r))}</pre>`); }catch(e){showErr(e)} };
window.revokeToken=async id=>{ if(!confirm('撤销该 API 令牌？')) return; try{ await api('/security/tokens/'+id,{method:'DELETE'}); secTab(1); }catch(e){showErr(e)} };
window.toggleSshPassword=async en=>{ try{ const r=await api('/security/ssh'); await api('/security/ssh',{method:'PUT',body:{enabled:r.enabled,port:r.port,password_authentication:en}}); toast('SSH 配置已更新','ok'); secTab(2); }catch(e){showErr(e)} };
window.createWebhook=async()=>{ try{ await api('/security/webhooks',{method:'POST',body:{name:'Webhook',url:field('wh-url'),secret:field('wh-secret')}}); toast('已添加','ok'); secTab(3); }catch(e){showErr(e)} };
window.testWebhook=async id=>{ try{ const r=await api('/security/webhooks/'+id+'/test',{method:'POST'}); toast('测试结果：HTTP '+r.http_status,'ok'); }catch(e){showErr(e)} };
window.delWebhook=async id=>{ if(!confirm('删除 Webhook？')) return; try{ await api('/security/webhooks/'+id,{method:'DELETE'}); secTab(3); }catch(e){showErr(e)} };
window.updateClamav=async()=>{ toast('正在更新病毒库…'); try{ const r=await api('/security/clamav/update',{method:'POST'}); toast('病毒库已更新','ok'); secTab(4); }catch(e){showErr(e)} };
window.startScan=async()=>{ const path=field('scan-path'); if(!path) return toast('输入扫描路径','err'); try{ await api('/security/scans',{method:'POST',body:{path}}); toast('扫描已开始','ok'); secTab(4); }catch(e){showErr(e)} };
window.restoreQuarantine=async id=>{ if(!confirm('将隔离文件恢复到原始路径？恢复后可能再次成为风险。')) return; try{ await api('/security/quarantine/'+id+'/restore',{method:'POST'}); toast('已恢复','ok'); secTab(4); }catch(e){showErr(e)} };
window.deleteQuarantine=async id=>{ if(!confirm('永久删除隔离文件？')) return; try{ await api('/security/quarantine/'+id,{method:'DELETE'}); secTab(4); }catch(e){showErr(e)} };
window.addNotification=async()=>{ const kind=prompt('通知类型：webhook / email / inapp','webhook'); if(!kind) return; const name=prompt('渠道名称','')||kind; let config={},secret=null; if(kind==='webhook'){ config={url:prompt('Webhook URL')}; secret=prompt('HMAC 签名密钥（可留空）','')||null; } else if(kind==='email'){ config={smtp_host:prompt('SMTP 主机'),smtp_port:Number(prompt('SMTP 端口','465')),from:prompt('发件人'),to:[prompt('收件人（可逗号分隔）')].join(',').split(',').map(x=>x.trim()).filter(Boolean)}; secret=prompt('SMTP 密码（可留空）','')||null; } const min_severity=prompt('最低级别：info / warning / critical','warning')||'warning'; try{ await api('/notifications',{method:'POST',body:{kind,name,config,secret,min_severity,enabled:true}}); toast('通知渠道已添加','ok'); secTab(6); }catch(e){showErr(e)} };
window.testNotification=async id=>{ try{ const r=await api('/notifications/'+id+'/test',{method:'POST'}); toast(r.ok?'发送成功':'发送失败：'+(r.error||''),r.ok?'ok':'err'); secTab(6); }catch(e){showErr(e)} };
window.delNotification=async id=>{ if(!confirm('删除通知渠道？')) return; try{ await api('/notifications/'+id,{method:'DELETE'}); secTab(6); }catch(e){showErr(e)} };
window.addAlertRule=async()=>{ const metric=prompt('指标：cpu_pct / mem_pct / disk_pct / load1 / temperature_c / uptime_secs','cpu_pct'); if(!metric) return; const operator=prompt('条件：> / >= / < / <=','>'); const threshold=Number(prompt('阈值','90')); const duration_seconds=Number(prompt('持续时间（秒）','60')); const severity=prompt('级别：warning / critical','warning'); try{ await api('/alerts/rules',{method:'POST',body:{metric,operator,threshold,duration_seconds,severity,enabled:true}}); toast('规则已创建','ok'); secTab(7); }catch(e){showErr(e)} };
window.delAlertRule=async id=>{ if(!confirm('删除告警规则？')) return; try{ await api('/alerts/rules/'+id,{method:'DELETE'}); secTab(7); }catch(e){showErr(e)} };

VIEWS.ops = async () => {
  setView(header('更新与运行模式','<button class="btn sm" onclick="reload()">刷新</button>')+'<div class="card"><h3>A/B 系统更新</h3><div id="update-box"></div></div><div class="card" style="margin-top:14px"><h3>可选运行时组件</h3><div id="pkg-box"></div></div><div class="card" style="margin-top:14px"><h3>运行模式</h3><div id="modes-box"></div></div><div class="card" style="margin-top:14px"><h3>恢复与重置</h3><div id="reset-box"></div></div>', loadOps);
};
async function loadOps(){ try { const [u,m,pk,job]=await Promise.all([api('/updates/status'),api('/system/modes'),api('/system/packages').catch(e=>({items:[],repo:{ready:false,error:e.message},base_dir:''})),api('/updates/install-jobs/active').catch(()=>({active:false}))]); window._UPD=u;
  const repo=pk.repo||{}; $('#pkg-box').innerHTML=`<p class="sub">签名包仓库：${esc(repo.path||'-')} · 安装目录：<span class="code">${esc(pk.base_dir||'-')}</span> · ${repo.ready?tag('验签通过','ok'):tag('仓库未就绪','warn')}</p>${repo.error?`<div class="empty">${esc(repo.error)}</div>`:''}<div class="toolbar"><button class="btn sm" onclick="refreshPackages()">刷新并验签</button></div>`+table(['组件','版本','分类','大小','状态','操作'],(pk.items||[]).map(x=>[`<b>${esc(x.name)}</b><div class="sub">${esc(x.description||'')}</div>`,esc(x.version),esc(x.category||'runtime'),fmtBytes(x.size_bytes||0),x.installed?tag('已安装 '+esc(x.installed_version||x.version),'ok'):(x.archive_present?tag('可安装','info'):tag('缺少归档','warn')),`<div class="row-actions">${x.installed?`<button class="btn sm danger" onclick="uninstallRuntimePackage(${js(x.id)})">卸载</button>`:`<button class="btn sm primary" onclick="installRuntimePackage(${js(x.id)},${js(x.name)})" ${x.archive_present?'':'disabled'}>安装到数据池</button>`}</div>`]),'暂无已签名运行时组件');
  const slots=u.slots||{}; $('#update-box').innerHTML=`<div class="kv"><div class="k">当前版本</div><div>${esc(u.version)}</div><div class="k">活动槽位</div><div>${tag('Slot '+u.active_slot,'ok')}</div><div class="k">槽位 A</div><div><span class="code">${esc(slots.A?.partuuid||'不存在')}</span></div><div class="k">槽位 B</div><div><span class="code">${esc(slots.B?.partuuid||'不存在')}</span></div><div class="k">签名通道</div><div>${u.update_channel?.configured?tag('已配置公钥','ok'):tag('未配置','err')} <span class="sub">SHA-256 + OpenSSL 签名校验，失败自动回滚</span></div><div class="k">待确认更新</div><div>${u.pending?`${esc(u.pending.version)} → Slot ${esc(u.pending.target_slot)}（${esc(u.pending.status||'等待重启')} · 启动尝试 ${esc(u.pending.boot_tries??3)} 次 · 健康检查通过后自动确认${u.pending.config_snapshot_id?' · 已建更新前配置快照':u.pending.config_snapshot_skipped?' · 已跳过配置快照':''}${u.pending.health_failures?` · 健康失败 ${esc(u.pending.health_failures)}/3`:''}）`:'无'}</div><div class="k">可回滚槽位</div><div>${u.rollback_available?tag('Slot '+esc(u.rollback_slot||''),'info')+' <span class="sub">可回滚到该槽</span>':'<span class="sub">当前无可回滚版本</span>'}</div><div class="k">启动文件</div><div><span class="code">${esc((u.boot_files?.A||[]).join(', ')||'—')}</span> · <span class="code">${esc((u.boot_files?.B||[]).join(', ')||'—')}</span></div><div class="k">进行中安装任务</div><div>${job.active?`${tag(job.phase==='writing'?'写槽中':'切换启动项中',job.phase==='writing'?'warn':'err')} ${esc(job.version||'')} → Slot ${esc(job.target_slot||'')} ${job.cancel_requested?tag('已请求取消','warn'):''}<button class="btn sm danger" style="margin-left:8px" onclick="cancelInstallJob()" ${job.cancellable?'':'disabled'}>取消安装</button>`:'无'}</div></div><div class="toolbar" style="margin-top:12px"><input id="upd-bundle" placeholder="/system-data/updates/版本目录（含 manifest.json、manifest.sig、root.ext4、linas.efi）" style="max-width:560px"><button class="btn sm primary" onclick="applyUpdate()">预检并安装更新包</button><button class="btn sm" onclick="confirmUpdate()">确认当前槽位健康</button><button class="btn sm danger" onclick="rollbackUpdate()" ${u.rollback_available===false?'disabled title="当前无可回滚版本"':''}>回滚上一版本</button><button class="btn sm" onclick="geOpen('lifecycle')">预约安装与生命周期治理</button></div>`+table(['版本','来源版本','目标槽位','状态','消息','时间'],(u.history||[]).map(h=>[esc(h.version),esc(h.from_version||'-'),esc(h.target_slot),stateTag(h.status),esc(h.message||''),fmtDate(h.created_at)]),'暂无更新记录');
  const mw=m.maintenance_window||{}; const mws=m.maintenance_windows||[]; const act=m.active_maintenance;
  $('#modes-box').innerHTML=`<div class="grid g3"><div class="card stat"><div class="label">离线模式</div><div class="value">${m.offline_mode?tag('已启用','warn'):tag('未启用','ok')}</div><div class="hint">禁用外部 DDNS/ACME/更新访问</div><div style="margin-top:8px"><button class="btn sm" onclick="setOffline(${m.offline_mode?'false':'true'})">${m.offline_mode?'关闭离线模式':'启用离线模式'}</button></div></div><div class="card stat"><div class="label">自动更新</div><div class="value">${m.auto_update_enabled?tag('已启用','ok'):tag('未启用','warn')}</div><div class="hint">仅允许验签通过的更新包</div><div style="margin-top:8px"><button class="btn sm" onclick="setAutoUpdate(${m.auto_update_enabled?'false':'true'})">${m.auto_update_enabled?'停用':'启用'}</button></div></div><div class="card"><h3>维护窗口</h3><div class="sub" style="margin-bottom:6px">${act?`${tag('维护中','warn')} 至 ${esc(act.end_at||'')} · ${esc(act.name||act.reason||'')}（通知已静音，critical 安全事件与 UPS 低电量仍通知）`:(mw.start_at?`${esc(mw.start_at)} ~ ${esc(mw.end_at)}<br>${esc(mw.reason||'')}`:'当前无生效或计划的维护窗口')}</div><div class="toolbar"><button class="btn sm primary" onclick="editMaintenance()">新建维护窗口</button><button class="btn sm" onclick="emergencyMute()">1 小时紧急静音</button><button class="btn sm danger" onclick="clearMaintenance()">全部取消</button></div></div></div><div class="card" style="margin-top:12px"><h3>维护窗口列表</h3>${table(['名称','范围','开始','结束','状态','原因','操作'],mws.map(w=>[esc(w.name),esc(({all:'全部告警',storage:'仅存储',backup:'仅备份'})[w.scope]||w.scope),fmtDate(w.start_at),fmtDate(w.end_at),stateTag(w.state),esc(w.reason||''),w.cancelled_at||w.state==='ended'?'-':`<button class="btn sm danger" onclick="cancelMaintenanceWindow(${js(w.id)})">取消</button>`]),'没有已计划的维护窗口')}</div>`;
  $('#reset-box').innerHTML=`<p class="sub">重置控制面配置（共享、应用、备份任务、远程挂载、DDNS、通知、告警规则、媒体库）不会删除用户数据卷。需要验证所有者口令。</p><div class="toolbar"><input id="reset-pass" type="password" placeholder="当前所有者口令" style="max-width:260px"><button class="btn sm danger" onclick="resetConfig()">重置控制面配置</button></div><hr style="border:0;border-top:1px solid var(--line);margin:16px 0"><h3>介质退役与安全擦除</h3><p class="sub">仅可在此本地图形控制台执行；仍需本地 Owner 口令。拒绝挂载中、含 ZFS/RAID/LUKS 或系统盘。SED 模式要求磁盘固件支持安全擦除，不会用普通覆盖冒充加密擦除。</p><div class="toolbar"><input id="retire-disk" placeholder="整盘设备名，如 sdb 或 nvme0n1" style="max-width:220px"><select id="retire-method"><option value="overwrite">全盘零覆盖（耗时长）</option><option value="sed-crypto">SED 安全擦除（blkdiscard --secure）</option></select><input id="retire-pass" type="password" placeholder="当前 Owner 口令" style="max-width:220px"><button class="btn sm danger" onclick="retireDisk()">退役并擦除磁盘</button></div><div id="retire-records"></div>`; try{ const rr=await api('/system/retire/records'); $('#retire-records').innerHTML=table(['磁盘','序列号','方式','状态','完成时间','错误'],(rr.items||[]).map(x=>[`<span class="code">${esc(x.disk)}</span>`,esc(x.serial||'-'),esc(x.method),stateTag(x.state),fmtDate(x.completed_at),esc(x.error||'')]),'暂无退役记录'); }catch(_){}
} catch(e){$('#update-box').innerHTML='<div class="empty">'+esc(e.message)+'</div>';} }
window.refreshPackages=async()=>{ try{ const r=await api('/system/packages/refresh',{method:'POST'}); toast(`已验签 ${r.version||''} · ${r.available||0}/${r.count||0} 个组件可用`,'ok'); loadOps(); }catch(e){showErr(e)} };
window.installRuntimePackage=async(id,name)=>{ const c=prompt(`安装 ${name} 需要写入数据池并注册系统服务，输入 INSTALL 确认`,''); if(c!=='INSTALL') return toast('已取消','err'); try{ const r=await api('/system/packages/'+encodeURIComponent(id)+'/install',{method:'POST',body:{confirm:'INSTALL'}}); toast(`${name} ${r.version} 已安装到数据池`,'ok'); loadOps(); }catch(e){showErr(e)} };
window.uninstallRuntimePackage=async(id)=>{ const c=prompt(`卸载组件 ${id}，输入组件 ID 确认`,''); if(c!==id) return toast('确认文本不匹配','err'); try{ await api('/system/packages/'+encodeURIComponent(id)+'/uninstall',{method:'POST',body:{confirm:id}}); toast('组件已卸载','ok'); loadOps(); }catch(e){showErr(e)} };
window.applyUpdate=async()=>{ const dir=field('upd-bundle'); if(!dir) return toast('输入更新包目录','err'); const pwd=prompt('输入当前账户口令以执行更新预检（不改动磁盘）'); if(pwd===null) return; try{ const p=await api('/updates/preflight',{method:'POST',body:{bundle_dir:dir,current_password:pwd}}); window._updPreflight={token:p.preflight_token,dir,version:p.version}; const checks=(p.checks||[]).map(c=>`<tr><td>${c.ok?tag('通过','ok'):tag('阻塞','err')}</td><td>${esc(c.name)}</td><td>${esc(c.detail)}</td></tr>`).join(''); modal('更新预检报告',`<p class="sub">目标版本 <b>${esc(p.version)}</b> · 当前 ${esc(p.from_version)} → Slot ${esc(p.target_slot)} · 需要重启（预计停机约 ${esc(p.estimated_downtime_seconds||180)} 秒）</p><table class="table"><thead><tr><th>结果</th><th>检查项</th><th>说明</th></tr></thead><tbody>${checks}</tbody></table><p class="sub" style="margin-top:10px">安装将暂停的应用：${esc((p.stop_apps||[]).join(', ')||'无')}<br>安装将停止的虚拟机：${esc((p.stop_vms||[]).join(', ')||'无')}</p><p class="sub">预检 token 有效期 10 分钟且只能使用一次；安装时仍会执行完整签名与 SHA-256 校验，并在写槽前自动创建不含敏感项的配置快照（保留最近 3 份）。</p><label>安装确认（输入 UPDATE）</label><input id="upd-confirm-text" placeholder="UPDATE">${ME?.role==='owner'?`<label class="acc-check"><input id="upd-skip-snapshot" type="checkbox"><span>跳过更新前配置快照（仅 Owner，默认不跳过）</span></label>`:''}<p class="sub">写槽完成后会从目标槽读回并校验 SHA-256；新槽以 3 次启动计数引导，内核无法启动时由 systemd-boot 自动回旧槽，启动后健康检查连续 2 次通过会自动确认并清理计数；健康检查连续失败 3 次或 5 分钟未通过则自动回滚。</p><div class="form-actions"><button class="btn primary" onclick="doApplyUpdate()">确认安装、校验并重启</button></div>`); }catch(e){showErr(e)} };
window.doApplyUpdate=async()=>{ const pf=window._updPreflight; if(!pf) return toast('预检信息已失效，请重新预检','err'); if(field('upd-confirm-text')!=='UPDATE') return toast('确认文本必须为 UPDATE','err'); closeModal(); try{ const r=await api('/updates/apply',{method:'POST',body:{bundle_dir:pf.dir,confirm:'UPDATE',preflight_token:pf.token,skip_config_snapshot:!!$('#upd-skip-snapshot')?.checked}}); window._updPreflight=null; toast(r.reboot_requested?`更新已写入 Slot ${r.target_slot} · 读回校验通过 · 系统正在重启`:`更新已写入 Slot ${r.target_slot} · 读回校验通过 · 重启命令未成功，请手动重启`,r.reboot_requested?'ok':'warn'); loadOps(); }catch(e){showErr(e); loadOps(); } };
window.cancelInstallJob=async()=>{ if(!confirm('取消正在进行的写槽任务并清理非活动槽位？当前系统槽不会改动。')) return; try{ const r=await api('/updates/install-jobs/active/cancel',{method:'POST'}); toast('已请求取消：'+(r.id||'').slice(0,12)+'，正在清理目标槽','ok'); loadOps(); }catch(e){showErr(e); loadOps(); } };
window.confirmUpdate=async()=>{ try{ const r=await api('/updates/confirm',{method:'POST'}); toast('已确认 Slot '+r.active_slot+' 健康','ok'); loadOps(); }catch(e){showErr(e)} };
window.rollbackUpdate=async()=>{ if(!confirm('将回滚到上一版本：恢复更新前自动配置快照（保留现有口令等敏感字段）、清理当前槽启动文件、切回上一版启动项并重启。确认继续？')) return; try{ await api('/updates/rollback',{method:'POST'}); toast('已触发回滚重启','ok'); }catch(e){showErr(e)} };
window.setOffline=async v=>{ try{ await api('/system/offline-mode',{method:'PUT',body:{offline_mode:v}}); toast('离线模式已更新','ok'); loadOps(); }catch(e){showErr(e)} };
window.setAutoUpdate=async v=>{ try{ await api('/system/auto-update',{method:'PUT',body:{enabled:v}}); toast('自动更新设置已更新','ok'); loadOps(); }catch(e){showErr(e)} };
window.editMaintenance=async()=>{ const pad=n=>String(n).padStart(2,'0'); const fmt=d=>`${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`; const s=new Date(Date.now()+5*60000), e=new Date(Date.now()+65*60000); modal('新建维护窗口',`<label>名称</label><input id="mw-name" value="系统维护" maxlength="64"><label>开始时间（本地时间）</label><input id="mw-start" type="datetime-local" value="${fmt(s)}"><label>结束时间（本地时间，持续 30 分钟–24 小时）</label><input id="mw-end" type="datetime-local" value="${fmt(e)}"><label>免打扰范围</label><select id="mw-scope"><option value="all">全部告警</option><option value="storage">仅存储告警</option><option value="backup">仅备份告警</option></select><label>原因</label><input id="mw-reason" value="系统升级" maxlength="500"><p class="sub">维护期间告警仍创建并写入站内通知（标记“维护静音”），邮件/Webhook 等外部渠道暂停；critical 安全事件与 UPS 低电量始终穿透。窗口时间重叠会提示但允许保存。</p><div class="form-actions"><button class="btn primary" onclick="submitMaintenanceWindow()">保存维护窗口</button></div>`); };
window.submitMaintenanceWindow=async()=>{ const name=field('mw-name')||''; const sv=field('mw-start'), ev=field('mw-end'); if(!sv||!ev) return toast('开始和结束时间必填','err'); const start_at=new Date(sv).toISOString(), end_at=new Date(ev).toISOString(); try{ const r=await api('/system/maintenance/windows',{method:'POST',body:{name,start_at,end_at,scope:field('mw-scope')||'all',reason:field('mw-reason')||''}}); closeModal(); toast((r.warnings||[]).length?`维护窗口已保存（${r.warnings.join('；')}）`:'维护窗口已保存','ok'); loadOps(); }catch(e){showErr(e)} };
window.cancelMaintenanceWindow=async id=>{ if(!confirm('取消该维护窗口并立即恢复外部通知？')) return; try{ await api('/system/maintenance/windows/'+encodeURIComponent(id),{method:'DELETE'}); toast('维护窗口已取消','ok'); loadOps(); }catch(e){showErr(e)} };
window.emergencyMute=async()=>{ const reason=prompt('紧急静音原因（1–128 字符）','临时排障'); if(!reason) return; try{ await api('/system/maintenance/emergency-mute',{method:'POST',body:{reason}}); toast('已创建 1 小时紧急静音窗口','ok'); loadOps(); }catch(e){showErr(e)} };
window.clearMaintenance=async()=>{ if(!confirm('取消全部未结束的维护窗口并恢复外部通知？')) return; try{ const r=await api('/system/maintenance',{method:'DELETE'}); toast(`已取消 ${r.count??0} 个维护窗口`,'ok'); loadOps(); }catch(e){showErr(e)} };
window.resetConfig=async()=>{ const password=$('#reset-pass')?.value||''; if(!password) return toast('当前所有者口令','err'); if(!confirm('确认在本地控制台重置系统设置并保留数据卷？')) return; if(prompt('确认文本（需 RESET SETTINGS KEEP DATA）')!=='RESET SETTINGS KEEP DATA') return toast('确认文本不匹配','err'); try{ const r=await api('/system/reset',{method:'POST',body:{confirm:'RESET SETTINGS KEEP DATA',password}}); toast(r.message||'配置已重置','ok'); }catch(e){showErr(e)} };

// alias page names

window.saveManagementPorts=async()=>{ const http=Number(field('mp-http')), https=Number(field('mp-https')); if(!confirm(`确定将管理端口修改为 HTTP ${http} / HTTPS ${https}？修改后当前页面地址会失效。`)) return; try{ const r=await api('/network/management-ports',{method:'PUT',body:{http_port:http,https_port:https}}); toast(`端口已更新：HTTP ${r.http_port} / HTTPS ${r.https_port}`,'ok'); netTab(0); }catch(e){showErr(e)} };

// ---------- Sync & File versions ----------
VIEWS.versions = async () => {
  setView(header('同步与文件版本','<button class="btn sm" onclick="loadVersionsPage()">刷新</button>')+'<div class="card"><h3>文件版本历史</h3><p class="sub">上传覆盖已有文件时自动保留上一版本，可手动创建版本并恢复。</p><div class="toolbar"><select id="fv-ds"></select><input id="fv-path" placeholder="相对路径，如 docs/report.txt" style="min-width:260px"><button class="btn sm primary" onclick="createFileVersion()">创建版本快照</button><button class="btn sm" onclick="loadFileVersions()">查询版本</button></div><div id="fv-list"></div></div><div class="card" style="margin-top:14px"><h3>目录同步任务</h3><div class="toolbar"><input id="sy-name" placeholder="任务名称"><input id="sy-src" placeholder="/mnt/源目录"><input id="sy-dst" placeholder="/mnt/目标目录"><select id="sy-mode"><option value="manual">手动/按需</option><option value="hourly">每小时</option><option value="daily">每天</option></select><label class="sub"><input type="checkbox" id="sy-del"> 删除目标多余文件</label><button class="btn sm" onclick="createSyncJob()">创建同步</button></div><div id="sy-list"></div></div>', loadVersionsPage);
};
async function loadVersionsPage(){
  try { const ds=await api('/files/datasets'); $('#fv-ds').innerHTML=(ds.items||[]).map(d=>`<option value="${esc(d.id)}">${esc(d.name)}</option>`).join(''); await loadFileVersions(); await loadSyncJobs(); } catch(e){ showErr(e); }
}
window.loadFileVersions=async()=>{ try{ const ds=field('fv-ds'), p=field('fv-path'); const r=await api('/files/versions?dataset_id='+encodeURIComponent(ds)+(p?'&path='+encodeURIComponent(p):'')); $('#fv-list').innerHTML=table(['路径','版本','大小','SHA-256','时间','操作'],(r.items||[]).map(v=>[esc(v.path),`v${v.version}`,fmtBytes(v.size_bytes),`<span class="code">${esc((v.sha256||'').slice(0,12))}</span>`,fmtDate(v.created_at),`<button class="btn sm" onclick="restoreFileVersion(${js(v.id)})">恢复</button> <button class="btn sm danger" onclick="deleteFileVersion(${js(v.id)})">删除</button>`]),'暂无版本记录'); }catch(e){ showErr(e); } };
window.createFileVersion=async()=>{ try{ await api('/files/versions',{method:'POST',body:{dataset_id:field('fv-ds'),path:field('fv-path')}}); toast('版本已创建','ok'); loadFileVersions(); }catch(e){ showErr(e); } };
window.restoreFileVersion=async id=>{ if(!confirm('恢复到该版本？当前内容会先保存为新版本。')) return; try{ await api('/files/versions/'+id+'/restore',{method:'POST',body:{}}); toast('已恢复','ok'); loadFileVersions(); }catch(e){ showErr(e); } };
window.deleteFileVersion=async id=>{ if(!confirm('删除该历史版本？')) return; try{ await api('/files/versions/'+id,{method:'DELETE'}); toast('已删除','ok'); loadFileVersions(); }catch(e){ showErr(e); } };
window.loadSyncJobs=async()=>{ try{ const r=await api('/sync/jobs'); $('#sy-list').innerHTML=table(['名称','源目录','目标目录','模式','状态','最近运行','操作'],(r.items||[]).map(j=>[esc(j.name),`<span class="code">${esc(j.source_path)}</span>`,`<span class="code">${esc(j.target_path)}</span>`,esc(j.mode),stateTag(j.last_status||'未运行'),fmtDate(j.last_run_at),`<button class="btn sm primary" onclick="runSyncJob(${js(j.id)})">立即同步</button> <button class="btn sm danger" onclick="deleteSyncJob(${js(j.id)})">删除</button>`]),'尚未创建同步任务'); }catch(e){ showErr(e); } };
window.createSyncJob=async()=>{ try{ await api('/sync/jobs',{method:'POST',body:{name:field('sy-name'),source_path:field('sy-src'),target_path:field('sy-dst'),mode:field('sy-mode'),schedule:'',delete_extra:!!$('#sy-del')?.checked,enabled:true}}); toast('同步任务已创建','ok'); loadSyncJobs(); }catch(e){ showErr(e); } };
window.runSyncJob=async id=>{ try{ const r=await api('/sync/jobs/'+id+'/run',{method:'POST',body:{}}); toast('同步完成','ok'); loadSyncJobs(); }catch(e){ showErr(e); } };
window.deleteSyncJob=async id=>{ if(!confirm('删除该同步任务？')) return; try{ await api('/sync/jobs/'+id,{method:'DELETE'}); toast('已删除','ok'); loadSyncJobs(); }catch(e){ showErr(e); } };

// ---------- Seek ----------
VIEWS.seek = async () => {
  setView(header('素材库 Seek','<button class="btn sm" onclick="loadSeekPage()">刷新</button>')+'<div class="card"><h3>创建素材项目</h3><div class="toolbar"><input id="sk-name" placeholder="项目名称"><input id="sk-folders" placeholder="授权目录，逗号分隔，如 /mnt/tank/assets" style="min-width:300px"><input id="sk-exts" placeholder="允许格式，逗号分隔，留空使用默认" style="min-width:220px"><button class="btn sm primary" onclick="createSeekProject()">创建项目</button></div><div id="sk-list"></div><div id="sk-browse" style="margin-top:14px"></div></div>', loadSeekPage);
};
async function loadSeekPage(){ try{ const r=await api('/seek/projects'); $('#sk-list').innerHTML=table(['项目','授权目录','可预览格式','操作'],(r.items||[]).map(p=>[esc(p.name),`<span class="code">${esc((p.allowed_folders||[]).join(', ')||'-')}</span>`,esc((p.allowed_extensions||[]).join(', ')),`<button class="btn sm" onclick="browseSeekProject(${js(p.id)})">浏览素材</button> <button class="btn sm danger" onclick="deleteSeekProject(${js(p.id)})">删除</button>`]),'尚未创建素材项目'); }catch(e){ showErr(e); } }
window.createSeekProject=async()=>{ const folders=field('sk-folders').split(',').map(x=>x.trim()).filter(Boolean); const exts=field('sk-exts').split(',').map(x=>x.trim()).filter(Boolean); try{ await api('/seek/projects',{method:'POST',body:{name:field('sk-name'),description:'',allowed_folders:folders,allowed_extensions:exts}}); toast('素材项目已创建','ok'); loadSeekPage(); }catch(e){ showErr(e); } };
window.deleteSeekProject=async id=>{ if(!confirm('删除该素材项目？')) return; try{ await api('/seek/projects/'+id,{method:'DELETE'}); toast('已删除','ok'); loadSeekPage(); }catch(e){ showErr(e); } };
window.browseSeekProject=async id=>{ try{ const r=await api('/seek/projects/'+id+'/browse'); $('#sk-browse').innerHTML='<h3>素材预览</h3>'+table(['文件名','格式','大小','路径'],(r.items||[]).map(f=>[esc(f.name),tag(f.extension,'info'),fmtBytes(f.size_bytes),`<span class="code">${esc(f.path)}</span>`]),'授权目录中没有可预览素材'); }catch(e){ showErr(e); } };

// ---------- Hardware & power ----------
VIEWS.hardware = async () => {
  setView(header('硬件与电源','<button class="btn sm" onclick="geOpen(\'tasks\')">风扇策略与安全保护</button><button class="btn sm" onclick="loadHardwarePage()">刷新</button>')+'<div class="grid g2" id="hw-sensors"></div><div class="card" style="margin-top:14px"><h3>磁盘休眠与 APM</h3><div id="hw-disks"></div></div><div class="card" style="margin-top:14px"><h3>UPS 电源</h3><div id="hw-ups"></div></div>', loadHardwarePage);
};
async function loadHardwarePage(){
  try { const [s,d,u]=await Promise.all([api('/system/sensors'),api('/storage/disk-power'),api('/system/ups')]);
    $('#hw-sensors').innerHTML=`<div class="card"><h3>温度传感器</h3>${table(['芯片','传感器','温度'],(s.temperatures||[]).map(t=>[esc(t.chip),esc(t.label),t.celsius+' °C']),'未检测到温度传感器')}</div><div class="card"><h3>风扇</h3>${table(['芯片','风扇','转速','PWM','操作'],(s.fans||[]).map(f=>[esc(f.chip),esc(f.label),f.rpm+' RPM',esc(f.pwm??'-'),`<button class="btn sm" onclick="setFanPwm(${js(f.chip)},${js(f.label.replace('fan','pwm'))})">设置 PWM</button>`]),'未检测到风扇')}</div>`;
    $('#hw-disks').innerHTML=table(['磁盘','型号','机械盘','电源状态','休眠(分钟)','APM','操作'],(d.items||[]).map(x=>[`<span class="code">${esc(x.device)}</span>`,esc(x.model||'-'),x.rotational?'是':'否',x.sleeping?tag('待机','info'):tag((x.power_mode||'ACTIVE'),'ok'),esc(x.spindown_minutes||0),esc(x.apm_level??'-'),`<button class="btn sm" onclick="setDiskPower(${js(x.disk)})">设置休眠</button> ${x.sleeping?`<button class="btn sm" onclick="wakeDiskNow(${js(x.disk)})">按需唤醒</button>`:`<button class="btn sm" onclick="sleepDiskNow(${js(x.disk)})">立即休眠</button>`}`]),'未检测到磁盘');
    const upsRows=(u.items||[]).map(x=>{
      const dv=esc((x.source||'sysfs')+' / '+(x.nut_name||x.sysfs_path||x.id));
      const batt=x.battery_percent!=null ? (x.battery_percent+'%'+(x.runtime_seconds?' · '+Math.round(x.runtime_seconds/60)+' 分钟':'')) : '-';
      const dec=(x.would_shutdown?tag('将关机','err'):tag('保持运行','ok'))+'<div class="sub">'+esc(x.decision_reason||'')+(x.error?' · '+esc(x.error):'')+'</div>';
      const acts='<div class="row-actions"><button class="btn sm" onclick="configUps('+js(x)+')">配置</button><button class="btn sm" onclick="testUps('+js(x.id)+','+js(x.name)+')">模拟断电测试</button></div>';
      return ['<b>'+esc(x.name)+'</b>',dv,tag(x.state,x.online===false?'warn':'ok'),batt,dec,x.shutdown_at_percent+'% / '+x.shutdown_after_minutes+' 分钟',esc(x.last_action||'—'),acts];
    });
    const detected=(s.ups||[]).map(x=>'<button class="btn sm primary" onclick="configUps('+js({id:x.id,source:'sysfs',name:'UPS'})+')">配置 '+esc(x.id)+'</button>').join('');
    $('#hw-ups').innerHTML='<p class="sub">当前检测：'+((s.ups||[]).map(x=>esc(x.id)+'（'+esc(x.state)+'，电量 '+(x.battery_percent??'-')+'%）').join('、')||'未连接 UPS')+'</p>'+table(['名称','来源 / 设备','状态','电量 / 续航','决策 / 原因','关机阈值','最近动作','操作'],upsRows,'尚未配置 UPS')+(detected?'<div class="toolbar" style="margin-top:10px">'+detected+'</div>':'');
  } catch(e){ showErr(e); }
}
window.setDiskPower=async disk=>{ const m=Number(prompt('休眠时间（分钟，0 表示不休眠）','30')); if(!Number.isFinite(m)) return; const apmRaw=prompt('APM 级别 1–255（留空不变）','254'); const body={spindown_minutes:m,apm_level:apmRaw?Number(apmRaw):null}; try{ await api('/storage/disk-power/'+disk,{method:'PUT',body}); toast('磁盘休眠策略已应用','ok'); loadHardwarePage(); }catch(e){ showErr(e); } };
window.sleepDiskNow=async disk=>{ if(!confirm('立即让该磁盘进入待机？')) return; try{ await api('/storage/disk-power/'+disk+'/sleep',{method:'POST',body:{}}); toast('已发送休眠指令','ok'); }catch(e){ showErr(e); } };
window.wakeDiskNow=async disk=>{ try{ const r=await api('/storage/disk-power/'+disk+'/wake',{method:'POST',body:{}}); toast('磁盘已唤醒（'+(r.power_mode||'ACTIVE')+'）','ok'); loadHardwarePage(); }catch(e){ showErr(e); } };
window.configUps=async info=>{ const u=typeof info==='object'&&info?info:{id:info,name:'UPS',source:'sysfs'}; const id=u.id||info; modal('配置 UPS · '+id,`<div class="form-row"><div><label>UPS ID（sysfs 设备名）</label><input id="ups-id" value="${esc(id)}" ${u.id?'readonly':''}></div><div><label>名称</label><input id="ups-name" value="${esc(u.name||'UPS')}"></div></div><div class="form-row"><div><label>接入方式</label><select id="ups-source"><option value="sysfs" ${u.source!=='nut'?'selected':''}>sysfs（USB 内核电源类）</option><option value="nut" ${u.source==='nut'?'selected':''}>NUT（upsd）</option></select></div><div><label>NUT UPS 名称</label><input id="ups-nut-name" value="${esc(u.nut_name||'ups')}" placeholder="ups"></div><div><label>NUT 驱动</label><select id="ups-nut-driver">${['usbhid-ups','nutdrv_qx','blazer_usb','blazer_ser','apcupsd-ups'].map(d=>`<option ${d===(u.nut_driver||'usbhid-ups')?'selected':''}>${d}</option>`).join('')}</select></div></div><div class="form-row"><div><label>转电池后最多等待分钟（1–1440）</label><input id="ups-min" type="number" value="${esc(u.shutdown_after_minutes??5)}" min="1" max="1440"></div><div><label>低电量关机百分比（5–95）</label><input id="ups-pct" type="number" value="${esc(u.shutdown_at_percent??30)}" min="5" max="95"></div><div><label>电池供电策略</label><select id="ups-shutdown"><option value="1" ${u.shutdown_on_battery!==false?'selected':''}>到阈值自动安全关机</option><option value="0" ${u.shutdown_on_battery===false?'selected':''}>只告警不关机</option></select></div></div><p class="sub">NUT 模式会写入 /etc/nut/ups.conf 与 standalone 模式并重启 nut-server；状态异常（online=unknown）达到等待时间也会按 fail-safe 触发关机。</p><div class="form-actions"><button class="btn primary" onclick="saveUps()">保存并应用</button><button class="btn" onclick="testUps(${js(id)},${js(u.name||'UPS')})">模拟断电测试</button></div>`); };
window.saveUps=async()=>{ const id=field('ups-id'); const body={name:field('ups-name'),source:field('ups-source'),nut_name:field('ups-nut-name')||null,nut_driver:field('ups-nut-driver')||null,shutdown_on_battery:field('ups-shutdown')==='1',shutdown_after_minutes:Number(field('ups-min')||5),shutdown_at_percent:Number(field('ups-pct')||30)}; try{ await api('/system/ups/'+encodeURIComponent(id),{method:'PUT',body}); closeModal(); toast('UPS 策略已保存','ok'); loadHardwarePage(); }catch(e){ showErr(e); } };
window.testUps=async(id,name)=>{ if(!confirm('对 '+name+' 执行断电模拟测试？只评估关机决策，不会真正关机。')) return; try{ const r=await api('/system/ups/'+encodeURIComponent(id)+'/test',{method:'POST',body:{simulate_on_battery:true}}); modal('UPS 断电模拟 · '+name,`<p>${r.would_shutdown?tag('会触发关机','err'):tag('不会关机','ok')}</p><div class="kv"><div class="k">状态</div><div>${esc(r.state||'')}</div><div class="k">原因</div><div>${esc(r.reason||'')}</div><div class="k">当前电量</div><div>${r.battery_percent!=null?esc(r.battery_percent)+'%':'-'}</div><div class="k">当前续航</div><div>${r.runtime_seconds?Math.round(r.runtime_seconds/60)+' 分钟':'-'}</div></div><p class="sub">实际关机未执行（actual_shutdown=false）。</p>`); }catch(e){ showErr(e); } };

window.setFanPwm=async(chip,fan)=>{ const v=Number(prompt('PWM 占空比 0–255','128')); if(!Number.isFinite(v)||v<0||v>255) return toast('无效 PWM 值','err'); try{ await api('/system/fan-pwm/'+chip+'/'+fan,{method:'PUT',body:{pwm:v}}); toast('风扇 PWM 已更新','ok'); loadHardwarePage(); }catch(e){ showErr(e); } };

window.showUpnp=async()=>{ try{ const r=await api('/network/upnp'); modal('UPnP 端口映射', `<p class="sub">网关：${r.gateway?esc(r.gateway.location):'未发现 UPnP 网关'}</p><div class="toolbar"><select id="up-proto"><option>tcp</option><option>udp</option></select><input id="up-ext" type="number" placeholder="外部端口" style="max-width:120px"><input id="up-ip" placeholder="内网 IP"><input id="up-int" type="number" placeholder="内部端口" style="max-width:120px"><input id="up-desc" placeholder="描述"><button class="btn sm primary" onclick="addUpnp()">添加映射</button></div>`+table(['协议','外部端口','目标','描述','操作'],(r.items||[]).map(x=>[esc(x.protocol),x.external_port,`${esc(x.internal_ip)}:${x.internal_port}`,esc(x.description),`<button class="btn sm danger" onclick="delUpnp(${js(x.id)})">删除</button>`]),'暂无 UPnP 映射')); }catch(e){ showErr(e); } };
window.addUpnp=async()=>{ try{ await api('/network/upnp',{method:'POST',body:{protocol:field('up-proto'),external_port:Number(field('up-ext')),internal_ip:field('up-ip'),internal_port:Number(field('up-int')),description:field('up-desc')||'LINAS'}}); toast('UPnP 映射已添加','ok'); showUpnp(); }catch(e){ showErr(e); } };
window.delUpnp=async id=>{ if(!confirm('删除该 UPnP 映射？')) return; try{ await api('/network/upnp/'+id,{method:'DELETE'}); toast('已删除','ok'); showUpnp(); }catch(e){ showErr(e); } };


// ---------- ZFS Replication ----------
let REPL = { sites:[], jobs:[], datasets:[] };
VIEWS.replication = async () => {
  setView(header('存储复制','<button class="btn sm" onclick="loadReplication()">刷新</button><button class="btn sm primary" onclick="showNewReplicationSite()">新建远端站点</button>')
    +'<div class="card"><h3>远端站点</h3><div class="sub">通过 SSH 固定主机密钥指纹，仅使用密钥认证；传输走 ZFS 原生 send/receive 流。</div><div id="repl-sites"></div></div>'
    +'<div class="card" style="margin-top:14px"><h3>复制任务</h3><div class="toolbar"><span class="sub" style="flex:1">支持推送、拉取、增量快照、限速、定时调度与断点历史。</span><button class="btn sm" onclick="showNewReplicationJob()">新建复制任务</button></div><div id="repl-jobs"></div></div>', loadReplication);
};
async function loadReplication(){
  try {
    const [s,j,d]=await Promise.all([api('/replication/sites'),api('/replication/jobs'),api('/files/datasets')]);
    REPL.sites=s.items||[]; REPL.jobs=j.items||[]; REPL.datasets=d.items||[];
    $('#repl-sites').innerHTML=table(['名称','地址','类型','主机密钥指纹','状态','操作'], REPL.sites.map(x=>[esc(x.name),`<span class="code">${esc(x.username)}@${esc(x.host)}:${x.port}</span>`,x.kind==='linas'?'LINAS 节点':'通用 ZFS over SSH',`<span class="code">${esc(x.host_key_fingerprint)}</span>`,x.last_error?tag(x.last_error.slice(0,60),'err'):(x.last_test_at?tag('测试通过','ok'):tag('未测试','warn')),`<div class="row-actions"><button class="btn sm" onclick="showReplicationPubKey(${js(x.id)})">公钥</button><button class="btn sm" onclick="testReplicationSite(${js(x.id)})">测试</button><button class="btn sm danger" onclick="deleteReplicationSite(${js(x.id)})">删除</button></div>`]), '尚未配置远端站点');
    $('#repl-jobs').innerHTML=table(['名称','方向','源/目标','远端 Dataset','计划','限速','上次运行','状态','操作'], REPL.jobs.map(x=>{
      const ds=REPL.datasets.find(d=>d.id===x.dataset_id); const site=REPL.sites.find(s=>s.id===x.site_id);
      const st=x.running?tag('运行中','warn'):(x.paused?tag('已暂停','warn'):(x.last_status==='succeeded'?tag('成功','ok'):(x.last_status==='failed'?tag('失败','err'):tag('待运行','info'))));
      return [esc(x.name), x.direction==='push'?'推送':'拉取', ds?esc(ds.name):'<span class="sub">数据集已删除</span>', `${site?esc(site.name):'未知站点'} → <span class="code">${esc(x.remote_dataset)}</span>`, esc(x.schedule), x.bandwidth_limit_kbps?x.bandwidth_limit_kbps+' KiB/s':'不限', x.last_run_at?fmtDate(x.last_run_at):'从未', st, `<div class="row-actions"><button class="btn sm primary" onclick="runReplicationJob(${js(x.id)})" ${x.running||x.paused?'disabled':''}>立即执行</button><button class="btn sm" onclick="toggleReplicationJob(${js(x.id)},${x.paused})">${x.paused?'恢复':'暂停'}</button><button class="btn sm" onclick="showReplicationRuns(${js(x.id)})">历史</button><button class="btn sm danger" onclick="deleteReplicationJob(${js(x.id)})">删除</button></div>`];
    }), '尚未创建复制任务');
  } catch(e){ showErr(e); }
}
window.loadReplication=loadReplication;
window.showNewReplicationSite=()=>{ modal('新建远端站点', `<div class="form-grid"><label>站点名称<input id="site-name" placeholder="例如：异地机房"></label><label>主机名或 IP<input id="site-host" placeholder="192.168.10.2"></label><label>SSH 端口<input id="site-port" type="number" value="22" min="1" max="65535"></label><label>SSH 用户<input id="site-user" value="root"></label></div><div class="toolbar" style="margin-top:10px"><button class="btn sm" onclick="replicationScanKeys()">扫描主机密钥指纹</button><select id="site-fp" style="max-width:420px"><option value="">尚未扫描</option></select></div><label style="display:block;margin-top:8px">导入私钥（可选，留空则自动生成 Ed25519 密钥）<textarea id="site-key" rows="3" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea></label><p class="sub">主机会被固定为扫描到的指纹；后续指纹变化时复制会自动暂停并拒绝连接。</p><div class="row-actions" style="margin-top:10px"><button class="btn sm primary" onclick="doCreateReplicationSite()">创建站点</button></div>`); };
window.replicationScanKeys=async()=>{ try{ const r=await api('/replication/sites/scan',{method:'POST',body:{host:field('site-host'),port:Number(field('site-port')||22)}}); const sel=$('#site-fp'); sel.innerHTML=(r.items||[]).map(k=>`<option value="${esc(k.fingerprint)}">${esc(k.key_type)} · ${esc(k.fingerprint)}</option>`).join(''); toast('已获取 '+(r.items||[]).length+' 个主机密钥','ok'); }catch(e){ showErr(e); } };
window.doCreateReplicationSite=async()=>{ try{ const fp=field('site-fp'); if(!fp) return toast('未选择主机密钥指纹','err'); const key=field('site-key'); const body={name:field('site-name'),kind:'ssh_zfs',host:field('site-host'),port:Number(field('site-port')||22),username:field('site-user'),host_key_fingerprint:fp,generate_key:!key}; if(key) body.private_key=key; const r=await api('/replication/sites',{method:'POST',body}); toast('站点已创建','ok'); closeModal(); loadReplication(); }catch(e){ showErr(e); } };
window.showReplicationPubKey=async id=>{ try{ const r=await api('/replication/sites'); const s=(r.items||[]).find(x=>x.id===id); modal('站点公钥 · '+s.name, `<p class="sub">远端 SSH 用户的 authorized_keys 公钥：</p><textarea rows="4" readonly>${esc(s.public_key)}</textarea><p class="sub">固定主机密钥指纹：<span class="code">${esc(s.host_key_fingerprint)}</span></p>`); }catch(e){ showErr(e); } };
window.testReplicationSite=async id=>{ toast('正在测试 SSH 与 ZFS 连接…'); try{ const r=await api('/replication/sites/'+id+'/test',{method:'POST',body:{}}); toast('连接成功，远端有 '+(r.datasets||[]).length+' 个 Dataset','ok'); loadReplication(); }catch(e){ showErr(e); loadReplication(); } };
window.deleteReplicationSite=async id=>{ if(!confirm('删除该站点？密钥文件也会被移除。')) return; try{ await api('/replication/sites/'+id,{method:'DELETE'}); toast('站点已删除','ok'); loadReplication(); }catch(e){ showErr(e); } };
window.showNewReplicationJob=()=>{ if(!REPL.sites.length) return toast('尚未创建远端站点','err'); if(!REPL.datasets.length) return toast('尚未创建存储数据集','err'); modal('新建复制任务', `<div class="form-grid"><label>任务名称<input id="job-name" placeholder="例如：每日异地备份"></label><label>源数据集<select id="job-ds">${REPL.datasets.map(d=>`<option value="${esc(d.id)}">${esc(d.name)}${d.encrypted?'（加密）':''}</option>`).join('')}</select></label><label>方向<select id="job-dir"><option value="push">推送（本地 → 远端）</option><option value="pull">拉取（远端 → 本地）</option></select></label><label>远端站点<select id="job-site">${REPL.sites.map(s=>`<option value="${esc(s.id)}">${esc(s.name)}</option>`).join('')}</select></label><label>远端 Dataset<input id="job-remote" placeholder="tank/backup/linas"></label><label>计划<select id="job-sched"><option value="manual">手动</option><option value="hourly">每小时</option><option value="daily">每天</option><option value="weekly">每周</option><option value="interval:60">自定义间隔（分钟）</option></select></label><label id="job-interval-wrap" style="display:none">间隔分钟<input id="job-interval" type="number" value="60" min="15" max="10080"></label><label>带宽上限 KiB/s（0 不限）<input id="job-bw" type="number" value="0" min="0"></label><label>源快照保留数<input id="job-keep" type="number" value="14" min="1" max="365"></label></div><div class="toolbar" style="margin-top:10px"><label><input id="job-raw" type="checkbox" checked> 加密数据集原始加密发送（-w）</label><label><input id="job-create" type="checkbox" checked> 目标 Dataset 不存在时自动创建</label></div><p class="sub">加密数据集只允许原始加密发送，密钥不会离开本机。首次发送会校验目标可用空间。</p><div class="row-actions" style="margin-top:10px"><button class="btn sm primary" onclick="doCreateReplicationJob()">创建任务</button></div>`); $('#job-sched').addEventListener('change',e=>{ $('#job-interval-wrap').style.display=e.target.value==='interval:60'?'':'none'; }); };
window.doCreateReplicationJob=async()=>{ try{ let sched=field('job-sched'); if(sched==='interval:60') sched='interval:'+Number(field('job-interval')||60); const body={name:field('job-name'),dataset_id:field('job-ds'),direction:field('job-dir'),site_id:field('job-site'),remote_dataset:field('job-remote'),schedule:sched,enabled:true,bandwidth_limit_kbps:Number(field('job-bw')||0),encrypted_raw:$('#job-raw').checked,keep_source_snapshots:Number(field('job-keep')||14),auto_create_target:$('#job-create').checked}; await api('/replication/jobs',{method:'POST',body}); toast('复制任务已创建','ok'); closeModal(); loadReplication(); }catch(e){ showErr(e); } };
window.runReplicationJob=async id=>{ toast('正在执行复制，大容量首次同步可能需要较长时间…'); try{ const r=await api('/replication/jobs/'+id+'/run',{method:'POST',body:{}}); toast(`复制成功：${r.snapshot}${r.base_snapshot?'（增量自 '+r.base_snapshot+'）':'（完整）'}，${fmtBytes(r.bytes_sent)}`,'ok'); loadReplication(); }catch(e){ showErr(e); loadReplication(); } };
window.toggleReplicationJob=async(id,paused)=>{ try{ await api('/replication/jobs/'+id,{method:'PATCH',body:{paused:!paused}}); toast(paused?'已恢复任务':'已暂停任务','ok'); loadReplication(); }catch(e){ showErr(e); } };
window.deleteReplicationJob=async id=>{ if(!confirm('删除该复制任务及其运行历史？')) return; try{ await api('/replication/jobs/'+id,{method:'DELETE'}); toast('任务已删除','ok'); loadReplication(); }catch(e){ showErr(e); } };
window.showReplicationRuns=async id=>{ try{ const r=await api('/replication/jobs/'+id+'/runs'); modal('复制运行历史', table(['开始时间','状态','快照','增量基准','发送量','耗时','错误'], (r.items||[]).map(x=>[fmtDate(x.started_at), stateTag(x.status==='succeeded'?'success':x.status==='failed'?'fail':'running'), esc(x.snapshot||'-'), esc(x.base_snapshot||'完整'), fmtBytes(x.bytes_sent), (x.duration_ms/1000).toFixed(1)+'s', esc((x.error||'').slice(0,140))]), '暂无运行记录')); }catch(e){ showErr(e); } };


// ---------- Directory (AD/LDAP) ----------
VIEWS.directory = async () => {
  setView(header('目录服务','<button class="btn sm" onclick="loadDirectoryPage()">刷新</button>')
    +'<div class="card"><h3>AD / LDAP 成员目录</h3><p class="sub">本机 Owner 始终可离线登录；目录用户只读同步，口令只在目录服务器验证，不在本机保存。所有连接强制 LDAPS 或 StartTLS 并校验证书。</p><div id="dir-status"></div></div>'
    +'<div class="card" style="margin-top:14px"><h3>连接与映射</h3><div class="form-grid"><label>类型<select id="dir-kind"><option value="ldap">LDAP</option><option value="ad">Active Directory</option></select></label><label>服务器 URI<input id="dir-uri" placeholder="ldaps://dc.example.com:636 或 ldap://ldap.example.com:389"></label><label>Base DN<input id="dir-base" placeholder="dc=example,dc=com"></label><label>Bind DN<input id="dir-bind" placeholder="cn=readonly,dc=example,dc=com"></label><label>Bind 口令（留空则沿用已保存口令）<input id="dir-password" type="password" autocomplete="off"></label><label>用户过滤<input id="dir-user-filter" value="(uid={username})"></label><label>组过滤<input id="dir-group-filter" value="(objectClass=groupOfNames)"></label><label>用户名属性<input id="dir-user-attr" value="uid"></label><label>显示名属性<input id="dir-display-attr" value="displayName"></label><label>组成员属性<input id="dir-member-attr" value="member"></label></div><label style="display:block;margin-top:10px">组角色映射（每行 <span class="code">组名=operator</span> 或 <span class="code">组名=user</span>，仅 Owner 可配置）<textarea id="dir-mappings" rows="3" placeholder="ops=operator"></textarea></label><label style="display:block;margin-top:8px">自定义 CA 证书（PEM，可选，用于自签目录服务器）<textarea id="dir-ca" rows="3" placeholder="-----BEGIN CERTIFICATE-----"></textarea></label><div class="row-actions" style="margin-top:12px"><button class="btn sm" onclick="testDirectoryPage()">测试连接</button><button class="btn sm primary" onclick="saveDirectoryPage()">保存并启用</button><button class="btn sm" onclick="syncDirectoryPage()">立即同步</button><button class="btn sm" onclick="disableDirectoryPage()">停用绑定</button></div></div>', loadDirectoryPage);
};
window.loadDirectoryPage=async()=>{ try{ const r=await api('/directory'); const st=$('#dir-status');
  if(!r.configured){ st.innerHTML='<div class="empty">未配置目录绑定：绑定现有 AD/LDAP 作为成员目录；本机 Owner 始终可离线登录。</div>'; return; }
  st.innerHTML=table(['类型','服务器','Base DN','状态','目录用户','目录组','上次同步','错误'],[[r.kind==='ad'?'Active Directory':'LDAP',`<span class="code">${esc(r.uri)}</span>`,esc(r.base_dn),stateTag(r.status),r.synced_users,r.synced_groups,r.last_sync_at?fmtDate(r.last_sync_at):'从未',esc((r.last_error||'').slice(0,100))]]); st.innerHTML += '<div class="row-actions" style="margin-top:8px"><button class="btn sm danger" onclick="deleteDirectoryPage()">解除绑定</button></div>';
  $('#dir-kind').value=r.kind; $('#dir-uri').value=r.uri||''; $('#dir-base').value=r.base_dn||''; $('#dir-bind').value=r.bind_dn||''; $('#dir-user-filter').value=r.user_filter||''; $('#dir-group-filter').value=r.group_filter||''; $('#dir-user-attr').value=r.username_attr||'uid'; $('#dir-display-attr').value=r.display_name_attr||'displayName'; $('#dir-member-attr').value=r.group_member_attr||'member'; $('#dir-mappings').value=Object.entries(r.role_mappings||{}).map(([k,v])=>k+'='+v).join('\n');
}catch(e){ showErr(e); } };
function directoryBody(includeTestState){ const mappings={}; field('dir-mappings').split('\n').forEach(line=>{ const i=line.indexOf('='); if(i>0){ const k=line.slice(0,i).trim(), v=line.slice(i+1).trim(); if(k&&v) mappings[k]=v; } }); const body={kind:field('dir-kind'),uri:field('dir-uri'),base_dn:field('dir-base'),bind_dn:field('dir-bind'),user_filter:field('dir-user-filter'),group_filter:field('dir-group-filter'),username_attr:field('dir-user-attr'),display_name_attr:field('dir-display-attr'),group_member_attr:field('dir-member-attr'),role_mappings:mappings}; const pw=field('dir-password'); if(pw) body.bind_password=pw; const ca=field('dir-ca'); if(ca) body.ca_pem=ca; return body; }
window.testDirectoryPage=async()=>{ toast('正在测试目录连接与证书…'); try{ const r=await api('/directory/test',{method:'POST',body:directoryBody()}); const x=r.result||{}; toast(`测试通过：发现 ${x.users_found} 个用户、${x.groups_found} 个组（${x.latency_ms} ms）`,'ok'); if(x.examples?.length) modal('连接测试结果', `<p class="sub">服务器类型：${esc(x.server_type)} · 延迟 ${x.latency_ms} ms</p>`+table(['示例 DN（脱敏后 2 级）','用户名'], (x.examples||[]).map(e=>[`<span class="code">${esc(e.dn_masked)}</span>`,esc(e.username)]))); }catch(e){ showErr(e); } };
window.saveDirectoryPage=async()=>{ try{ await api('/directory',{method:'PUT',body:directoryBody()}); toast('目录绑定已保存并启用','ok'); $('#dir-password').value=''; loadDirectoryPage(); }catch(e){ showErr(e); } };
window.syncDirectoryPage=async()=>{ toast('正在同步目录…'); try{ const r=await api('/directory/sync',{method:'POST',body:{}}); toast(`同步完成：新增 ${r.added}，更新 ${r.updated}，停用 ${r.disabled}，组 ${r.groups}`+(r.conflicts?.length?`，用户名冲突 ${r.conflicts.length}`:''),'ok'); loadDirectoryPage(); }catch(e){ showErr(e); } };
window.disableDirectoryPage=async()=>{ if(!confirm('停用目录绑定？目录用户会话将被撤销并停用，本机 Owner 不受影响。')) return; try{ await api('/directory/disable',{method:'POST',body:{}}); toast('目录绑定已停用','ok'); loadDirectoryPage(); }catch(e){ showErr(e); } };
window.deleteDirectoryPage=async()=>{ const pw=prompt('解除绑定 · 管理员密码'); if(pw===null) return; const confirmText=prompt('解除绑定确认（需 UNBIND）'); if(confirmText!=='UNBIND') return toast('确认文本不匹配','err'); try{ await api('/directory',{method:'DELETE',body:{confirm:confirmText,password:pw,delete_directory_users:false}}); toast('目录绑定已解除，目录用户保留为本地不可登录账户','ok'); loadDirectoryPage(); }catch(e){ showErr(e); } };


// ---------- Network logical interfaces, Wi-Fi and 120s trial ----------
window.loadNetworkExtras=async(ifaces)=>{ try{
  const [lg,wf,tr]=await Promise.all([api('/network/interfaces/logical'),api('/network/wifi/scan'),api('/network/trials/active')]);
  const logical=lg.items||[];
  const candidates=(ifaces||[]).filter(i=>i.name!=='lo'&&!i.wireless&&!logical.some(l=>l.name===i.name||(l.members||[]).includes(i.name))).map(i=>i.name);
  $('#net-logical').innerHTML=`<h3>逻辑接口</h3><p class="sub">创建 VLAN / Bond / Bridge 后进入 120 秒试运行，未保留将自动回滚。</p><div class="toolbar"><select id="lg-kind"><option value="vlan">VLAN</option><option value="bond">Bond</option><option value="bridge">Bridge</option></select><input id="lg-parent" placeholder="VLAN 父接口，如 eth0" style="max-width:150px"><input id="lg-vid" type="number" min="1" max="4094" placeholder="VLAN ID" style="max-width:110px"><input id="lg-members" placeholder="成员（逗号分隔），如 eth1,eth2"><select id="lg-mode"><option value="lacp">LACP (802.3ad)</option><option value="active-backup">active-backup</option></select><button class="btn sm" onclick="createLogicalIface()" ${candidates.length?'':'disabled'}>创建逻辑接口</button></div><div class="sub">空闲以太网成员：${candidates.map(esc).join('、')||'无'}</div>`+table(['名称','类型','父/成员','角色映射','操作'],logical.map(l=>[esc(l.name),tag(l.kind,'info'),esc(l.kind==='vlan'?(l.parent||''):(l.members||[]).join(', ')),l.kind==='vlan'?'—':(l.mode==='active-backup'?'主备':'LACP'),`<button class="btn sm danger" onclick="deleteLogicalIface(${js(l.name)})">删除</button>`]),'暂无逻辑接口');
  if(!wf.supported){ $('#net-wifi').innerHTML='<h3>Wi-Fi</h3><div class="empty">未发现受支持的无线网卡，仅显示以太网</div>'; }
  else { $('#net-wifi').innerHTML=`<h3>Wi-Fi</h3><p class="sub">无线接口：${wf.interfaces.map(esc).join('、')} · 默认路由 metric 200（低于有线 100）</p><div class="toolbar"><select id="wf-iface">${wf.interfaces.map(i=>`<option>${esc(i)}</option>`).join('')}</select><input id="wf-ssid" placeholder="SSID" style="max-width:200px"><select id="wf-sec"><option value="WPA2">WPA2</option><option value="WPA3">WPA3</option><option value="WPA2-WPA3">WPA2/WPA3</option></select><input id="wf-pass" type="password" placeholder="Wi-Fi 口令"><button class="btn sm primary" onclick="connectWifi()">连接</button></div>`+table(['SSID','信号','频段','安全'],(wf.networks||[]).map(n=>[`<a href="#" onclick="selectWifiSsid(${js(n.ssid)});return false">${esc(n.ssid||'(隐藏)')}</a>`,n.signal!=null?n.signal+' dBm':'-',n.freq_mhz?(n.freq_mhz<3000?'2.4 GHz':n.freq_mhz<6000?'5 GHz':'6 GHz'):'-',(n.security||[]).join(', ')||'开放']),'未扫描到网络'); }
  renderNetworkTrial(tr);
}catch(e){ const t=$('#net-logical'); if(t) t.innerHTML=`<div class="empty">${esc(e.message)}</div>`; } };
window.selectWifiSsid=ssid=>{ $('#wf-ssid').value=ssid; };
window.createLogicalIface=async()=>{ const kind=field('lg-kind'); const body={kind,parent:kind==='vlan'?field('lg-parent'):null,vlan_id:kind==='vlan'?Number(field('lg-vid')||0):null,members:kind==='vlan'?[]:field('lg-members').split(',').map(x=>x.trim()).filter(Boolean),mode:kind==='bond'?field('lg-mode'):null}; try{ const r=await api('/network/interfaces/logical',{method:'POST',body}); toast(`${r.name} 已暂存 · 120 秒内确认`,'ok'); netTab(0); }catch(e){ showErr(e); } };
window.deleteLogicalIface=async(name)=>{ if(!confirm('删除逻辑接口 '+name+'？成员将恢复原有配置。')) return; try{ await api('/network/interfaces/'+encodeURIComponent(name),{method:'DELETE'}); toast('逻辑接口已删除','ok'); netTab(0); }catch(e){ showErr(e); } };
window.connectWifi=async()=>{ try{ await api('/network/wifi/connect',{method:'POST',body:{interface:field('wf-iface'),ssid:field('wf-ssid'),security:field('wf-sec'),password:field('wf-pass'),hidden:false}}); toast('Wi-Fi 已暂存 · 120 秒内确认','ok'); netTab(0); }catch(e){ showErr(e); } };
window.renderNetworkTrial=tr=>{ const el=$('#net-trial'); if(!el) return; clearInterval(window._netTrialTimer); if(!tr?.active){ el.innerHTML=''; return; }
  const tick=()=>{ const left=Math.max(0,Math.floor((new Date(tr.expires_at).getTime()-Date.now())/1000)); el.innerHTML=`<div class="trial-banner"><div><strong>网络配置试运行中</strong><div class="sub">${left>0?`${left} 秒内未确认将自动回滚。`:'正在自动回滚…'}</div></div><div class="row-actions"><button class="btn sm primary" onclick="commitNetworkTrial(${js(tr.trial_token)})">保留此配置</button><button class="btn sm danger" onclick="rollbackNetworkTrial(${js(tr.trial_token)})">立即回滚</button></div></div>`; if(left<=0){ clearInterval(window._netTrialTimer); setTimeout(()=>netTab(0),2500); } }; tick(); window._netTrialTimer=setInterval(tick,1000); };
window.commitNetworkTrial=async id=>{ try{ await api('/network/trials/'+id+'/commit',{method:'POST',body:{}}); toast('网络配置已保留','ok'); netTab(0); }catch(e){ showErr(e); netTab(0); } };
window.rollbackNetworkTrial=async id=>{ try{ await api('/network/trials/'+id+'/rollback',{method:'POST',body:{}}); toast('已回滚到原网络配置','ok'); netTab(0); }catch(e){ showErr(e); netTab(0); } };


// ---------- Local graphical desktop shell (/desktop) ----------
const DESKTOP_APPS = [
  ['dashboard','i-home','仪表盘'],['files','i-folder','文件管理'],['storage','i-hard-drive','存储管理'],
  ['videos','i-film','影视'],['photos','i-image','相册'],['music','i-music','音乐'],
  ['apps','i-container','Docker 应用'],
  ['vms','i-monitor','虚拟机'],['network','i-globe','网络设置'],['security','i-shield','安全中心'],['users','i-users','用户与组'],
  ['directory','i-server','目录服务'],['replication','i-share','存储复制'],['alerts','i-bell','告警中心'],['ops','i-settings','系统设置'],['help','i-audit','帮助与文档']
].filter(a=>a[0]!=='share_placeholder_remove');
function renderDesktopShell() {
  $('#app').innerHTML = `<div class="desktop-root" id="desktop-root">
    <div class="desktop-wallpaper" aria-hidden="true"><svg viewBox="0 0 1600 900" preserveAspectRatio="xMidYMid slice"><defs><linearGradient id="dw1" x1="0" y1="0" x2="1" y2="1"><stop offset="0" style="stop-color:var(--c-eaf4ff)"/><stop offset=".55" style="stop-color:var(--c-f5faff)"/><stop offset="1" style="stop-color:var(--c-e7f6f1)"/></linearGradient></defs><rect width="1600" height="900" fill="url(#dw1)"/><path d="M0 640 C260 520 420 700 680 590 C940 480 1120 640 1600 500 L1600 900 L0 900 Z" style="fill:var(--c-d6e9fb)" opacity=".75"/><path d="M0 720 C300 620 520 780 820 680 C1120 580 1320 720 1600 630 L1600 900 L0 900 Z" style="fill:var(--c-c6e2f5)" opacity=".65"/><circle cx="1280" cy="190" r="96" style="fill:var(--c-white)" opacity=".55"/></svg></div>
    <header class="desktop-top"><div class="desktop-brand"><span class="brand-mark small" aria-hidden="true"><svg viewBox="0 0 32 32" fill="none"><path d="M6 8.5 16 3l10 5.5v15L16 29 6 23.5z" stroke="currentColor" stroke-width="1.8"/><path d="M11 12.5h10M11 17h10M11 21.5h6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg></span><b>LINAS 桌面</b></div>
      <button class="desktop-search" onclick="desktopToggleLauncher(true);$('#desktop-launcher-search')?.focus()"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#i-search"></use></svg><span>搜索应用、文件与设置</span></button>
      <div class="desktop-status"><span id="desktop-clock"></span><button class="desk-icon-btn" title="通知" onclick="desktopTogglePanel('notif')"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#i-bell"></use></svg><span id="desktop-notif-dot" class="dot hidden"></span></button><button class="desk-icon-btn" title="控制中心" onclick="desktopTogglePanel('control')"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#i-settings"></use></svg></button><button class="desktop-user" onclick="desktopTogglePanel('user')">${esc(ME.user?.display_name||ME.user?.username||'')}</button></div>
    </header>
    <section class="desktop-icons" aria-label="桌面图标">${DESKTOP_APPS.slice(0,8).map(([k,ico,l])=>`<button class="desktop-icon" onclick="desktopOpen(${js(k)})"><span class="d-ico"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#${ico}"></use></svg></span><span>${esc(l)}</span></button>`).join('')}</section>
    <div class="desktop-window hidden" id="desktop-window" role="dialog" aria-label="应用窗口"><div class="desktop-winbar"><span id="desktop-win-title">应用</span><div class="row-actions"><button class="btn sm" onclick="desktopMinimize()">最小化</button><button class="btn sm" onclick="desktopCloseWindow()">关闭</button></div></div><div class="desktop-winbody"><div class="main" id="desktop-page-wrap"><div class="topbar hidden"><h2 id="page-title"></h2></div><div id="page"></div></div></div></div>
    <footer class="desktop-dock" aria-label="Dock">${DESKTOP_APPS.filter(a=>['files','videos','storage','apps','network','security'].includes(a[0])).map(([k,ico,l])=>`<button class="dock-app" title="${esc(l)}" onclick="desktopOpen(${js(k)})"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#${ico}"></use></svg></button>`).join('')}<span class="dock-sep"></span><button class="dock-app" title="启动器" onclick="desktopToggleLauncher(true)"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#i-grid"></use></svg></button><button class="dock-app" title="锁屏" onclick="desktopLock()"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#i-lock"></use></svg></button></footer>
    <div class="desktop-overlay hidden" id="desktop-launcher" onclick="if(event.target===this)desktopToggleLauncher(false)"><div class="launcher-card"><div class="toolbar"><input id="desktop-launcher-search" placeholder="搜索应用…" oninput="desktopFilterApps()"><button class="btn sm" onclick="desktopToggleLauncher(false)">关闭</button></div><div class="launcher-grid" id="desktop-launcher-grid"></div></div></div>
    <aside class="desktop-panel hidden" id="desktop-panel"></aside>
    <div class="desktop-lock hidden" id="desktop-lock"><div class="lock-card"><div class="brand-mark" aria-hidden="true"><svg viewBox="0 0 32 32" fill="none"><path d="M6 8.5 16 3l10 5.5v15L16 29 6 23.5z" stroke="currentColor" stroke-width="1.8"/><path d="M11 12.5h10M11 17h10M11 21.5h6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg></div><h1>桌面已锁定</h1><p class="sub">${esc(ME.user?.display_name||ME.user?.username||'')} · 输入口令解锁</p><input id="desktop-lock-pass" type="password" autocomplete="current-password" onkeydown="if(event.key==='Enter')desktopUnlock()"><div class="form-actions"><button class="btn primary" onclick="desktopUnlock()">解锁</button><button class="btn ghost" onclick="logout()">切换账户</button></div></div></div>
  </div>`;
  desktopUpdateClock(); clearInterval(window._deskClock); window._deskClock=setInterval(desktopUpdateClock,1000);
  desktopPollNotifications(); clearInterval(window._deskNotif); window._deskNotif=setInterval(desktopPollNotifications,30000);
  if(location.hash && location.hash!=='#/') { const k=location.hash.replace(/^#\/?/,''); if(NAV.some(x=>x[0]===k)) desktopOpen(k); }
}
window.desktopUpdateClock=()=>{ const el=$('#desktop-clock'); if(el) el.textContent=new Date().toLocaleString('zh-CN',{month:'2-digit',day:'2-digit',weekday:'short',hour:'2-digit',minute:'2-digit'}); };
window.desktopOpen=k=>{ desktopToggleLauncher(false); desktopTogglePanel(); if(!VIEWS[k]) return toast('该模块在桌面壳中暂不可用','err'); desktopMinimize(false); const dw=$('#desktop-window'); dw.classList.remove('hidden'); go(k); };
window.desktopCloseWindow=()=>{ const dw=$('#desktop-window'); if(dw) dw.classList.add('hidden'); const aw=$('#desktop-apps'); if(aw) aw.classList.remove('hidden'); };
window.desktopMinimize=(flag=true)=>{ const dw=$('#desktop-window'); if(dw) dw.classList.toggle('hidden', !!flag); };
window.desktopToggleLauncher=(open)=>{ const el=$('#desktop-launcher'); if(!el) return; const show=open===undefined?el.classList.contains('hidden'):!!open; el.classList.toggle('hidden',!show); desktopTogglePanel(); if(show){ desktopRenderApps(''); $('#desktop-launcher-search')?.focus(); } };
function desktopRenderApps(q){ const grid=$('#desktop-launcher-grid'); if(!grid) return; const list=DESKTOP_APPS.filter(a=>!q||a[2].toLowerCase().includes(q.toLowerCase())); grid.innerHTML=list.map(([k,ico,l])=>`<button class="launcher-app" onclick="desktopOpen(${js(k)})"><span class="d-ico"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#${ico}"></use></svg></span><span>${esc(l)}</span></button>`).join('')||'<div class="empty">没有匹配的应用</div>'; }
window.desktopFilterApps=()=>desktopRenderApps(field('desktop-launcher-search'));
window.desktopPollNotifications=async()=>{ try{ const r=await api('/notifications/messages?unread=1&limit=50'); const n=r.unread_count??((r.items||[]).length); const dot=$('#desktop-notif-dot'); if(dot) dot.classList.toggle('hidden', n===0); window._desktopNotifications=r.items||[]; }catch(_){} };
window.desktopMarkNotif=async id=>{ try{ await api('/notifications/messages/'+encodeURIComponent(id)+'/read',{method:'POST'}); desktopTogglePanel('notif'); desktopPollNotifications(); }catch(e){ showErr(e); } };
window.desktopMarkAllNotifs=async()=>{ try{ await api('/notifications/messages/read-all',{method:'POST'}); toast('全部通知已标为已读','ok'); desktopTogglePanel('notif'); desktopPollNotifications(); }catch(e){ showErr(e); } };
window.desktopTogglePanel=async(kind)=>{ const p=$('#desktop-panel'); if(!p) return; if(!kind||p.dataset.kind===kind){ p.classList.add('hidden'); p.dataset.kind=''; return; } p.dataset.kind=kind; p.classList.remove('hidden');
  if(kind==='notif'){ let items=[]; try{ const r=await api('/notifications/messages?limit=100'); items=r.items||[]; }catch(_){} p.innerHTML=`<div class="toolbar"><h3>通知中心</h3><div class="row-actions"><button class="btn sm" onclick="desktopMarkAllNotifs()">全部已读</button><button class="btn sm" onclick="desktopTogglePanel()">关闭</button></div></div>`+(items.length?items.slice(0,30).map(n=>`<div class="desk-notif" data-nid="${esc(n.id)}">${stateTag(n.severity||'info')}<div><b>${esc(n.title||'系统通知')}</b>${n.muted_by_maintenance?tag('维护静音','warn'):''}${n.state==='unread'?tag('未读','info'):''}<div class="sub">${esc((n.body||'').slice(0,180))}</div><div class="meta">${fmtDate(n.created_at)}${n.state==='unread'?` · <button class="btn sm" onclick="desktopMarkNotif('${esc(n.id)}')">标为已读</button>`:''}</div></div></div>`).join(''):'<div class="empty">暂无通知</div>'); }
  else if(kind==='control'){ p.innerHTML=`<div class="toolbar"><h3>控制中心</h3><button class="btn sm" onclick="desktopTogglePanel()">关闭</button></div><label>屏幕亮度 <input id="desk-bright" type="range" min="40" max="100" value="${window._deskBright||100}" oninput="$('#desktop-root').style.filter='brightness('+this.value+'%)';window._deskBright=this.value"></label><div class="control-grid"><button class="btn" onclick="desktopOpen('network')">网络设置</button><button class="btn" onclick="desktopOpen('users')">切换账户</button><button class="btn" onclick="desktopLock()">锁屏</button><button class="btn" onclick="desktopOpen('ops')">系统更新</button></div><h3 style="margin-top:16px">电源与应急</h3><div class="control-grid"><button class="btn" onclick="desktopPower('reboot')">重启</button><button class="btn" onclick="desktopPower('poweroff')">关机</button><button class="btn" onclick="openEmergencyPanel()">本地应急面板</button></div><p class="sub">如果网络或管理服务不可用，可在本地控制台使用恢复账户或恢复 U 盘。</p>`; }
  else { p.innerHTML=`<div class="toolbar"><h3>账户</h3><button class="btn sm" onclick="desktopTogglePanel()">关闭</button></div><div class="desk-notif"><div><b>${esc(ME.user?.display_name||ME.user?.username||'')}</b><div class="sub">${esc(ME.effective_role?.label||ME.effective_role||'')} · ${esc(ME.user?.username||'')}</div></div></div><div class="control-grid"><button class="btn" onclick="desktopTogglePanel();renderChangePassword(false)">修改口令</button><button class="btn" onclick="desktopTogglePanel();desktopOpen('users')">用户与组</button><button class="btn" onclick="desktopLock()">锁屏</button><button class="btn danger" onclick="logout()">退出登录</button></div>`; }
};
window.desktopLock=()=>{ desktopTogglePanel(); const l=$('#desktop-lock'); if(l) l.classList.remove('hidden'); setTimeout(()=>$('#desktop-lock-pass')?.focus(),50); };
window.desktopUnlock=async()=>{ const pw=$('#desktop-lock-pass')?.value||''; if(!pw) return toast('口令','err'); try{ await api('/auth/reverify',{method:'POST',body:{password:pw}}); $('#desktop-lock').classList.add('hidden'); $('#desktop-lock-pass').value=''; toast('已解锁','ok'); }catch(e){ showErr(e); } };
window.desktopPower=async(action)=>{ const label=action==='reboot'?'重启':'关机'; if(!confirm(`${label} LINAS？`)) return; const confirmText=prompt(`确认文本（需 ${action.toUpperCase()}）`); if(!confirmText) return; try{ await api('/system/power',{method:'POST',body:{action,confirm:confirmText}}); toast(`${label}指令已下发`,'ok'); }catch(e){ showErr(e); } };
// Idle auto-lock is handled by the server session policy; local desktop locks after 10 minutes without input.
let _deskIdleAt=Date.now(); ['pointerdown','keydown','wheel'].forEach(ev=>document.addEventListener(ev,()=>{_deskIdleAt=Date.now();},{passive:true}));
setInterval(()=>{ if(DESKTOP&&ME&&!$('#desktop-lock')?.classList.contains('hidden')===false){ const idle=Number(ME?.policy?.desktop_idle_minutes||10)*60000; if(Date.now()-_deskIdleAt>idle) desktopLock(); } },15000);


// ---------- Media extensions: playback, favorites, playlists, albums, duplicates ----------
window.fmtDuration=s=>{ const n=Math.max(0,Number(s)||0), h=Math.floor(n/3600), m=Math.floor(n%3600/60), sec=Math.floor(n%60); return h?`${h}:${String(m).padStart(2,'0')}:${String(sec).padStart(2,'0')}`:`${m}:${String(sec).padStart(2,'0')}`; };
window.mediaPhotoGrid=(items,empty)=>items.length ? '<div class="photo-grid">'+items.map(p=>{ const url='/api/v1/media/photos/'+encodeURIComponent(p.id)+'/stream'; const isAudio=p.media_type==='audio'; return `<div class="photo-card"><div class="photo-thumb">${isAudio?`<div class="d-ico" style="margin:auto"><svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#i-headphones"></use></svg></div>`:`<img loading="lazy" src="${url}" alt="${esc(p.filename)}">`}</div><div class="sub" title="${esc(p.filename)}">${esc(p.title||p.filename)}${p.favorite?' · 已收藏':''}</div><div class="sub">${p.year?esc(p.year)+' · ':''}${esc((p.ai_tags||[]).join(' / '))}</div><div class="row-actions" style="margin-top:6px">${isAudio?`<button class="btn sm" onclick="playMedia(${js(p.id)})">播放</button><button class="btn sm" onclick="addToPlaylist(${js(p.id)})">入歌单</button>`:`<button class="btn sm" onclick="previewMedia(${js(p.id)})">预览</button>`}<button class="btn sm" onclick="toggleFavorite(${js(p.id)},${!p.favorite})">${p.favorite?'取消收藏':'收藏'}</button>${p.media_type!=='audio'?`<button class="btn sm" onclick="shareMedia(${js(p.id)})">分享</button>`:''}</div></div>`; }).join('')+'</div>' : `<div class="empty">${empty}</div>`;
window.loadMediaPhotos=async()=>{ try{ const t=field('media-filter'); const r=await api('/media/photos?page_size=96'+(t?'&media_type='+encodeURIComponent(t):'')); window._MEDIA_PHOTOS=r.items||[]; $('#media-photos').innerHTML=mediaPhotoGrid(r.items||[],'没有符合条件的媒体'); }catch(e){showErr(e)} };
window.toggleFavorite=async(id,fav)=>{ try{ await api('/media/photos/'+encodeURIComponent(id)+'/favorite',{method:'POST',body:{favorite:!!fav}}); toast(fav?'已收藏':'已取消收藏','ok'); loadMedia(); }catch(e){showErr(e)} };
window.playVideo=async(id)=>{ const p=(window._MEDIA_PHOTOS||[]).find(x=>x.id===id); const el=$('#video-player'); if(!el) return; el.classList.remove('hidden'); el.src='/api/v1/media/photos/'+encodeURIComponent(id)+'/stream'; $('#video-now').textContent='正在播放：'+((p&&(p.title||p.filename))||id); const resume=(window._VIDEO_PROGRESS||{})[id]||0; if(resume>0){ el.onloadedmetadata=()=>{ try{ el.currentTime=resume; }catch(_){} el.onloadedmetadata=null; }; } try{ await el.play(); }catch(e){ toast('浏览器无法解码该视频格式','err'); } };
window.playMedia=async(id)=>{ const p=(window._MEDIA_PHOTOS||[]).find(x=>x.id===id); const el=$('#media-player'); if(!el) return; el.classList.remove('hidden'); el.src='/api/v1/media/photos/'+encodeURIComponent(id)+'/stream'; $('#media-now').textContent='正在播放：'+((p&&(p.title||p.filename))||id); try{ await el.play(); }catch(e){ toast('浏览器无法解码该格式','err'); } };
let _mediaLastSave=0;
async function saveMediaProgress(el,force=false){ if(!el||!el.src) return; const pid=new URL(el.src,location.origin).pathname.split('/').filter(Boolean).slice(-2)[0]; if(!pid||!isFinite(el.currentTime)) return; if(!force&&Date.now()-_mediaLastSave<10000) return; _mediaLastSave=Date.now(); try{ const r=await api('/media/photos/'+encodeURIComponent(pid)+'/progress',{method:'PUT',body:{position_seconds:el.currentTime,duration_seconds:isFinite(el.duration)?el.duration:null}}); if(force&&r.resume_from_start){ el.currentTime=0; } }catch(_){ /* playback continues; next periodic report retries */ } }
const _mediaPageActive=()=>['media','videos','music'].includes(CURRENT); const _isMediaPlayer=el=>el?.id==='media-player'||el?.id==='video-player';
document.addEventListener('timeupdate',e=>{ if(_isMediaPlayer(e.target)&&_mediaPageActive()) saveMediaProgress(e.target); });
document.addEventListener('pause',e=>{ if(_isMediaPlayer(e.target)&&_mediaPageActive()) saveMediaProgress(e.target,true); });
document.addEventListener('ended',e=>{ if(_isMediaPlayer(e.target)&&_mediaPageActive()) saveMediaProgress(e.target,true); });
window.previewMedia=id=>{ const p=(window._MEDIA_PHOTOS||[]).find(x=>x.id===id); const url='/api/v1/media/photos/'+encodeURIComponent(id)+'/stream'; modal(p?.title||p?.filename||'媒体预览', (p?.media_type==='video'?`<video controls autoplay style="width:100%;max-height:65vh;border-radius:12px" src="${url}"></video>`:`<img style="width:100%;max-height:65vh;object-fit:contain;border-radius:12px" src="${url}" alt="">`)+`<div class="sub" style="margin-top:8px">${esc(p?.filename||'')} · ${fmtBytes(p?.size_bytes||0)} · SHA-256 ${esc((p?.sha256||'').slice(0,16))}</div><div class="form-actions"><a class="btn sm" href="${url}" download>下载原文件</a><button class="btn sm" onclick="closeModal();shareMedia(${js(id)})">创建分享链接</button></div>`); };
window.shareMedia=async id=>{ const pwd=prompt('分享密码（可留空）')||''; const exp=prompt('有效期（小时，可留空表示永不过期）')||''; const max=prompt('最大下载次数（可留空）')||''; try{ const r=await api('/media/photos/'+encodeURIComponent(id)+'/share',{method:'POST',body:{password:pwd,expires_at:exp?new Date(Date.now()+Number(exp)*3600000).toISOString():null,max_downloads:max?Number(max):null}}); modal('分享链接已创建',`<p class="sub">公开访问链接（仅包含该单文件）：</p><div class="code" style="display:block;padding:10px;word-break:break-all">${esc(location.origin+r.url)}</div><div class="form-actions"><button class="btn primary" onclick="navigator.clipboard?.writeText(${js(location.origin+r.url)});toast('已复制','ok')">复制链接</button></div>`); }catch(e){showErr(e)} };
window.showMediaDuplicates=async()=>{ try{ const r=await api('/media/duplicates?threshold=90'); const row=g=>`<div class="sub">建议保留：${esc(g.suggested_keep||'-')}</div>`+g.items.map(x=>`<button class="btn sm" onclick="previewMedia(${js(x.id)})">${esc(x.filename)} (${fmtBytes(x.size_bytes)})</button>`).join(' '); modal('重复项与相似照片',`<h3>精确重复（SHA-256）</h3>${(r.exact_groups||[]).map(row).join('<hr>')||'<div class="empty">没有精确重复</div>'}<h3 style="margin-top:16px">相似照片（感知哈希）</h3>${(r.similar_groups||[]).map(row).join('<hr>')||'<div class="empty">没有相似照片</div>'}`); }catch(e){showErr(e)} };
window.addPlaylist=async()=>{ try{ await api('/media/playlists',{method:'POST',body:{name:field('playlist-name'),is_public:$('#playlist-public').checked}}); closeModal(); toast('歌单已创建','ok'); loadMedia(); }catch(e){showErr(e)} };
window.delPlaylist=async id=>{ if(!confirm('删除该歌单？不会删除音频文件。')) return; try{ await api('/media/playlists/'+id,{method:'DELETE'}); toast('已删除','ok'); loadMedia(); }catch(e){showErr(e)} };
window.openPlaylist=async id=>{ try{ const r=await api('/media/playlists/'+id); const items=r.items||[]; rememberMedia(items); $('#media-playlist-tracks').innerHTML='<h3>歌单曲目</h3>'+table(['标题','艺人','专辑','时长','操作'],items.map(t=>[esc(t.title||t.filename),esc(t.artist||'-'),esc(t.album||'-'),fmtDuration(t.duration_seconds),`<div class="row-actions"><button class="btn sm" onclick="playMedia(${js(t.id)})">播放</button><button class="btn sm danger" onclick="removePlaylistItem(${js(id)},${js(t.id)})">移除</button></div>`]),'歌单为空'); }catch(e){showErr(e)} };
window.removePlaylistItem=async(pid,tid)=>{ try{ await api('/media/playlists/'+pid+'/items/'+tid,{method:'DELETE'}); openPlaylist(pid); }catch(e){showErr(e)} };
window.addToPlaylist=async photoId=>{ try{ const r=await api('/media/playlists'); const mine=(r.items||[]).filter(p=>p.mine); if(!mine.length){ toast('尚未创建歌单','err'); return; } modal('添加到歌单', mine.map(p=>`<button class="btn" style="margin:4px" onclick="doAddToPlaylist(${js(p.id)},${js(photoId)})">${esc(p.name)}</button>`).join('')); }catch(e){showErr(e)} };
window.doAddToPlaylist=async(pid,photoId)=>{ try{ await api('/media/playlists/'+pid+'/items',{method:'POST',body:{photo_id:photoId}}); closeModal(); toast('已加入歌单','ok'); }catch(e){showErr(e)} };
window.showAlbumItems=async id=>{ try{ const r=await api('/media/photos?page_size=200&album_id='+encodeURIComponent(id)); modal('相册内容',mediaPhotoGrid(r.items||[],'相册为空')); }catch(e){showErr(e)} };
window.shareAlbum=async id=>{ const subject=prompt('输入共享用户名或组 ID'); if(!subject) return; const perm=prompt('权限：view 或 edit','view')||'view'; try{ await api('/media/albums/'+id+'/shares',{method:'POST',body:{subject_type:'user',subject_id:subject,permission:perm}}); toast('相册已共享','ok'); }catch(e){showErr(e)} };


// ---------- Signed app repositories ----------
window.showAddAppRepo=()=>modal('添加自定义签名仓库',`<label>名称</label><input id="repo-name" maxlength="64"><label>索引 URL（HTTPS，不含凭据）</label><input id="repo-url" placeholder="https://example.com/linas/index.json"><label>签名公钥（PEM PUBLIC KEY）</label><textarea id="repo-pubkey" rows="6" placeholder="-----BEGIN PUBLIC KEY-----"></textarea><p class="sub">添加前会显示公钥指纹并再次确认；自定义仓库应用标明“未受 LINAS 官方审核”。</p><div class="form-actions"><button class="btn primary" onclick="doAddAppRepo()">确认指纹并添加</button></div>`);
window.doAddAppRepo=async()=>{ const body={name:field('repo-name'),url:field('repo-url'),pubkey_pem:$('#repo-pubkey').value.trim()}; try{ toast('正在校验公钥'); const probe=await api('/apps/repositories',{method:'POST',body:{...body,confirmed_fingerprint:'probe'}}).catch(e=>e); if(probe&&probe.message&&probe.message.match(/指纹 ([0-9A-F:]+)/)){ const fp=probe.message.match(/指纹 ([0-9A-F:]+)/)[1]; if(!confirm('签名公钥 SHA-256 指纹：\n'+fp+'\n\n仅在来源可信时确认。')) return; await api('/apps/repositories',{method:'POST',body:{...body,confirmed_fingerprint:fp}}); closeModal(); toast('仓库已添加 · 刷新后可见','ok'); loadCompose(); } else if(probe&&probe.status){ showErr(probe); } }catch(e){showErr(e)} };
window.refreshAppRepo=async id=>{ try{ toast('正在下载并验证签名索引…'); const r=await api('/apps/repositories/'+id+'/refresh',{method:'POST'}); toast(`索引已更新：接受 ${r.accepted}，隔离 ${r.quarantined}`,'ok'); loadCompose(); }catch(e){showErr(e);} };
window.delAppRepo=async id=>{ if(!confirm('删除该自定义仓库及缓存目录？已安装 Compose 项目不受影响。')) return; try{ await api('/apps/repositories/'+id,{method:'DELETE'}); toast('已删除','ok'); loadCompose(); }catch(e){showErr(e)} };
window.installCatalog=async(id,breaking)=>{ let confirmText=''; if(breaking){ confirmText=prompt('破坏性变更确认（需 BREAKING）')||''; if(confirmText!=='BREAKING') return; } try{ const r=await api('/apps/catalog/'+id+'/install',{method:'POST',body:{confirm:confirmText}}); toast(r.upgraded?'已升级应用至 '+r.version:'已从签名目录安装 Compose 项目','ok'); loadCompose(); }catch(e){showErr(e)} };


// ---------- Security incidents ----------
window.ackIncident=async id=>{ const note=prompt('确认说明（可选，最多 256 字）')||''; try{ await api('/security/incidents/'+id+'/ack',{method:'POST',body:{note}}); toast('事件已确认','ok'); secTab(8); }catch(e){showErr(e)} };
window.resolveIncident=async id=>{ const note=prompt('处理说明（必填，最多 512 字）'); if(!note) return toast('必须填写处理说明','err'); const fp=confirm('是否标记为误报？（仅分类，不删除事件记录）'); try{ await api('/security/incidents/'+id+'/resolve',{method:'POST',body:{note,false_positive:fp}}); toast('事件已解决','ok'); secTab(8); }catch(e){showErr(e)} };
window.banIncidentIp=async(id,ip)=>{ const h=prompt('封禁时长（小时）：1、24 或 168', '24'); if(!['1','24','168'].includes(h)) return toast('只允许 1、24 或 168 小时','err'); if(!confirm(`将封禁来源 ${ip} 共 ${h} 小时，并立即重载防火墙。NAT 网关可能影响多人，确认继续？`)) return; try{ const r=await api('/security/incidents/'+id+'/ban',{method:'POST',body:{ip,duration_hours:Number(h)}}); toast('已封禁，到期：'+fmtDate(r.expires_at),'ok'); secTab(8); }catch(e){showErr(e)} };
window.unbanIp=async id=>{ if(!confirm('解除该临时封禁并重载防火墙？')) return; try{ await api('/security/bans/'+id,{method:'DELETE'}); toast('已解除封禁','ok'); secTab(8); }catch(e){showErr(e)} };


// ---------- Local-console disk retirement (F-39) ----------
window.retireDisk=async()=>{ const disk=field('retire-disk').trim(), method=field('retire-method'), password=field('retire-pass'); if(!disk||!password) return toast('填写整盘设备名和 Owner 口令','err'); if(!confirm(`最后一次确认：/dev/${disk} 的所有数据将被不可逆擦除！\n目标盘不可为系统盘或使用中磁盘。`)) return; const confirmText=prompt(`退役确认文本（需 RETIRE ${disk}）`,''); if(confirmText!==`RETIRE ${disk}`) return toast('确认文本不匹配，已取消','err'); toast('正在执行介质擦除，关闭控制台会中断任务…'); try{ const r=await api('/system/retire',{method:'POST',body:{disk,method,password,confirm:confirmText}}); modal('介质退役已完成',`<div class="kv"><div class="k">磁盘</div><div>${esc(r.disk)}</div><div class="k">方式</div><div>${esc(r.method)}</div><div class="k">擦除字节</div><div>${fmtBytes(r.bytes_written)}</div><div class="k">完成时间</div><div>${fmtDate(r.completed_at)}</div></div><p class="sub">退役审计凭据。</p>`); loadOps(); }catch(e){showErr(e);} };


// ---------- Local ONNX people albums ----------
window.renamePerson=async(id,old)=>{ const name=prompt('人物名称',old); if(!name||name===old) return; try{ await api('/media/people/'+id+'/rename',{method:'POST',body:{name}}); toast('人物已重命名','ok'); loadMedia(); }catch(e){showErr(e)} };
window.hidePerson=async id=>{ if(!confirm('隐藏该人物？对应照片和人脸特征不会删除。')) return; try{ await api('/media/people/'+id+'/hide',{method:'POST',body:{}}); toast('已隐藏','ok'); loadMedia(); }catch(e){showErr(e)} };
window.mergePerson=async source_id=>{ try{ const r=await api('/media/people'); const targets=(r.items||[]).filter(x=>x.id!==source_id&&x.state==='active'); if(!targets.length) return toast('没有其他可合并的人物','err'); modal('合并人物', '<p class="sub">源人物的人脸特征与照片将归入目标人物，操作记录进入审计日志。</p>'+targets.map(t=>`<button class="btn" style="margin:4px" onclick="doMergePeople(${js(source_id)},${js(t.id)})">${esc(t.name)} (${t.face_count})</button>`).join('')); }catch(e){showErr(e)} };
window.doMergePeople=async(source_id,target_id)=>{ if(!confirm('确认合并这两个人物？')) return; try{ await api('/media/people/merge',{method:'POST',body:{source_id,target_id}}); closeModal(); toast('人物已合并','ok'); loadMedia(); }catch(e){showErr(e)} };


// ---------- Desktop-host bridge for windowed business apps ----------
window.addEventListener('message', e => {
  if (e.origin !== location.origin && e.source !== window.parent) return;
  const m = e.data || {};
  if (m.type === 'linas-theme') {
    document.documentElement.dataset.theme = m.theme === 'dark' ? 'dark' : 'light';
    if (m.tokens && typeof m.tokens === 'object') Object.entries(m.tokens).forEach(([k, v]) => { if (String(k).startsWith('--') && typeof v === 'string') document.documentElement.style.setProperty(k, v); });
    try { localStorage.setItem('linas.theme', document.documentElement.dataset.theme); } catch (_) { /* ignore */ }
  } else if (m.type === 'linas-resync') {
    const ae = document.activeElement; if (!ae || !['INPUT','TEXTAREA','SELECT'].includes(ae.tagName)) reload();
  } else if (m.type === 'linas-network-tab' && APP_MODE === 'network') {
    waitForElement('#net-tabs').then(ok => { if (ok) netTab(Number(m.index) || 0); }).catch(showErr);
  } else if (m.type === 'linas-open-file' && APP_MODE === 'files') {
    gotoFileLocation(m).catch(showErr);
  } else if (m.type === 'linas-files-view' && APP_MODE === 'files') {
    gotoFileView(m).catch(showErr);
  } else if (m.type === 'linas-open-alert' && APP_MODE === 'alerts') {
    loadAlerts().then(() => {
      const row = [...document.querySelectorAll('#alerts-page tbody tr')].find(tr => tr.textContent.includes(m.id));
      if (row) { row.scrollIntoView({block:'center'}); row.classList.add('highlight'); setTimeout(() => row.classList.remove('highlight'), 2400); }
    }).catch(showErr);
  }
});
async function gotoFileView(m) {
  if (!m || !m.view) return;
  if (CURRENT !== 'files') go('files');
  for (let i = 0; i < 40 && !document.querySelector('#file-main'); i++) await new Promise(r => setTimeout(r, 50));
  for (let i = 0; i < 30 && !FILE.datasets.length && !document.querySelector('#file-main .empty'); i++) await new Promise(r => setTimeout(r, 50));
  if (!FILE.datasets.length) return;
  FILE.view = m.view; FILE.path = ''; FILE.search = null;
  const sel = $('#ds-select'); if (sel) sel.value = FILE.ds;
  await renderFileArea();
}
async function gotoFileLocation(m) {
  if (!m || !m.dataset_id) return;
  if (CURRENT !== 'files') go('files');
  for (let i = 0; i < 40 && (!document.querySelector('#file-main') || !FILE.datasets.length); i++) await new Promise(r => setTimeout(r, 50));
  FILE.view = 'browse'; FILE.ds = m.dataset_id; FILE.search = null;
  const p = String(m.path || '');
  const slash = p.lastIndexOf('/');
  FILE.path = slash > 0 ? p.slice(0, slash) : '';
  const sel = $('#ds-select'); if (sel) sel.value = FILE.ds;
  await renderFileArea();
  await new Promise(r => setTimeout(r, 60));
  const name = m.name || (slash >= 0 ? p.slice(slash + 1) : p);
  const item = [...document.querySelectorAll('#file-main .list-item')].find(el => el.querySelector('.name')?.textContent.includes(name));
  if (item) {
    item.scrollIntoView({block:'center'});
    item.classList.add('highlight');
    setTimeout(() => item.classList.remove('highlight'), 3000);
  } else if (name) toast('已打开所在目录，未能高亮文件：' + name);
}

async function waitForElement(sel, ms=1800) { for (let i=0;i<Math.ceil(ms/50);i++) { const el=document.querySelector(sel); if (el) return el; await new Promise(r=>setTimeout(r,50)); } return null; }
// ================= Enterprise suite (SSO / sync / AI / K8s / bandwidth / remote) =================
function entEsc(v){ return esc(v == null ? '' : String(v)); }
function entBool(v){ return !!v; }

// ---------- Unified sync & remote center ----------
VIEWS.sync = async () => {
  const tabs = ['3-2-1 合规','客户端同步','云同步','手机相册备份','整机备份','SSO 单点登录'];
  setView(header('同步与远程','<button class="btn sm" onclick="syncTab(window._syncTab||0)">刷新</button>')+`<div class="tabs" id="sync-tabs">${tabs.map((l,i)=>`<button class="tab" onclick="syncTab(${i})">${l}</button>`).join('')}</div><div id="sync-page"><div class="empty">加载中…</div></div>`, ()=>syncTab(window._syncTab||0));
};
window.syncTab = async (i) => {
  window._syncTab = i;
  if (CURRENT !== 'sync') { go('sync'); return; }
  const tabsEl = $('#sync-tabs'); if (tabsEl) [...tabsEl.children].forEach((t,j)=>t.classList.toggle('active', j===i));
  const el = $('#sync-page'); if (!el) return; el.innerHTML = '<div class="empty">加载中…</div>';
  try {
    if (i === 0) {
      const r = await api('/backup/compliance');
      const checks = (r.checks||[]).map(c=>`<div class="card" style="margin-bottom:10px"><div class="toolbar" style="justify-content:space-between"><b>${entEsc(c.title)}</b>${c.ok?tag('已满足','ok'):tag('未满足','warn')}</div><div class="sub">${entEsc(c.detail)}</div></div>`).join('');
      el.innerHTML = `<div class="grid g3"><div class="card stat"><div class="label">3-2-1 合规得分</div><div class="value">${entEsc(r.passed)}/${entEsc(r.total)}</div><div class="hint">${entEsc(r.score)}% 检查项通过</div></div><div class="card stat"><div class="label">成功备份目标</div><div class="value">${(r.successful_targets||[]).length}</div><div class="hint">${entEsc((r.successful_targets||[]).join('、')||'暂无')}</div></div><div class="card stat"><div class="label">云同步 / 复制任务</div><div class="value">${entEsc(r.cloud_sync_jobs)} / ${entEsc(r.replication_jobs)}</div><div class="hint">已启用任务</div></div><div class="card stat"><div class="label">WORM 不可变快照</div><div class="value">${entEsc(r.immutable_snapshots)} / ${entEsc(r.total_snapshots)}</div><div class="hint">防勒索保留</div></div></div><div style="margin-top:14px">${checks}</div>`;
    } else if (i === 1) {
      const r = await api('/client-sync');
      const folders = r.folders||[], devices = r.devices||[], pending = r.pending_pairings||[];
      const folderMap = {}; folders.forEach(f=>folderMap[f.id]=f.name);
      const folderTable = table(['名称','本机目录','已配对设备','状态','操作'], folders.map(f=>{
        const devs = devices.filter(d=>d.folder_id===f.id && !d.revoked_at).length;
        return [entEsc(f.name),`<span class="code">${entEsc(f.local_path)}</span>`,`${devs} 台`,f.enabled?tag('启用','ok'):tag('停用','warn'),`<div class="row-actions"><button class="btn sm primary" onclick="entCreatePairing(${js(f.id)})">生成配对码</button><button class="btn sm danger" onclick="entDeleteSyncFolder(${js(f.id)},${js(f.name)})">删除</button></div>`];
      }), '尚未创建同步文件夹');
      const devTable = table(['设备','同步文件夹','配对时间','最近同步','状态','操作'], devices.map(d=>[entEsc(d.name),entEsc(folderMap[d.folder_id]||d.folder_id),fmtDate(d.paired_at),fmtDate(d.last_sync_at||d.last_seen_at),d.revoked_at?tag('已撤销','warn'):tag('已配对','ok'),d.revoked_at?'-':`<button class="btn sm danger" onclick="entRevokeDevice(${js(d.id)},${js(d.name)})">撤销</button>`]),'暂无配对设备');
      el.innerHTML = `<div class="toolbar"><button class="btn sm primary" onclick="entShowCreateSyncFolder()">新建同步文件夹</button><a class="btn sm" href="/api/v1/client-sync/agent">下载同步代理脚本</a></div><div class="card"><h3>同步文件夹</h3>${folderTable}</div><div class="card" style="margin-top:14px"><h3>已配对设备</h3>${devTable}</div><div class="card" style="margin-top:14px"><h3>待使用配对码（10 分钟有效）</h3>${pending.length?pending.map(p=>`<div class="sub">文件夹 ${entEsc(folderMap[p.folder_id]||p.folder_id)} · 过期时间 ${fmtDate(p.expires_at)}</div>`).join(''):'<div class="sub">暂无待配对记录</div>'}</div><div class="card" style="margin-top:14px"><h3>代理使用说明</h3><p class="sub">在客户端：生成配对码后点击“添加配对设备”，填写配对码与设备名获取设备令牌；随后运行 <span class="code">python3 linas_sync_agent.py --server ${entEsc(location.origin)} --token &lt;设备令牌&gt; --folder &lt;本机目录&gt; --watch 30</span>。双向同步，删除项进入远端回收目录，支持 --dry-run 与冲突副本。</p></div>`;
    } else if (i === 2) {
      const [rem, jobs] = await Promise.all([api('/cloud/remotes'), api('/cloud/jobs')]);
      const remTable = table(['名称','类型','配置','测试状态','操作'], (rem.items||[]).map(x=>[entEsc(x.name),tag(x.provider.toUpperCase(),'info'),`<span class="code">${entEsc(JSON.stringify(x.config||{}))}</span>`,x.last_test_status?stateTag(x.last_test_status):tag('未测试','warn'),`<div class="row-actions"><button class="btn sm" onclick="entTestRemote(${js(x.id)},${js(x.name)})">测试</button><button class="btn sm danger" onclick="entDeleteRemote(${js(x.id)},${js(x.name)})">删除</button></div>`]), '尚未添加云远程');
      const jobTable = table(['任务','远程','方向','本地/远端路径','计划','最近运行','操作'], (jobs.items||[]).map(j=>[entEsc(j.name),entEsc(j.remote_name||j.remote_id),j.direction==='push'?tag('上传','info'):tag('下载','info'),`<span class="code">${entEsc(j.local_path)} ↔ ${entEsc(j.remote_path||'/')}</span>`,entEsc(j.schedule||'手动'),j.last_status?`${stateTag(j.last_status)}<div class="sub">${fmtDate(j.last_run_at)} ${entEsc(j.last_message||'')}</div>`:'未运行',`<div class="row-actions"><button class="btn sm primary" onclick="entRunCloudJob(${js(j.id)},${js(j.name)})">立即运行</button><button class="btn sm danger" onclick="entDeleteCloudJob(${js(j.id)},${js(j.name)})">删除</button></div>`]),'尚未创建云同步任务');
      el.innerHTML = `<div class="toolbar"><button class="btn sm primary" onclick="entShowCreateRemote()">添加云远程</button><button class="btn sm" onclick="entShowCreateCloudJob()">新建同步任务</button></div><div class="card"><h3>云远程（rclone）</h3>${remTable}</div><div class="card" style="margin-top:14px"><h3>云同步任务</h3>${jobTable}</div><p class="sub" style="margin-top:8px">支持 S3、WebDAV、SFTP、FTP/FTPS 与 rclone 自定义类型；删除额外文件仅在显式勾选时执行（rclone sync）；未勾选使用 rclone copy 增量复制。</p>`;
    } else if (i === 3) {
      const [r, ds] = await Promise.all([api('/client-backup/mobile'), api('/files/datasets')]);
      const dsOpts = (ds.items||[]).map(d=>`<option value="${entEsc(d.id)}">${entEsc(d.name)} · ${entEsc(d.mount_path||'')}</option>`).join('');
      el.innerHTML = `<div class="card"><h3>上传手机照片/视频</h3><div class="form-row"><div><label>目标数据集</label><select id="mb-ds">${dsOpts||'<option value="">暂无可用数据集</option>'}</select></div><div><label>设备名称</label><input id="mb-device" value="mobile" maxlength="64"></div><div><label>选择媒体文件（≤512MB/个）</label><input id="mb-files" type="file" accept="image/*,video/*" multiple></div></div><div class="form-actions"><button class="btn primary" onclick="entUploadMobile()">上传到 MobileBackup</button></div></div><div class="card" style="margin-top:14px"><h3>已备份媒体（${entEsc(r.total||0)}）</h3>${table(['文件','设备','数据集/路径','类型','大小','时间','操作'],(r.items||[]).map(m=>[entEsc(m.filename),entEsc(m.device_name),`${entEsc(m.dataset_name||m.dataset_id)}<div class="sub code">${entEsc(m.directory)}</div>`,m.media_type==='video'?tag('视频','info'):tag('照片','info'),fmtBytes(m.size_bytes),fmtDate(m.created_at),`<button class="btn sm danger" onclick="entDeleteMobile(${js(m.id)},${js(m.filename)})">删除</button>`]),'尚未备份任何手机媒体')}</div>`;
    } else if (i === 4) {
      const [plans, targets] = await Promise.all([api('/client-backup/pc/plans'), api('/backup/targets')]);
      el.innerHTML = `<div class="toolbar"><button class="btn sm primary" onclick="entShowCreatePcPlan()">新建整机备份计划</button></div><div class="card"><h3>PC 整机备份计划</h3>${table(['计划','备份目标','包含路径','排除模式','操作'],(plans.items||[]).map(p=>[entEsc(p.name),entEsc(p.target_name||p.target_id)+` <span class="sub">${entEsc((p.target_kind||'').toUpperCase())}</span>`,`<span class="code">${entEsc((p.include_paths||[]).join('、'))}</span>`,`<span class="sub">${entEsc((p.exclude||[]).join('、')||'无')}</span>`,`<div class="row-actions"><button class="btn sm" onclick="entPcScript(${js(p.id)},${js(p.name)},'linux')">Linux 脚本</button><button class="btn sm" onclick="entPcScript(${js(p.id)},${js(p.name)},'macos')">macOS 脚本</button><button class="btn sm" onclick="entPcScript(${js(p.id)},${js(p.name)},'windows')">Windows 脚本</button><button class="btn sm danger" onclick="entDeletePcPlan(${js(p.id)},${js(p.name)})">删除</button></div>`]),'尚未创建整机备份计划')}</div><p class="sub" style="margin-top:8px">生成基于 restic 的整机/目录备份脚本（Linux、macOS、Windows），脚本包含仓库凭据，请仅在受信设备保存并限制文件权限。备份目标可在“备份与恢复”中维护。</p>`;
    } else {
      const r = await api('/sso/providers');
      el.innerHTML = `<div class="toolbar"><button class="btn sm primary" onclick="entShowCreateSso()">添加身份提供方</button></div><div class="card"><h3>OIDC 身份提供方</h3>${table(['名称','Issuer','Client ID','授权域','状态','操作'],(r.items||[]).map(x=>[entEsc(x.name),`<span class="code">${entEsc(x.issuer)}</span>`,entEsc(x.client_id),entEsc(x.allowed_domains||'不限'),x.enabled?tag('启用','ok'):tag('停用','warn'),`<div class="row-actions"><button class="btn sm" onclick="entTestSso(${js(x.id)},${js(x.name)})">测试发现</button><button class="btn sm" onclick="entToggleSso(${js(x)})">${x.enabled?'停用':'启用'}</button><button class="btn sm danger" onclick="entDeleteSso(${js(x.id)},${js(x.name)})">删除</button></div>`]),'尚未配置单点登录')}</div><p class="sub" style="margin-top:8px">回调地址：<span class="code">${entEsc(location.origin)}/api/v1/auth/sso/callback</span> · 授权使用 PKCE S256 + state/nonce；RS256 id_token 通过 JWKS 验签；只允许公网 HTTPS issuer。自动建户将创建普通用户角色。</p>`;
    }
  } catch(e) { el.innerHTML = `<div class="card"><div class="empty">${entEsc(e.message)}</div></div>`; }
};
window.entShowCreateSyncFolder = () => modal('新建客户端同步文件夹', `<label>名称</label><input id="sf-name" maxlength="64" placeholder="team-docs"><label>NAS 上的目录（绝对路径，仅允许 /mnt 或 /system-data）</label><input id="sf-path" placeholder="/mnt/tank/team-docs"><div class="form-actions"><button class="btn primary" onclick="entCreateSyncFolder()">创建</button></div>`);
window.entCreateSyncFolder = async () => { try { await api('/client-sync/folders',{method:'POST',body:{name:field('sf-name'),local_path:field('sf-path'),enabled:true}}); closeModal(); toast('同步文件夹已创建','ok'); syncTab(1); } catch(e){ showErr(e); } };
window.entDeleteSyncFolder = async (id,name) => { if(!confirm('删除同步文件夹 '+name+'？需先撤销已配对设备。')) return; try { await api('/client-sync/folders/'+id,{method:'DELETE'}); toast('已删除','ok'); syncTab(1); } catch(e){ showErr(e); } };
window.entCreatePairing = async folderId => { try { const r = await api(`/client-sync/folders/${encodeURIComponent(folderId)}/pairings`,{method:'POST',body:{folder_id:folderId}}); modal('设备配对码', `<p class="sub">10 分钟内有效、仅可使用一次。在下方输入同一个配对码与设备名生成设备令牌。</p><div class="card stat"><div class="label">配对码</div><div class="value" style="letter-spacing:3px">${entEsc(r.code)}</div><div class="hint">过期时间 ${fmtDate(r.expires_at)}</div></div><label>配对码</label><input id="pair-code" value="${entEsc(r.code)}"><label>设备名称</label><input id="pair-name" placeholder="Alice-MacBook" maxlength="64"><div class="form-actions"><button class="btn primary" onclick="entPairDevice()">生成设备令牌</button></div>`); } catch(e){ showErr(e); } };
window.entPairDevice = async () => { try { const r = await api('/client-sync/pair',{method:'POST',noAuthRedirect:true,body:{code:field('pair-code'),device_name:field('pair-name')}}); modal('设备已配对', `<p class="sub">设备令牌仅显示一次，请立即复制保存。</p><div class="kv"><div class="k">设备</div><div>${entEsc(field('pair-name'))}</div><div class="k">文件夹</div><div>${entEsc(r.folder_name||r.folder_id)}</div></div><label>设备令牌</label><textarea id="pair-token" rows="3" readonly>${entEsc(r.token)}</textarea><div class="form-actions"><button class="btn primary" onclick="navigator.clipboard?.writeText($('#pair-token').value);toast('已复制','ok')">复制令牌</button><button class="btn" onclick="closeModal();syncTab(1)">完成</button></div>`); } catch(e){ showErr(e); } };
window.entRevokeDevice = async (id,name) => { if(!confirm('撤销设备 '+name+'？撤销后该设备令牌立即失效。')) return; try { await api('/client-sync/devices/'+id,{method:'DELETE'}); toast('已撤销','ok'); syncTab(1); } catch(e){ showErr(e); } };
const entRemoteTemplates = {
  s3: {endpoint:'https://s3.example.com',bucket:'linas-backup',access_key_id:'',secret_access_key:'',region:'',vendor:'Other'},
  webdav: {url:'https://dav.example.com',user:'',password:''},
  sftp: {host:'backup.example.com',user:'',password:''},
  ftp: {host:'ftp.example.com',user:'',password:'',tls:true},
  custom: {type:'',}
};
window.entRemoteTemplate = () => { const p = field('cr-provider'); const t = entRemoteTemplates[p]||{}; $('#cr-config').value = JSON.stringify(t,null,2); };
window.entShowCreateRemote = () => modal('添加云远程', `<label>名称（字母/数字/_/-/.）</label><input id="cr-name" maxlength="48" placeholder="offsite-s3"><label>类型</label><select id="cr-provider" onchange="entRemoteTemplate()"><option value="s3">Amazon S3 / 兼容对象存储</option><option value="webdav">WebDAV</option><option value="sftp">SFTP</option><option value="ftp">FTP / FTPS</option><option value="custom">rclone 自定义类型</option></select><label>配置 JSON</label><textarea id="cr-config" rows="10">${entEsc(JSON.stringify(entRemoteTemplates.s3,null,2))}</textarea><p class="sub">S3 需要 endpoint、bucket、access_key_id、secret_access_key；WebDAV 需要 url、user、password；SFTP/FTP 需要 host、user、password。凭据使用主密钥加密存储。</p><div class="form-actions"><button class="btn primary" onclick="entCreateRemote()">保存</button></div>`);
window.entCreateRemote = async () => { let cfg; try { cfg = JSON.parse($('#cr-config').value); } catch(_) { return toast('配置 JSON 不合法','err'); } try { await api('/cloud/remotes',{method:'POST',body:{name:field('cr-name'),provider:field('cr-provider'),config:cfg,enabled:true}}); closeModal(); toast('云远程已添加','ok'); syncTab(2); } catch(e){ showErr(e); } };
window.entTestRemote = async (id,name) => { toast('正在连接 '+name+'…'); try { const r = await api('/cloud/remotes/'+id+'/test',{method:'POST'}); toast(r.ok?'连接成功':'连接失败：'+(r.message||''),r.ok?'ok':'err'); syncTab(2); } catch(e){ showErr(e); } };
window.entDeleteRemote = async (id,name) => { if(!confirm('删除云远程 '+name+'？')) return; try { await api('/cloud/remotes/'+id,{method:'DELETE'}); toast('已删除','ok'); syncTab(2); } catch(e){ showErr(e); } };
window.entShowCreateCloudJob = async () => { try { const rem = await api('/cloud/remotes'); const opts=(rem.items||[]).map(x=>`<option value="${entEsc(x.id)}">${entEsc(x.name)} (${entEsc(x.provider)})</option>`).join(''); if(!opts) return toast('请先添加云远程','err'); modal('新建云同步任务', `<label>任务名称</label><input id="cj-name" maxlength="64"><label>云远程</label><select id="cj-remote">${opts}</select><div class="form-row"><div><label>本地目录（/mnt 或 /system-data）</label><input id="cj-local" placeholder="/mnt/tank/docs"></div><div><label>远端路径（相对路径，可留空）</label><input id="cj-remote-path" placeholder="docs"></div></div><div class="form-row"><div><label>方向</label><select id="cj-dir"><option value="push">上传到云端（push）</option><option value="pull">从云端下载（pull）</option></select></div><div><label>计划（5 段 cron，留空手动）</label><input id="cj-schedule" placeholder="0 3 * * *"></div><div><label>镜像删除多余文件</label><select id="cj-delete"><option value="0">不删除（copy）</option><option value="1">删除（sync，谨慎）</option></select></div></div><div class="form-actions"><button class="btn primary" onclick="entCreateCloudJob()">创建任务</button></div>`); } catch(e){ showErr(e); } };
window.entCreateCloudJob = async () => { try { await api('/cloud/jobs',{method:'POST',body:{name:field('cj-name'),remote_id:field('cj-remote'),local_path:field('cj-local'),remote_path:field('cj-remote-path'),direction:field('cj-dir'),schedule:field('cj-schedule'),delete_extra:field('cj-delete')==='1',enabled:true}}); closeModal(); toast('任务已创建','ok'); syncTab(2); } catch(e){ showErr(e); } };
window.entRunCloudJob = async (id,name) => { if(!confirm('立即运行云同步任务 '+name+'？')) return; try { await api('/cloud/jobs/'+id+'/run',{method:'POST'}); toast('任务已加入后台执行','ok'); setTimeout(()=>syncTab(2),1500); } catch(e){ showErr(e); } };
window.entDeleteCloudJob = async (id,name) => { if(!confirm('删除云同步任务 '+name+'？')) return; try { await api('/cloud/jobs/'+id,{method:'DELETE'}); toast('已删除','ok'); syncTab(2); } catch(e){ showErr(e); } };
window.entUploadMobile = async () => { const files = $('#mb-files')?.files; const ds = field('mb-ds'), device = field('mb-device')||'mobile'; if(!ds) return toast('请选择目标数据集','err'); if(!files || !files.length) return toast('请选择图片或视频','err'); let ok=0; for(const f of files){ try { await api(`/client-backup/mobile?dataset_id=${encodeURIComponent(ds)}&device=${encodeURIComponent(device)}&filename=${encodeURIComponent(f.name)}`,{method:'POST',body:f}); ok++; } catch(e){ showErr(e); } } toast(`已上传 ${ok}/${files.length} 个文件`,'ok'); syncTab(3); };
window.entDeleteMobile = async (id,name) => { if(!confirm('删除备份记录与文件 '+name+'？')) return; try { await api('/client-backup/mobile/'+id,{method:'DELETE'}); toast('已删除','ok'); syncTab(3); } catch(e){ showErr(e); } };
window.entShowCreatePcPlan = async () => { try { const t = await api('/backup/targets'); const opts=(t.items||[]).filter(x=>['sftp','s3','webdav','local','usb'].includes(x.kind)).map(x=>`<option value="${entEsc(x.id)}">${entEsc(x.name)} (${entEsc(x.kind)})</option>`).join(''); if(!opts) return toast('请先在“备份与恢复”创建可用备份目标','err'); modal('新建 PC 整机备份计划', `<label>计划名称</label><input id="pp-name" maxlength="64"><label>备份目标</label><select id="pp-target">${opts}</select><label>包含路径（每行一个绝对路径，最多 32 个）</label><textarea id="pp-include" rows="4" placeholder="/home/alice/Documents&#10;C:\\Users\\Alice\\Documents"></textarea><label>排除模式（每行一个，可留空）</label><textarea id="pp-exclude" rows="3" placeholder="node_modules&#10;.cache"></textarea><div class="form-actions"><button class="btn primary" onclick="entCreatePcPlan()">创建计划</button></div>`); } catch(e){ showErr(e); } };
window.entCreatePcPlan = async () => { const include = $('#pp-include').value.split('\n').map(s=>s.trim()).filter(Boolean); const exclude = $('#pp-exclude').value.split('\n').map(s=>s.trim()).filter(Boolean); try { await api('/client-backup/pc/plans',{method:'POST',body:{name:field('pp-name'),target_id:field('pp-target'),include_paths:include,exclude}}); closeModal(); toast('整机备份计划已创建','ok'); syncTab(4); } catch(e){ showErr(e); } };
window.entDeletePcPlan = async (id,name) => { if(!confirm('删除整机备份计划 '+name+'？')) return; try { await api('/client-backup/pc/plans/'+id,{method:'DELETE'}); toast('已删除','ok'); syncTab(4); } catch(e){ showErr(e); } };
window.entPcScript = async (id,name,os) => { try { const host = prompt('客户端主机名（用于 restic --host，字母数字/._-）', '') || ''; const r = await api(`/client-backup/pc/plans/${id}/script/${os}${host?'?hostname='+encodeURIComponent(host):''}`); window._PC_SCRIPT = r; modal(`整机备份脚本 · ${name} · ${os}`, `<p class="sub" style="color:var(--red)">${entEsc(r.warning||'脚本包含备份仓库凭据')}</p><pre class="log" style="max-height:50vh;overflow:auto">${entEsc(r.script)}</pre><div class="form-actions"><button class="btn primary" onclick="navigator.clipboard?.writeText(window._PC_SCRIPT.script);toast('脚本已复制','ok')">复制脚本</button><button class="btn" onclick="entDownloadPcScript()">下载 ${entEsc(r.filename)}</button></div>`); } catch(e){ showErr(e); } };
window.entDownloadPcScript = () => { const r = window._PC_SCRIPT; if(!r) return; const blob = new Blob([r.script], {type:'text/plain'}); const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = r.filename || 'linas-pc-backup.sh'; document.body.appendChild(a); a.click(); a.remove(); setTimeout(()=>URL.revokeObjectURL(a.href),1000); };
window.entShowCreateSso = () => modal('添加 OIDC 身份提供方', `<label>显示名称</label><input id="sso-name" maxlength="64" placeholder="企业 SSO"><label>Issuer（公网 HTTPS，不能是本机或私网）</label><input id="sso-issuer" placeholder="https://id.example.com"><label>Client ID</label><input id="sso-client" maxlength="256"><label>Client Secret</label><input id="sso-secret" type="password" autocomplete="new-password" maxlength="1024"><label>Scopes</label><input id="sso-scopes" value="openid profile email"><label>允许的邮箱域（逗号分隔，留空不限制）</label><input id="sso-domains" placeholder="example.com"><div class="form-row"><div><label>启用</label><select id="sso-enabled"><option value="1">启用</option><option value="0">停用</option></select></div><div><label>首次登录自动建户</label><select id="sso-auto"><option value="1">允许（普通用户）</option><option value="0">禁止</option></select></div></div><div class="form-actions"><button class="btn primary" onclick="entCreateSso()">保存</button></div>`);
window.entCreateSso = async () => { try { await api('/sso/providers',{method:'POST',body:{name:field('sso-name'),issuer:field('sso-issuer'),client_id:field('sso-client'),client_secret:$('#sso-secret').value,scopes:field('sso-scopes'),allowed_domains:field('sso-domains'),enabled:field('sso-enabled')==='1',auto_provision:field('sso-auto')==='1'}}); closeModal(); toast('身份提供方已添加','ok'); syncTab(5); } catch(e){ showErr(e); } };
window.entTestSso = async (id,name) => { toast('正在测试 '+name+' 的 OIDC 发现文档…'); try { const r = await api('/sso/providers/'+id+'/test',{method:'POST'}); modal('OIDC 发现测试', `<div class="kv"><div class="k">结果</div><div>${tag('发现文档可用','ok')}</div><div class="k">Issuer</div><div class="code">${entEsc(r.issuer||'')}</div><div class="k">授权端点</div><div class="code">${entEsc(r.authorization_endpoint||'')}</div><div class="k">Token 端点</div><div class="code">${entEsc(r.token_endpoint||'')}</div><div class="k">JWKS</div><div class="code">${entEsc(r.jwks_uri||'')}</div></div>`); } catch(e){ showErr(e); } };
window.entToggleSso = async x => { try { await api('/sso/providers/'+x.id,{method:'PUT',body:{enabled:!x.enabled}}); toast('已更新','ok'); syncTab(5); } catch(e){ showErr(e); } };
window.entDeleteSso = async (id,name) => { if(!confirm('删除身份提供方 '+name+'？已绑定该提供方的用户将无法通过 SSO 登录。')) return; try { await api('/sso/providers/'+id,{method:'DELETE'}); toast('已删除','ok'); syncTab(5); } catch(e){ showErr(e); } };

// ---------- Kubernetes ----------
VIEWS.k8s = async () => { setView(header('Kubernetes','<button class="btn sm primary" id="k8s-deploy-btn" onclick="entShowCreateDeployment()">新建 Deployment</button><button class="btn sm" onclick="loadK8s()">刷新</button>')+'<div id="k8s-page"><div class="empty">加载中…</div></div>', loadK8s); };
window.loadK8s = async () => { const el = $('#k8s-page'); if(!el) return; el.innerHTML='<div class="empty">加载中…</div>'; try { const r = await api('/k8s/status'); const deploy=$('#k8s-deploy-btn'); if(!r.available) { if(deploy) deploy.disabled=true; let pkg=null, repoErr=''; try{ const pk=await api('/system/packages'); pkg=(pk.items||[]).find(x=>x.id==='k3s'); if(pk.repo && pk.repo.ready===false) repoErr=pk.repo.error||''; }catch(e){ repoErr=e.message; }
    if(pkg && pkg.installed) { el.innerHTML = `<div class="card pkg-setup-card"><div class="pkg-setup-icon">${componentIcon('i-layers')}</div><div class="pkg-setup-copy"><span class="eyebrow">组件已安装 · 服务未运行</span><h3>K3s 服务尚未启动</h3><p class="sub">K3s ${esc(pkg.installed_version||pkg.version)} 已安装，当前服务状态为 ${esc(r.service||'inactive')}。首次启动需要初始化集群，通常需要数十秒。</p><div class="row-actions" style="margin-top:16px"><button class="btn primary" onclick="entK8sService('start')">启动 K3s</button><button class="btn" onclick="entK8sService('restart')">重启服务</button><button class="btn" onclick="loadK8s()">重新检测</button></div></div></div>`; return; }
    if(pkg && pkg.archive_present) { el.innerHTML = `<div class="card pkg-setup-card"><div class="pkg-setup-icon">${componentIcon('i-layers')}</div><div class="pkg-setup-copy"><span class="eyebrow">首次使用</span><h3>安装 K3s 轻量 Kubernetes</h3><p class="sub">精简系统默认未预装 K3s。安装包已通过签名校验，将写入数据池并注册、启动 k3s 服务。</p><ul class="pkg-setup-points"><li>组件版本 ${esc(pkg.version)}，归档 ${fmtBytes(pkg.size_bytes||0)}</li><li>启动后自动初始化单节点集群并部署 kubectl 客户端</li><li>需要主机具备 cgroup 与 overlay 支持，仅所有者可安装</li></ul><div class="row-actions" style="margin-top:16px"><button class="btn primary" onclick="showInstallComponent('k3s','K3s 轻量 Kubernetes','loadK8s')">安装 K3s</button><button class="btn" onclick="loadK8s()">重新检测</button></div></div></div>`; return; }
    el.innerHTML = `<div class="card pkg-setup-card"><div class="pkg-setup-icon">${componentIcon('i-layers')}</div><div class="pkg-setup-copy"><span class="eyebrow">组件仓库</span><h3>暂未发现 K3s 安装包</h3><p class="sub">${repoErr?esc(repoErr):'当前签名组件仓库中没有 K3s 归档。刷新仓库或检查组件仓库配置后再试。'}</p><div class="row-actions" style="margin-top:16px"><button class="btn primary" onclick="refreshPackages().then(()=>loadK8s())">刷新组件仓库</button><button class="btn" onclick="loadK8s()">重新检测</button></div></div></div>`; return; }
    if(deploy) deploy.disabled=false; const nodes=r.nodes||[], deps=r.deployments||[], pods=r.pods||[]; const nodeRows = nodes.map(n=>`<div class="card"><div class="toolbar" style="justify-content:space-between"><b>${entEsc(n.name)}</b>${n.ready?tag('Ready','ok'):tag('NotReady','err')}</div><div class="sub">${entEsc(n.version||'')} · ${entEsc(n.os||'')} · CPU ${entEsc(n.cpu||'-')} · 内存 ${entEsc(n.memory||'-')}</div></div>`).join('')||'<div class="empty">暂无节点</div>'; el.innerHTML = `<div class="grid g3"><div class="card stat"><div class="label">k3s 服务</div><div class="value">${stateTag(r.service)}</div></div><div class="card stat"><div class="label">Namespace</div><div class="value">${(r.namespaces||[]).length}</div></div><div class="card stat"><div class="label">Deployment / Pod</div><div class="value">${deps.length} / ${pods.length}</div></div></div><div class="toolbar" style="margin-top:18px"><button class="btn sm" onclick="entK8sService('start')">启动 k3s</button><button class="btn sm" onclick="entK8sService('restart')">重启 k3s</button><button class="btn sm danger" onclick="entK8sService('stop')">停止 k3s</button></div><div class="card"><h3>节点</h3>${nodeRows}</div><div class="card" style="margin-top:18px"><h3>Deployments</h3>${table(['Namespace','名称','镜像','副本','操作'], deps.map(d=>[entEsc(d.namespace),entEsc(d.name),`<span class="code">${entEsc((d.images||[]).join(', '))}</span>`,`${entEsc(d.ready)}/${entEsc(d.replicas)}`,`<div class="row-actions"><button class="btn sm" onclick="entK8sScale(${js(d.namespace)},${js(d.name)},${d.replicas})">扩缩容</button><button class="btn sm danger" onclick="entK8sDelete(${js(d.namespace)},${js(d.name)})">删除</button></div>`]),'暂无 Deployment')}</div><div class="card" style="margin-top:18px"><h3>Pods</h3>${table(['Namespace','Pod','阶段','节点','重启次数','操作'], pods.map(p=>[entEsc(p.namespace),entEsc(p.name),stateTag(p.phase),entEsc(p.node||'-'),entEsc(p.restarts),`<button class="btn sm" onclick="entK8sLogs(${js(p.namespace)},${js(p.name)})">日志</button>`]),'暂无 Pod')}</div>`; } catch(e){ el.innerHTML=`<div class="card"><div class="empty">${entEsc(e.message)}</div></div>`; } };
window.entK8sService = async action => { if(action==='stop' && !confirm('停止 k3s 将停止全部集群工作负载，继续？')) return; try { await api('/k8s/service',{method:'POST',body:{action}}); toast('k3s 服务操作完成','ok'); loadK8s(); if(action==='start'||action==='restart') setTimeout(()=>loadK8s(),3000); } catch(e){ showErr(e); } };
window.entShowCreateDeployment = () => modal('新建 Deployment', `<div class="form-row"><div><label>Namespace（小写 DNS 标签）</label><input id="kd-ns" value="default" maxlength="63"></div><div><label>名称</label><input id="kd-name" placeholder="web" maxlength="63"></div></div><label>镜像</label><input id="kd-image" placeholder="nginx:1.27"><label>副本数（1–50）</label><input id="kd-replicas" type="number" min="1" max="50" value="1"><div class="form-actions"><button class="btn primary" onclick="entCreateDeployment()">创建</button></div>`);
window.entCreateDeployment = async () => { try { await api('/k8s/deployments',{method:'POST',body:{namespace:field('kd-ns'),name:field('kd-name'),image:field('kd-image'),replicas:Number(field('kd-replicas')||1)}}); closeModal(); toast('Deployment 已创建','ok'); loadK8s(); } catch(e){ showErr(e); } };
window.entK8sScale = (ns,name,cur) => { const v = prompt(`将 ${ns}/${name} 的副本数调整为（0–50）：`, String(cur||1)); if(v===null) return; const replicas = Number(v); if(!Number.isInteger(replicas) || replicas<0 || replicas>50) return toast('副本数允许 0–50','err'); api(`/k8s/deployments/${ns}/${name}/scale`,{method:'POST',body:{replicas}}).then(()=>{toast('已扩缩容','ok');loadK8s();}).catch(showErr); };
window.entK8sDelete = async (ns,name) => { if(!confirm(`删除 Deployment ${ns}/${name}？`)) return; try { await api(`/k8s/deployments/${ns}/${name}`,{method:'DELETE'}); toast('已删除','ok'); loadK8s(); } catch(e){ showErr(e); } };
window.entK8sLogs = async (ns,pod) => { try { const r = await api(`/k8s/logs?namespace=${encodeURIComponent(ns)}&pod=${encodeURIComponent(pod)}`); modal(`Pod 日志 · ${ns}/${pod}`, `<pre class="log" style="max-height:60vh;overflow:auto">${entEsc(r.logs||'暂无日志')}</pre>`); } catch(e){ showErr(e); } };

// ---------- AI & OCR ----------
VIEWS.ai = async () => {
  setView(header('AI 与 OCR','<button class="btn sm" onclick="loadAi()">刷新</button>')+`<div class="tabs" id="ai-tabs"><button class="tab active" onclick="aiTab(0)">OCR 识别</button><button class="tab" onclick="aiTab(1)">本地向量检索</button><button class="tab" onclick="aiTab(2)">本地 AI 助手</button></div><div id="ai-page"><div class="empty">加载中…</div></div>`, ()=>aiTab(0));
};
window.loadAi = () => aiTab(window._aiTab||0);
window.aiTab = async (i) => { window._aiTab = i; if(CURRENT!=='ai'){ go('ai'); return; } const tabsEl=$('#ai-tabs'); if(tabsEl) [...tabsEl.children].forEach((t,j)=>t.classList.toggle('active', j===i)); const el=$('#ai-page'); if(!el) return; el.innerHTML='<div class="empty">加载中…</div>'; try {
  if(i===0){ const r=await api('/ai/ocr'); el.innerHTML=`<div class="toolbar"><button class="btn sm primary" onclick="entShowOcrForm()">识别图片文字</button><input id="ocr-q" placeholder="搜索已识别文字"><button class="btn sm" onclick="entSearchOcr()">搜索</button></div><div id="ocr-search"></div><div class="card"><h3>OCR 结果（${(r.items||[]).length}）</h3>${table(['来源','类型','语言','字数','文本预览','更新时间'],(r.items||[]).map(x=>[`<span class="code">${entEsc(x.source_path)}</span>`,x.source_type==='media'?tag('媒体照片','info'):tag('数据集文件','info'),entEsc(x.language),entEsc(x.chars),`<div class="sub">${entEsc(x.text_preview)}</div>`,fmtDate(x.updated_at)]),'尚未执行 OCR 识别')}</div><p class="sub" style="margin-top:8px">OCR 使用本机 tesseract（chi_sim+eng），原文件保持只读，结果写入本机数据库供全文检索。</p>`; }
  else if(i===1){ const st=await api('/ai/vectors'); el.innerHTML=`<div class="grid g4"><div class="card stat"><div class="label">向量总数</div><div class="value">${entEsc(st.total)}</div><div class="hint">维度 ${entEsc(st.dimension)} · ${entEsc(st.model)}</div></div><div class="card stat"><div class="label">媒体索引</div><div class="value">${entEsc((st.by_type||{}).media||0)}</div></div><div class="card stat"><div class="label">文件 OCR 索引</div><div class="value">${entEsc((st.by_type||{}).file||0)}</div></div><div class="card stat"><div class="label">最近重建</div><div class="value" style="font-size:15px">${st.last_indexed_at?fmtDate(st.last_indexed_at):'未索引'}</div><div class="hint">OCR 结果 ${entEsc(st.ocr_results||0)} 条</div></div></div><div class="toolbar" style="margin-top:14px"><button class="btn sm primary" onclick="entIndexVectors()">重建本地向量索引</button><button class="btn sm danger" onclick="entClearVectors()">清空向量索引</button><input id="vec-q" placeholder="语义搜索：例如 海边日落 / 发票"><button class="btn sm" onclick="entSearchVectors()">检索</button></div><div id="vec-results"></div><p class="sub" style="margin-top:8px">本地向量模型为 ${entEsc(st.model)}（${entEsc(st.dimension)} 维，字符/词哈希与余弦相似度），不联网、不上传数据。</p>`; }
  else { const h=await api('/ai/assistant?limit=100'); el.innerHTML=`<div class="card"><div class="toolbar" style="justify-content:space-between"><h3>本地只读 AI 助手</h3><button class="btn sm" onclick="entClearChat()">清空会话</button></div><div id="ai-chat" style="max-height:52vh;overflow:auto;display:flex;flex-direction:column;gap:10px">${entChatHtml(h.items||[])}</div><div style="margin-top:12px"><label>询问本机存储、告警、备份、3-2-1、用户、共享、媒体、索引或负载状态</label><textarea id="ai-msg" rows="3" placeholder="例如：现在存储容量和告警情况如何？"></textarea><div class="form-actions"><button class="btn primary" id="ai-send" onclick="entAskAi()">发送</button></div></div><p class="sub">助手只读取本机真实数据并支持本地向量检索增强，不会执行修改操作，不调用外部模型。</p></div>`; }
} catch(e){ el.innerHTML=`<div class="card"><div class="empty">${entEsc(e.message)}</div></div>`; } };
function entChatHtml(items){ if(!items.length) return '<div class="empty">还没有对话。可以询问存储容量、告警、备份或 3-2-1 合规情况。</div>'; return items.map(m=>`<div class="card" style="background:${m.role==='user'?'var(--surface-hover)':'var(--surface-solid)'}"><div class="sub">${m.role==='user'?'我':'本地助手'} · ${fmtDate(m.created_at)}</div><div style="white-space:pre-wrap">${entEsc(m.content)}</div></div>`).join(''); }
window.entShowOcrForm = async () => { let dsOpts=''; try { const ds=await api('/files/datasets'); dsOpts=(ds.items||[]).map(d=>`<option value="${entEsc(d.id)}">${entEsc(d.name)}</option>`).join(''); } catch(_){} modal('OCR 识别图片文字', `<label>来源类型</label><select id="ocr-type" onchange="$('#ocr-media').classList.toggle('hidden',this.value!=='media');$('#ocr-file').classList.toggle('hidden',this.value!=='file')"><option value="media">媒体库照片</option><option value="file">数据集图片文件</option></select><div id="ocr-media"><label>媒体照片</label><input id="ocr-media-id" placeholder="媒体照片 ID（可在相册或影视详情中复制）"></div><div id="ocr-file" class="hidden"><label>数据集</label><select id="ocr-ds">${dsOpts}</select><label>文件相对路径（JPG/PNG/WEBP/BMP/TIFF，≤64MB）</label><input id="ocr-path" placeholder="photos/invoice.jpg"></div><label>语言</label><select id="ocr-lang"><option value="chi_sim+eng">简体中文 + 英文</option><option value="eng">英文</option><option value="chi_sim">简体中文</option></select><div class="form-actions"><button class="btn primary" onclick="entRunOcr()">开始识别</button></div>`); };
window.entRunOcr = async () => { const source_type=field('ocr-type'); const btn=$('#modal .btn.primary'); if(btn){btn.disabled=true;btn.textContent='识别中…';} try { const body=source_type==='media'?{source_type,source_id:field('ocr-media-id'),language:field('ocr-lang')}:{source_type,dataset_id:field('ocr-ds'),path:field('ocr-path'),language:field('ocr-lang')}; const r=await api('/ai/ocr',{method:'POST',body}); modal('OCR 识别结果', `<div class="sub">${entEsc(r.source_path)} · ${entEsc(r.chars)} 字</div><pre class="log" style="max-height:50vh;overflow:auto">${entEsc(r.text||'（未识别到文字）')}</pre><div class="form-actions"><button class="btn primary" onclick="closeModal();aiTab(0)">完成</button></div>`); } catch(e){ if(btn){btn.disabled=false;btn.textContent='开始识别';} showErr(e); } };
window.entSearchOcr = async () => { const q=field('ocr-q'); if(!q) return; try { const r=await api('/ai/ocr/search?q='+encodeURIComponent(q)); $('#ocr-search').innerHTML=`<div class="card" style="margin-bottom:12px"><h3>搜索结果：${entEsc(q)}（${entEsc(r.count)}）</h3>${(r.items||[]).map(x=>`<div style="margin-bottom:10px"><b>${entEsc(x.source_path)}</b><div class="sub" style="white-space:pre-wrap">${entEsc(x.snippet)}</div></div>`).join('')||'<div class="sub">没有匹配的 OCR 文本</div>'}</div>`; } catch(e){ showErr(e); } };
window.entIndexVectors = async () => { toast('正在读取媒体信息与 OCR 结果并重建向量索引…'); try { const r=await api('/ai/vectors/index',{method:'POST'}); toast(`索引完成：${r.indexed} 条（模型 ${r.model||''}）`,'ok'); aiTab(1); } catch(e){ showErr(e); } };
window.entClearVectors = async () => { if(!confirm('清空本地向量索引？不会删除原始文件和 OCR 结果。')) return; try { await api('/ai/vectors/clear',{method:'POST'}); toast('索引已清空','ok'); aiTab(1); } catch(e){ showErr(e); } };
window.entSearchVectors = async () => { const q=field('vec-q'); if(!q) return toast('请输入检索内容','err'); try { const r=await api('/ai/vectors/search?q='+encodeURIComponent(q)); $('#vec-results').innerHTML=`<div class="card"><h3>检索结果：${entEsc(q)}（${entEsc(r.count)}）</h3>${(r.items||[]).map(h=>`<div style="margin-bottom:10px"><b>${entEsc(h.title)}</b> ${tag(h.source_type==='media'?'媒体':'文件','info')} ${tag('相似度 '+Number(h.score).toFixed(3),'ok')}<div class="sub">${entEsc(h.snippet)}</div></div>`).join('')||'<div class="sub">没有匹配内容，请先重建索引</div>'}</div>`; } catch(e){ showErr(e); } };
window.entAskAi = async () => { const msg=field('ai-msg'); if(!msg) return toast('请输入问题','err'); const btn=$('#ai-send'); if(btn){btn.disabled=true;btn.textContent='思考中…';} try { const r=await api('/ai/assistant',{method:'POST',body:{message:msg}}); const h=await api('/ai/assistant?limit=100'); $('#ai-chat').innerHTML=entChatHtml(h.items||[]); $('#ai-chat').scrollTop=$('#ai-chat').scrollHeight; $('#ai-msg').value=''; } catch(e){ showErr(e); } finally { if(btn){btn.disabled=false;btn.textContent='发送';} } };
window.entClearChat = async () => { if(!confirm('清空本机会话历史？')) return; try { await api('/ai/assistant/clear',{method:'POST'}); toast('会话已清空','ok'); aiTab(2); } catch(e){ showErr(e); } };

// ---------- Bandwidth shaping ----------
VIEWS.bandwidth = async () => { setView(header('带宽管理','<button class="btn sm" onclick="loadBandwidth()">刷新</button>')+'<div class="card"><h3>接口限速（tc / tbf 出方向 + ingress police 入方向）</h3><p class="sub">单位 kbps，0 表示不限速；支持 64–1000000 kbps。策略保存到本机并在后台任务中自动重新应用。</p><div id="bw-page" style="margin-top:12px">加载中…</div></div>', loadBandwidth); };
window.loadBandwidth = async () => { const el=$('#bw-page'); if(!el) return; try { const r=await api('/network/bandwidth'); el.innerHTML=table(['接口','状态','速率','已应用策略','出方向 kbps','入方向 kbps','操作'], (r.interfaces||[]).map(x=>{ const safe=String(x.name).replace(/[^a-zA-Z0-9_.-]/g,''); return [`<b>${entEsc(x.name)}</b><div class="sub code">${entEsc(x.address||'')}</div>`,stateTag(x.operstate==='up'?'up':'unknown'),x.speed_mbps?`${entEsc(x.speed_mbps)} Mbps`:'-',x.applied?tag('已限速','ok'):tag('未限速','info'),`<input id="bw-eg-${safe}" type="number" min="0" max="1000000" value="${entEsc(x.egress_kbps)}" style="max-width:120px">`,`<input id="bw-ig-${safe}" type="number" min="0" max="1000000" value="${entEsc(x.ingress_kbps)}" style="max-width:120px">`,`<div class="row-actions"><button class="btn sm primary" onclick="saveBandwidth(${js(x.name)})">应用</button><button class="btn sm" onclick="resetBandwidth(${js(x.name)})">清除</button></div>`]; }), '未发现可管理的网络接口'); } catch(e){ el.innerHTML=`<div class="empty">${entEsc(e.message)}</div>`; } };
window.saveBandwidth = async iface => { const safe=String(iface).replace(/[^a-zA-Z0-9_.-]/g,''); const eg=Number($('#bw-eg-'+safe)?.value||0), ig=Number($('#bw-ig-'+safe)?.value||0); try { await api('/network/bandwidth/'+encodeURIComponent(iface),{method:'PUT',body:{egress_kbps:eg,ingress_kbps:ig}}); toast(`${iface} 限速已应用`,'ok'); loadBandwidth(); } catch(e){ showErr(e); } };
window.resetBandwidth = async iface => { try { await api('/network/bandwidth/'+encodeURIComponent(iface),{method:'DELETE'}); toast('已清除限速','ok'); loadBandwidth(); } catch(e){ showErr(e); } };

// ---------- Remote access / relay ----------
VIEWS.remote = async () => { setView(header('远程访问','<button class="btn sm" onclick="loadRemoteAccess()">刷新</button>')+'<div id="remote-page"><div class="empty">加载中…</div></div>', loadRemoteAccess); };
window.loadRemoteAccess = async () => { const el=$('#remote-page'); if(!el) return; try { const r=await api('/remote-access'); const c=r.config||{}; el.innerHTML=`<div class="grid g3"><div class="card stat"><div class="label">直连（UPnP + DDNS）</div><div class="value" style="font-size:16px">${r.direct?.upnp?tag('端口转发已配置','ok'):tag('未配置端口转发','warn')} ${r.direct?.ddns?tag('DDNS 已配置','ok'):tag('未配置 DDNS','warn')}</div><div class="hint">${entEsc(r.port_forwards)} 条端口转发 · ${entEsc(r.ddns_records)} 条 DDNS 记录</div></div><div class="card stat"><div class="label">SSH 反向中继</div><div class="value">${stateTag(r.service)}</div><div class="hint">linas-remote-relay.service</div></div><div class="card stat"><div class="label">中继目标</div><div class="value" style="font-size:15px">${c.enabled?entEsc(c.relay_host+':'+c.relay_remote_port):'未启用'}</div><div class="hint">${c.enabled?`转发到本机 127.0.0.1:${entEsc(c.local_port)}`:'启用后通过公网中继服务器访问'}</div></div></div><div class="card" style="margin-top:14px"><h3>内网穿透 / P2P 中继配置</h3><p class="sub">优先使用 UPnP 端口映射 + DDNS 直连；当 NAT 无法打洞或运营商封锁入站时，通过用户自有公网服务器建立 SSH 反向隧道（中继）。</p><div class="form-row"><div><label>启用 SSH 反向中继</label><select id="ra-en"><option value="0" ${!c.enabled?'selected':''}>停用</option><option value="1" ${c.enabled?'selected':''}>启用</option></select></div><div><label>中继服务器（公网域名/IP）</label><input id="ra-host" value="${entEsc(c.relay_host||'')}" placeholder="relay.example.com"></div><div><label>SSH 账户</label><input id="ra-user" value="${entEsc(c.relay_user||'')}" placeholder="linas"></div><div><label>SSH 端口</label><input id="ra-port" type="number" min="1" max="65535" value="${entEsc(c.relay_port||22)}"></div><div><label>中继远端端口</label><input id="ra-rport" type="number" min="1" max="65535" value="${entEsc(c.relay_remote_port||18443)}"></div><div><label>本机管理端口</label><input id="ra-lport" type="number" min="1" max="65535" value="${entEsc(c.local_port||8666)}"></div></div><div class="form-actions"><button class="btn primary" onclick="saveRemoteAccess()">保存并应用</button></div></div><div class="card" style="margin-top:14px"><h3>中继公钥</h3><p class="sub">将公钥加入中继服务器 <span class="code">~/.ssh/authorized_keys</span>，并确保中继端口允许 TCP 转发。</p><pre class="log">${entEsc(r.public_key||'尚未生成密钥，保存启用配置后自动生成')}</pre></div>`; } catch(e){ el.innerHTML=`<div class="card"><div class="empty">${entEsc(e.message)}</div></div>`; } };
window.saveRemoteAccess = async () => { try { await api('/remote-access',{method:'PUT',body:{enabled:field('ra-en')==='1',relay_host:field('ra-host'),relay_user:field('ra-user'),relay_port:Number(field('ra-port')||22),relay_remote_port:Number(field('ra-rport')||0),local_port:Number(field('ra-lport')||0),enable_relay:field('ra-en')==='1'}}); toast('远程访问配置已保存','ok'); loadRemoteAccess(); } catch(e){ showErr(e); } };

// ---------- App sandbox ----------
window.showAppSandbox = a => { modal('应用权限沙箱 · '+a.name, `<p class="sub">修改后将移除旧容器并按新安全策略重建（保持原先启用/停止状态）。</p><div class="form-row"><div><label>启用沙箱限制</label><select id="sb-en"><option value="1" ${a.sandbox_enabled?'selected':''}>启用</option><option value="0" ${!a.sandbox_enabled?'selected':''}>关闭</option></select></div><div><label>根文件系统</label><select id="sb-ro"><option value="0" ${!a.read_only?'selected':''}>可写容器层</option><option value="1" ${a.read_only?'selected':''}>只读（--read-only）</option></select></div><div><label>进程数上限</label><input id="sb-pids" type="number" min="16" max="65536" value="${entEsc(a.pids_limit||256)}"></div><div><label>内存 MiB（0 不限）</label><input id="sb-mem" type="number" min="0" max="262144" value="${entEsc(a.memory_mb||0)}"></div><div><label>CPU 核（0 不限）</label><input id="sb-cpu" type="number" min="0" max="64" step="0.1" value="${entEsc(a.cpu_limit||'')}"></div></div><p class="sub">启用后附加：--cap-drop ALL、--security-opt no-new-privileges:true、/tmp tmpfs（noexec,nosuid,size=64m）、--pids-limit，可选内存/CPU 配额与只读根文件系统。</p><div class="form-actions"><button class="btn primary" onclick="saveAppSandbox(${js(a.id)})">保存并重建容器</button></div>`); };
window.saveAppSandbox = async id => { try { await api('/apps/'+id+'/sandbox',{method:'PUT',body:{sandbox_enabled:field('sb-en')==='1',read_only:field('sb-ro')==='1',pids_limit:Number(field('sb-pids')||256),memory_mb:Number(field('sb-mem')||0),cpu_limit:field('sb-cpu')||''}}); closeModal(); toast('沙箱策略已应用，容器已重建','ok'); loadApps(); } catch(e){ showErr(e); } };

// ---------- VM whole-machine backup ----------
window.showVmBackups = async (id,name) => { try { const [r, targets] = await Promise.all([api(`/vms/${id}/backups`), api('/backup/targets')]); const opts=(targets.items||[]).map(t=>`<option value="${entEsc(t.id)}">${entEsc(t.name)} (${entEsc(t.kind)})</option>`).join(''); modal('虚拟机整机备份 · '+name, `<div class="toolbar"><select id="vb-target">${opts||'<option value="">请先创建备份目标</option>'}</select><button class="btn sm primary" onclick="entCreateVmBackup(${js(id)},${js(name)})">创建整机备份（需关机）</button></div>${table(['时间','目标','快照 ID','大小','状态','操作'],(r.items||[]).map(b=>{ const canRestore=b.status==='success'; return [fmtDate(b.created_at),`${entEsc(b.target_name||b.target_id)}`,b.snapshot_id?`<span class="code">${entEsc(b.snapshot_id.slice(0,16))}</span>`:'-',fmtBytes(b.size_bytes||0),`${stateTag(b.status)}${b.message?`<div class="sub">${entEsc(b.message)}</div>`:''}`,`<div class="row-actions">${canRestore?`<button class="btn sm" onclick="entRestoreVmBackup(${js(id)},${js(b.id)},${js(name)})">恢复</button>`:''}<button class="btn sm danger" onclick="entDeleteVmBackup(${js(id)},${js(b.id)})">删除</button></div>`]; }),'尚无整机备份')}<p class="sub" style="margin-top:8px">整机备份将虚拟机磁盘（qcow2）与 libvirt 域 XML 通过 restic 加密备份到所选目标；创建与恢复均要求虚拟机处于关机状态。</p>`); } catch(e){ showErr(e); } };
window.entCreateVmBackup = async (id,name) => { const target=field('vb-target'); if(!target) return toast('请选择备份目标','err'); const confirmText=prompt(`整机备份确认：请输入虚拟机名称 ${name}`,'')||''; if(confirmText!==name) return toast('确认文本不匹配','err'); try { await api(`/vms/${id}/backups`,{method:'POST',body:{target_id:target,confirm:confirmText}}); toast('整机备份任务已启动','ok'); showVmBackups(id,name); } catch(e){ showErr(e); } };
window.entRestoreVmBackup = async (vmId,backupId,name) => { if(!confirm(`将备份恢复到虚拟机 ${name}？当前磁盘将被覆盖，且虚拟机必须已关机。`)) return; const confirmText=prompt(`恢复确认：请输入虚拟机名称 ${name}`,'')||''; if(confirmText!==name) return toast('确认文本不匹配','err'); try { await api(`/vms/${vmId}/backups/${backupId}/restore`,{method:'POST',body:{confirm:confirmText}}); toast('恢复任务已启动','ok'); setTimeout(()=>showVmBackups(vmId,name),1500); } catch(e){ showErr(e); } };
window.entDeleteVmBackup = async (vmId,backupId) => { if(!confirm('删除该整机备份记录？（restic 仓库中的快照不会被删除）')) return; try { await api(`/vms/${vmId}/backups/${backupId}`,{method:'DELETE'}); toast('记录已删除','ok'); showVmBackups(vmId,''); } catch(e){ showErr(e); } };
// ---------- 个人账户中心（F-80..F-83） ----------
const ACC_TABS = [['profile','资料与偏好'],['security','安全与通行密钥'],['sessions','会话与令牌'],['usage','用量与共享'],['activity','活动记录']];
let ACC_CUR = 'profile';
function b64uToBuf(v){
  const s=String(v||'').replace(/-/g,'+').replace(/_/g,'/');
  const pad='='.repeat((4-s.length%4)%4); const bin=atob(s+pad);
  return Uint8Array.from(bin,c=>c.charCodeAt(0)).buffer;
}
function bufToB64u(buf){
  let bin=''; const u=new Uint8Array(buf); for(let i=0;i<u.length;i++) bin+=String.fromCharCode(u[i]);
  return btoa(bin).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
function pkCreateOptions(opts){
  const pub={...opts};
  pub.challenge=b64uToBuf(pub.challenge);
  pub.user={...pub.user,id:b64uToBuf(pub.user.id)};
  if(Array.isArray(pub.excludeCredentials)) pub.excludeCredentials=pub.excludeCredentials.map(c=>({...c,id:b64uToBuf(c.id)}));
  return pub;
}
function pkGetOptions(opts){
  const pub={...opts};
  pub.challenge=b64uToBuf(pub.challenge);
  if(Array.isArray(pub.allowCredentials)) pub.allowCredentials=pub.allowCredentials.map(c=>({...c,id:b64uToBuf(c.id)}));
  return pub;
}
function pkCredentialJson(cred, kind){
  const r=cred.response, out={id:cred.id, rawId:bufToB64u(cred.rawId), type:cred.type, response:{clientDataJSON:bufToB64u(r.clientDataJSON)}, clientExtensionResults:cred.getClientExtensionResults?cred.getClientExtensionResults():{}};
  if(kind==='create'){ out.response.attestationObject=bufToB64u(r.attestationObject); if(r.getTransports) out.response.transports=r.getTransports(); }
  else { out.response.authenticatorData=bufToB64u(r.authenticatorData); out.response.signature=bufToB64u(r.signature); if(r.userHandle) out.response.userHandle=bufToB64u(r.userHandle); }
  return out;
}
window.doPasskeyLogin = async () => {
  if(!(window.PublicKeyCredential && navigator.credentials)) return toast('当前浏览器不支持通行密钥或不在安全上下文中','err');
  try {
    const st=await api('/auth/mfa/passkey/start',{method:'POST'});
    const cred=await navigator.credentials.get({publicKey:pkGetOptions(st.options)});
    await api('/auth/mfa/passkey/finish',{method:'POST',body:{challenge_id:st.challenge_id,credential:pkCredentialJson(cred,'get')}});
    toast('通行密钥验证成功','ok'); await enterApp();
  } catch(e){ if(e && e.name==='NotAllowedError') toast('通行密钥验证已取消或超时','err'); else showErr(e); }
};
function accApplyTheme(theme){
  const resolved=theme==='system'?(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light'):theme;
  document.documentElement.dataset.theme=resolved;
  try{ localStorage.setItem('linas.theme',resolved); }catch(_){}
  document.documentElement.style.scrollBehavior=theme?'auto':'';
}
window.accApplyPrefs = p => {
  if(!p) return;
  if(p.theme) accApplyTheme(p.theme);
  let st=document.getElementById('linas-reduce-motion'); if(!st){ st=document.createElement('style'); st.id='linas-reduce-motion'; document.head.appendChild(st); }
  st.textContent=p.reduce_motion?'*,*::before,*::after{animation-duration:.01ms!important;transition-duration:.01ms!important;scroll-behavior:auto!important}':'';
};
window.initAccountPreferences = async () => {
  try{ const p=await api('/account/profile',{noAuthRedirect:true}); window._ACC_PROFILE=p; accApplyPrefs(p.preferences); }catch(_){}
};
VIEWS.account = async () => {
  const h=(location.hash||'').split('/')[2];
  if(ACC_TABS.some(t=>t[0]===h)) ACC_CUR=h;
  setView(header('个人账户', `<button class="btn sm" onclick="accountRefresh()">刷新</button>`)
    + `<div class="acc-hero" id="acc-hero"></div><div class="tabs" id="acc-tabs">${ACC_TABS.map(([k,l])=>`<button class="tab ${k===ACC_CUR?'active':''}" data-acc="${k}" onclick="accTab('${k}')">${l}</button>`).join('')}</div><div id="acc-page"></div>`, ()=>accTab(ACC_CUR));
};
window.accountRefresh = ()=>accTab(ACC_CUR);
window.accTab = async (k) => {
  ACC_CUR=k; if(location.hash.split('/')[2]!==k) history.replaceState(null,'','#/account/'+k);
  $$('#acc-tabs .tab').forEach(b=>b.classList.toggle('active', b.dataset.acc===k));
  const el=$('#acc-page'); if(!el) return; el.innerHTML='<div class="empty">加载中…</div>';
  try{
    if(k==='profile') await accLoadProfile();
    else if(k==='security') await accLoadSecurity();
    else if(k==='sessions') await accLoadSessions();
    else if(k==='usage') await accLoadUsage();
    else await accLoadActivity();
  }catch(e){ el.innerHTML=`<div class="card"><div class="empty">${esc(e.message)}</div></div>`; }
};
function accHero(p){
  const el=$('#acc-hero'); if(!el||!p) return;
  const u=p.user||{}, role=p.effective_role?.label||u.role?.label||u.role||'';
  const av=p.avatar_url?`<img src="${esc(p.avatar_url)}" alt="头像">`:`<span>${esc((u.display_name||u.username||'?').slice(0,1).toUpperCase())}</span>`;
  el.innerHTML=`<div class="acc-avatar">${av}</div><div class="acc-hero-main"><b>${esc(u.display_name||u.username||'')}</b><span>${esc(u.username||'')} · ${esc(role)}</span><small>${esc(u.auth_source==='directory'?'目录账户':'本地账户')} · UID ${esc(u.uid)} · 创建于 ${fmtDate(u.created_at)}</small></div>`;
}
async function accLoadProfile(){
  const r=await api('/account/profile'); window._ACC_PROFILE=r; accHero(r); const u=r.user||{}, prefs=r.preferences||{};
  const groups=(r.groups||[]).map(g=>`<span class="acc-pill">${esc(g.name)}${g.kind==='builtin'?' · 内置':' · 自定义'}${g.role_binding_role?` · ${esc(g.role_binding_role)}`:''}</span>`).join('')||'<span class="acc-pill">用户</span>';
  const tzs=['UTC','Asia/Shanghai','Asia/Tokyo','Asia/Singapore','America/New_York','America/Los_Angeles','Europe/London','Europe/Berlin','Australia/Sydney'];
  $('#acc-page').innerHTML=`<div class="acc-grid">
    <section class="card"><h3>个人资料</h3>
      <div class="acc-avatar-row"><div class="acc-avatar lg">${r.avatar_url?`<img src="${esc(r.avatar_url)}" alt="当前头像">`:`<span>${esc((u.display_name||u.username||'?').slice(0,1).toUpperCase())}</span>`}</div>
      <div><div class="row-actions"><label class="btn sm" for="acc-avatar-file">上传头像</label><input id="acc-avatar-file" type="file" accept="image/png,image/jpeg,image/webp" class="visually-hidden" onchange="accUploadAvatar(this.files[0])">${r.avatar_url?`<button class="btn sm" onclick="accDeleteAvatar()">恢复默认头像</button>`:''}</div><p class="sub">PNG / JPEG / WebP，最大 2 MiB，保存为 256×256 WebP。</p></div></div>
      <label for="acc-display">显示名称</label><input id="acc-display" maxlength="64" value="${esc(u.display_name||'')}">
      <div class="form-actions"><button class="btn primary" onclick="accSaveProfile()">保存资料</button></div>
      <div class="acc-kv"><div><span>用户名</span><b>${esc(u.username||'')}</b></div><div><span>系统角色</span><b>${esc(r.effective_role?.label||u.role?.label||u.role||'')}</b></div><div><span>账户状态</span><b>${u.status==='active'?'正常':esc(u.status||'')}</b></div><div><span>最近登录</span><b>${u.last_login_at?fmtDate(u.last_login_at):'—'}</b></div></div>
      <h3 style="margin-top:18px">所属组</h3><div class="acc-pills">${groups}</div>
      <p class="sub">角色来源：${r.role_sources?.group_bindings?.length?`组映射 ${r.role_sources.group_bindings.map(b=>esc(b.group_name)+'→'+esc(b.role)).join('、')}`:'直接授予'}</p>
    </section>
    <section class="card"><h3>偏好设置</h3>
      <div class="form-row"><div><label for="acc-locale">语言</label><select id="acc-locale"><option value="zh-CN" ${prefs.locale==='zh-CN'?'selected':''}>简体中文（zh-CN）</option><option value="en-US" ${prefs.locale==='en-US'?'selected':''}>English (en-US)</option></select></div>
      <div><label for="acc-tz">时区（IANA）</label><input id="acc-tz" list="acc-tz-list" value="${esc(prefs.timezone||'')}" placeholder="跟随系统"><datalist id="acc-tz-list">${tzs.map(t=>`<option value="${t}">`).join('')}</datalist></div></div>
      <div class="form-row"><div><label for="acc-theme">主题</label><select id="acc-theme"><option value="light" ${prefs.theme==='light'?'selected':''}>浅色</option><option value="dark" ${prefs.theme==='dark'?'selected':''}>深色</option><option value="system" ${prefs.theme==='system'?'selected':''}>跟随系统</option></select></div>
      <div><label for="acc-pagesize">每页列表数量</label><select id="acc-pagesize"><option value="20" ${Number(prefs.page_size)===20?'selected':''}>20</option><option value="50" ${Number(prefs.page_size)===50?'selected':''}>50</option><option value="100" ${Number(prefs.page_size)===100?'selected':''}>100</option></select></div></div>
      <label class="acc-check"><input id="acc-reduce" type="checkbox" ${prefs.reduce_motion?'checked':''}><span>减少动效（遵守系统的减弱动态效果偏好）</span></label>
      <p class="sub">语言与时区仅影响你的展示与个人任务时间，不修改设备系统设置。</p>
      <div class="form-actions"><button class="btn" onclick="accSavePrefs()">保存偏好</button></div>
    </section></div>`;
}
window.accSaveProfile=async()=>{
  const p=window._ACC_PROFILE; if(!p) return;
  try{ const r=await api('/account/profile',{method:'PATCH',headers:{'If-Match':String(p.version)},body:{display_name:field('acc-display')}}); window._ACC_PROFILE=r; if(ME?.user) ME.user.display_name=r.user.display_name; toast('显示名称已保存','ok'); accLoadProfile(); }catch(e){ if(e.status===409){ toast('资料已被修改，已刷新','err'); accTab('profile'); } else showErr(e); }
};
window.accSavePrefs=async()=>{
  const tz=field('acc-tz')||null;
  const body={locale:field('acc-locale'),timezone:tz,theme:field('acc-theme'),reduce_motion:checked('acc-reduce'),page_size:Number(field('acc-pagesize'))};
  try{ const r=await api('/account/preferences',{method:'PUT',body}); accApplyPrefs(r.preferences); if(window._ACC_PROFILE) window._ACC_PROFILE.preferences=r.preferences; toast('偏好已保存','ok'); accTab('profile'); }catch(e){showErr(e)}
};
window.accUploadAvatar=async file=>{
  if(!file) return;
  if(file.size>2*1024*1024) return toast('头像不能超过 2 MiB','err');
  if(!['image/png','image/jpeg','image/webp'].includes(file.type)) return toast('仅支持 PNG、JPEG、WebP','err');
  try{ const res=await api('/account/avatar',{method:'PUT',body:file,headers:{'Content-Type':file.type},raw:true}); if(!res.ok){ let d=null; try{d=await res.json()}catch(_){} throw new Error(errText(d||{title:'上传失败'})); } toast('头像已更新','ok'); accTab('profile'); }catch(e){showErr(e)}
};
window.accDeleteAvatar=async()=>{ if(!confirm('恢复为默认字母头像？')) return; try{ await api('/account/avatar',{method:'DELETE'}); toast('已恢复默认头像','ok'); accTab('profile'); }catch(e){showErr(e)} };

async function accLoadSecurity(){
  const [p,pk]=await Promise.all([api('/account/profile'),api('/account/passkeys')]); const u=p.user||{}, methods=u.mfa_methods||[];
  const passkeys=(pk.passkeys||[]).map(x=>`<div class="list-item"><div class="name"><b>${esc(x.name)}</b><div class="sub">添加于 ${fmtDate(x.created_at)} · 最近使用 ${x.last_used_at?fmtDate(x.last_used_at):'尚未使用'}</div></div><button class="btn sm danger" onclick="accRemovePasskey(${js(x.id)},${js(x.name)})">移除</button></div>`).join('')||'<div class="empty">尚未添加通行密钥</div>';
  const webAuthn=!!(window.PublicKeyCredential && navigator.credentials);
  $('#acc-page').innerHTML=`<div class="acc-grid">
    <section class="card"><h3>口令</h3><p class="sub">上次修改：${u.password_changed_at?fmtDate(u.password_changed_at):'—'}。${u.auth_source==='directory'?'目录账户请在目录服务器修改口令。':''}</p><div class="form-actions" style="justify-content:flex-start"><button class="btn" onclick="renderChangePassword(false)">修改口令</button></div></section>
    <section class="card"><h3>多因素认证</h3><div class="list-item"><div class="name"><b>动态验证码（TOTP）</b><div class="sub">${methods.includes('totp')?'已开启':'未开启'} · 恢复码剩余 ${p.recovery_codes_remaining??ME.recovery_codes_remaining??'—'} 个</div></div>${methods.includes('totp')?`<button class="btn sm" onclick="accDisableTotp()">关闭 TOTP</button>`:`<button class="btn sm primary" onclick="accEnableTotp()">开启 TOTP</button>`}</div><div class="form-actions" style="justify-content:flex-start"><button class="btn sm" onclick="accRegenRecovery()">重新生成恢复码</button></div><p class="sub">重新生成后旧恢复码立即失效，新码只显示一次并提供下载。</p></section>
    <section class="card acc-span"><h3>通行密钥（Passkeys）</h3><p class="sub">使用设备指纹、面容或安全密钥登录。最多 ${pk.max_passkeys||8} 个。</p><div class="toolbar" style="margin-bottom:10px"><input id="acc-pk-name" maxlength="64" placeholder="密钥名称，例如 我的笔记本"><button class="btn sm primary" onclick="accAddPasskey()" ${webAuthn?'':'disabled'}>添加通行密钥</button></div>${webAuthn?'':'<p class="sub">当前浏览器不支持 WebAuthn，请在 HTTPS 安全上下文的现代浏览器中操作。</p>'}${passkeys}</section></div>`;
}
window.accEnableTotp=async()=>{ try{ const r=await api('/auth/mfa/totp/setup',{method:'POST'}); modal('开启 TOTP',`<p class="sub">使用身份验证器添加以下密钥：</p><div class="code" style="display:block;word-break:break-all;margin:8px 0">${esc(r.secret)}</div><a class="code" style="display:block;word-break:break-all;margin-bottom:10px" href="${esc(r.otpauth_uri)}">${esc(r.otpauth_uri)}</a><label>6 位验证码</label><input id="acc-totp-code" inputmode="numeric" autocomplete="one-time-code"><div class="form-actions"><button class="btn primary" onclick="accEnableTotpDone()">验证并启用</button></div>`); }catch(e){showErr(e)} };
window.accEnableTotpDone=async()=>{ try{ const r=await api('/auth/mfa/totp/enable',{method:'POST',body:{code:field('acc-totp-code')}}); modal('恢复码',`<p class="sub">10 个一次性恢复码，关闭后无法再次查看。</p><pre class="log" id="acc-codes">${esc((r.recovery_codes||[]).join('\n'))}</pre><div class="row-actions"><button class="btn sm" onclick="accDownloadCodes()">下载 TXT</button><button class="btn primary" onclick="closeModal();accTab('security')">我已保存</button></div>`); }catch(e){showErr(e)} };
window.accDownloadCodes=()=>{ const text=$('#acc-codes')?.textContent||''; const a=document.createElement('a'); a.href=URL.createObjectURL(new Blob([text],{type:'text/plain'})); a.download='linas-recovery-codes.txt'; a.click(); setTimeout(()=>URL.revokeObjectURL(a.href),1000); };
window.accDisableTotp=async()=>{ const pw=prompt('请输入当前口令以关闭 TOTP（若只剩唯一 MFA 方式会被策略阻止）'); if(!pw) return; try{ await api('/account/mfa/totp/disable',{method:'POST',body:{current_password:pw}}); toast('TOTP 已关闭','ok'); accTab('security'); }catch(e){showErr(e)} };
window.accRegenRecovery=async()=>{ const pw=prompt('请输入当前口令以重新生成恢复码'); if(!pw) return; if(!confirm('旧恢复码将立即全部失效，继续？')) return; try{ const r=await api('/account/recovery-codes/regenerate',{method:'POST',body:{current_password:pw}}); modal('新的恢复码',`<p class="sub">旧恢复码已失效。新恢复码仅显示一次：</p><pre class="log" id="acc-codes">${esc((r.recovery_codes||[]).join('\n'))}</pre><div class="row-actions"><button class="btn sm" onclick="accDownloadCodes()">下载 TXT</button><button class="btn primary" onclick="closeModal();accTab('security')">我已保存</button></div>`); }catch(e){showErr(e)} };
window.accAddPasskey=async()=>{
  if(!(window.PublicKeyCredential && navigator.credentials)) return toast('当前浏览器不支持通行密钥','err');
  const name=field('acc-pk-name')||('通行密钥 '+new Date().toLocaleDateString()); if(name.length>64) return toast('名称不能超过 64 个字符','err');
  try{ const st=await api('/account/passkeys/registration/start',{method:'POST',body:{name}}); const cred=await navigator.credentials.create({publicKey:pkCreateOptions(st.options)}); await api('/account/passkeys/registration/finish',{method:'POST',body:{challenge_id:st.challenge_id,credential:pkCredentialJson(cred,'create')}}); toast('通行密钥已添加','ok'); accTab('security'); }
  catch(e){ if(e && e.name==='NotAllowedError') toast('注册已取消或超时，请重试','err'); else showErr(e); }
};
window.accRemovePasskey=async(id,name)=>{ const pw=prompt('移除通行密钥“'+name+'”需验证当前口令'); if(!pw) return; try{ await api('/account/passkeys/'+id+'/remove',{method:'POST',body:{current_password:pw}}); toast('已移除通行密钥','ok'); accTab('security'); }catch(e){showErr(e)} };

async function accLoadSessions(){
  const [s,t]=await Promise.all([api('/account/sessions'),api('/security/tokens')]);
  window._ACC_SESS=s.items||[]; window._ACC_TOKENS=t.items||[];
  const sessions=table(['设备 / 客户端','IP','最近活动','创建时间','到期','状态',''],(s.items||[]).map(x=>[`<b>${esc(x.device_name||x.client_type||'未知设备')}</b>${x.current?tag('当前会话','ok'):''}<div class="sub">${esc(x.client_type||'')} · ${esc(x.user_agent||'').slice(0,60)}</div>`,`<span class="code">${esc(String(x.ip||'—').replace(/^((?:[^:]+:){3})[^:]+$/,'$1…'))}</span>`,fmtDate(x.last_seen_at),fmtDate(x.created_at),fmtDate(x.expires_at),stateTag(x.state),x.state==='active'?`<button class="btn sm ${x.current?'danger':''}" onclick="accRevokeSession(${js(x.id)},${x.current})">撤销</button>`:'—']),'暂无会话');
  const tokens=table(['名称','前缀','权限范围','到期','最近使用','状态','操作'],(t.items||[]).map(x=>[esc(x.name),`<span class="code">${esc(x.prefix||x.token_prefix||x.id.slice(0,8))}…</span>`,`<span class="sub">${esc((x.scopes||[]).join(', ')||'—')}</span>`,x.expires_at?fmtDate(x.expires_at):'永不',x.last_used_at?fmtDate(x.last_used_at):'—',x.active?tag('有效','ok'):tag(x.revoked_at?'已撤销':'已过期','warn'),x.active?`<button class="btn sm danger" onclick="revokeToken(${js(x.id)})">撤销</button>`:'—']),'尚未创建 API 令牌');
  $('#acc-page').innerHTML=`<section class="card"><div class="toolbar"><h3>登录设备</h3><button class="btn sm" onclick="accRevokeOtherSessions()">退出其他设备</button></div>${sessions}</section>
    <section class="card" style="margin-top:14px"><div class="toolbar"><h3>API 令牌</h3><span></span></div><div class="toolbar"><input id="acc-tk-name" maxlength="64" placeholder="令牌名称"><select id="acc-tk-exp"><option value="90" selected>90 天</option><option value="30">30 天</option><option value="180">180 天</option><option value="365">365 天</option></select><button class="btn sm primary" onclick="accCreateToken()">创建令牌</button></div><p class="sub">令牌仅创建时显示一次，可用于 /api/v1 与脚本集成；权限范围不会超过你当前账户权限。</p>${tokens}</section>`;
}
window.accRevokeSession=async(id,current)=>{ if(current && !confirm('撤销当前会话将立即退出登录，继续？')) return; try{ await api('/account/sessions/'+id,{method:'DELETE'}); if(current){ toast('当前会话已撤销','ok'); return showLogin(); } toast('会话已撤销','ok'); accTab('sessions'); }catch(e){showErr(e)} };
window.accRevokeOtherSessions=async()=>{ if(!confirm('退出除当前设备外的所有登录会话？')) return; try{ const r=await api('/account/sessions/revoke-others',{method:'POST'}); toast(`已退出 ${r.revoked??r.count??''} 个其他会话`,'ok'); accTab('sessions'); }catch(e){showErr(e)} };
window.accCreateToken=async()=>{ const d=field('acc-tk-exp')||'90'; const body={name:field('acc-tk-name'),expires_at:new Date(Date.now()+Number(d)*86400000).toISOString()}; try{ const r=await api('/security/tokens',{method:'POST',body}); modal('API 令牌已创建',`<p class="sub">令牌仅显示一次，关闭后无法再次查看：</p><pre class="log">${esc(r.token)}</pre><button class="btn primary" onclick="closeModal();accTab('sessions')">我已保存</button>`); }catch(e){showErr(e)} };

async function accLoadUsage(){
  const r=await api('/account/usage');
  const pct=r.quota_bytes>0?Math.min(100,Math.round(r.used_bytes/r.quota_bytes*100)):0;
  const datasets=table(['数据集','来源','已用','上限','可用',''],(r.datasets||[]).map(d=>[`<b>${esc(d.name)}</b><div class="sub code">${esc(d.mount_path)}</div>`,`${d.home?tag('主目录','ok'):''} ${d.shared?tag('共享','info'):''}`,fmtBytes(d.used_bytes),d.quota_bytes?fmtBytes(d.quota_bytes):'不限',d.available?fmtBytes(d.avail_bytes):'—',d.available?'':tag('不可用','warn')]),'暂无可见数据集');
  const shared=table(['资源','方式','权限','来源'],(r.shared_folders||[]).map(s=>[`<b>${esc(s.dataset_name)}</b><div class="sub">${esc(s.name)}${s.subpath?' / '+esc(s.subpath):''}</div>`,esc(String(s.protocol||'').toUpperCase()),esc(s.permission),s.source==='group'?`用户组 ${esc(s.source_name)}`:'直接授予']),'还没有共享文件夹');
  const links=table(['标题','到期','计数',''],(r.links||[]).map(l=>[esc(l.title),l.expires_at?fmtDate(l.expires_at):'永久',`${l.download_count||0}${l.max_downloads?' / '+l.max_downloads:''}`,`<button class="btn sm" onclick="go('shares')">管理</button>`]),'还没有共享链接');
  const reqs=table(['标题','状态','到期','计数',''],(r.file_requests||[]).map(q=>[esc(q.title),stateTag(q.state),fmtDate(q.expires_at),`${q.received_files}/${q.max_files} · ${fmtBytes(q.received_bytes)}`,`<button class="btn sm" onclick="go('shares')">管理</button>`]),'还没有文件请求');
  $('#acc-page').innerHTML=`<div class="grid g3 acc-usage-cards"><div class="card stat"><div class="label">配额使用</div><div class="value">${r.quota_bytes?fmtBytes(r.used_bytes):'不限'}</div><div class="hint">${r.quota_bytes?`总量 ${fmtBytes(r.quota_bytes)} · 已用 ${pct}% · 可用 ${fmtBytes(r.available_bytes)}`:'未设置个人总配额，受各共享文件夹容量限制'}</div></div><div class="card stat"><div class="label">可见共享文件夹</div><div class="value">${r.share_count||0}</div><div class="hint">直接或经用户组授权</div></div><div class="card stat"><div class="label">我的外链与请求</div><div class="value">${(r.links||[]).length} / ${(r.file_requests||[]).length}</div><div class="hint">共享链接 / 文件请求</div></div></div>
    ${r.quota_bytes?`<div class="acc-quota"><i style="width:${pct}%"></i></div>`:''}
    <section class="card" style="margin-top:14px"><h3>配额与数据集</h3>${datasets}</section>
    <section class="card" style="margin-top:14px"><h3>与我共享</h3>${shared}</section>
    <div class="acc-grid" style="margin-top:14px"><section class="card"><h3>我创建的共享链接</h3>${links}</section><section class="card"><h3>我创建的文件请求</h3>${reqs}</section></div>`;
}

async function accLoadActivity(offset=0){
  const from=field('acc-from')||new Date(Date.now()-29*86400000).toISOString().slice(0,10);
  const to=field('acc-to')||new Date().toISOString().slice(0,10);
  const outcome=field('acc-outcome')||'';
  const qs=new URLSearchParams({from:from+'T00:00:00Z',to:to+'T23:59:59Z',outcome,limit:'40',offset:String(offset)});
  const r=await api('/account/activity?'+qs.toString());
  const rows=table(['时间','动作','对象','结果','来源 IP'],(r.items||[]).map(x=>[fmtDate(x.ts),`<span class="code">${esc(x.action)}</span>`,`<span class="sub">${esc(x.resource_type||'')} ${esc(x.resource_id||'')}</span>`,stateTag(x.outcome),`<span class="code">${esc(x.source_ip||'—')}</span>`]),'最近 90 天没有你的操作记录');
  $('#acc-page').innerHTML=`<section class="card"><div class="toolbar acc-activity-filter"><input id="acc-from" type="date" value="${from}" max="${new Date().toISOString().slice(0,10)}"><span class="sub">至</span><input id="acc-to" type="date" value="${to}" max="${new Date().toISOString().slice(0,10)}"><select id="acc-outcome"><option value="">全部结果</option><option value="success" ${outcome==='success'?'selected':''}>成功</option><option value="denied" ${outcome==='denied'?'selected':''}>拒绝</option><option value="failure" ${outcome==='failure'?'selected':''}>失败</option></select><button class="btn sm primary" onclick="accLoadFilteredActivity()">筛选</button><button class="btn sm" onclick="accExportActivity()">导出 CSV</button></div><p class="sub">仅显示你本人的操作审计；日期跨度最长 90 天。</p>${rows}<div class="form-actions">${offset>0?`<button class="btn sm" onclick="accLoadActivity(Math.max(0,${offset-40}))">上一页</button>`:''}${r.next_offset!=null?`<button class="btn sm" onclick="accLoadActivity(${r.next_offset})">下一页</button>`:''}</div></section>`;
}
window.accLoadFilteredActivity=()=>{ const from=field('acc-from'), to=field('acc-to'); if(from&&to&&new Date(to)-new Date(from)>90*86400000) return toast('日期跨度最长 90 天','err'); if(from&&to&&from>to) return toast('开始日期必须早于结束日期','err'); accLoadActivity(0); };
window.accExportActivity=async()=>{
  const from=field('acc-from'), to=field('acc-to'), outcome=field('acc-outcome')||'';
  if(from&&to&&new Date(to)-new Date(from)>90*86400000) return toast('日期跨度最长 90 天','err');
  const qs=new URLSearchParams({from:from+'T00:00:00Z',to:to+'T23:59:59Z',outcome,format:'csv'});
  try{ const res=await fetch('/api/v1/account/activity?'+qs.toString(),{credentials:'same-origin'}); if(!res.ok){ let d=null; try{d=await res.json()}catch(_){} throw new Error(errText(d||{title:'导出失败'})); } const blob=await res.blob(); const a=document.createElement('a'); a.href=URL.createObjectURL(blob); a.download='linas-activity-'+from+'-to-'+to+'.csv'; a.click(); setTimeout(()=>URL.revokeObjectURL(a.href),1500); toast('活动记录已导出','ok'); }catch(e){showErr(e)}
};

// ---------- 备份恢复中心（F-90..F-93） ----------
const BK_TABS = [['overview','总览与覆盖度'],['jobs','备份任务'],['restore','恢复中心'],['verify','校验与演练'],['targets','备份目标']];
let BK_CUR = 'overview';
let _bkTimer = null;
function bkStopPoll(){ if(_bkTimer){ clearTimeout(_bkTimer); _bkTimer=null; } }
function bkSchedulePoll(){ bkStopPoll(); if(CURRENT!=='backup') return; _bkTimer=setTimeout(()=>{ if(CURRENT!=='backup') return; if(BK_CUR==='restore') bkLoadRestore(true); else if(BK_CUR==='verify') bkLoadVerify(true); else if(BK_CUR==='jobs') bkLoadJobs(true); }, 1500); }
const BK_RISK={no_backup:['无备份','err'],local_only:['仅本机','warn'],stale_7d:['超过 7 天','warn'],unverified:['未演练','warn'],backup_failed:['最近失败','err']};
VIEWS.backup = async () => {
  const h=(location.hash||'').split('/')[2]; if(BK_TABS.some(t=>t[0]===h)) BK_CUR=h;
  setView(header('备份与恢复', `<button class="btn sm primary" onclick="showCreateBackupTarget()">新建目标</button><button class="btn sm" onclick="showCreateBackupJob()">新建任务</button><button class="btn sm" onclick="bkTab('${BK_CUR}')">刷新</button>`)
    + `<div class="tabs" id="bk-tabs">${BK_TABS.map(([k,l])=>`<button class="tab ${k===BK_CUR?'active':''}" data-bk="${k}" onclick="bkTab('${k}')">${l}</button>`).join('')}</div><div id="bk-page"></div>`, ()=>bkTab(BK_CUR));
};
window.bkTab = async (k, silent) => {
  bkStopPoll(); BK_CUR=k; if(location.hash.split('/')[2]!==k) history.replaceState(null,'','#/backup/'+k);
  $$('#bk-tabs .tab').forEach(b=>b.classList.toggle('active',b.dataset.bk===k));
  const el=$('#bk-page'); if(!el) return; if(!silent) el.innerHTML='<div class="empty">加载中…</div>';
  try{ if(k==='overview') await bkLoadOverview(); else if(k==='jobs') await bkLoadJobs(); else if(k==='restore') await bkLoadRestore(); else if(k==='verify') await bkLoadVerify(); else await bkLoadTargets(); }catch(e){ if(!silent) el.innerHTML=`<div class="card"><div class="empty">${esc(e.message)}</div></div>`; }
};
window.bkRefresh = ()=>bkTab(BK_CUR);
async function bkLoadOverview(){
  const r=await api('/backup/overview');
  const cards=[['受保护数据量',fmtBytes(r.protected_bytes||0),'最近成功恢复点覆盖的已用容量'],['最近 24 小时成功备份',r.recent_success_24h||0,'已完成提交的运行'],['失败 / 逾期任务',`${r.failed_jobs||0} / ${r.overdue_jobs||0}`,'最近失败 / 超过 7 天未运行'],['未验证数据集',r.unverified_datasets||0,'尚未完成恢复演练']];
  const rows=(r.coverage||[]).map(d=>{
    const jobs=(d.jobs||[]).map(j=>`<b>${esc(j.name)}</b>${j.offsite?' '+tag('异地','ok'):''}${j.last_status?` ${stateTag(j.last_status)}`:''}`).join('<br>')||'—';
    const risks=(d.risks||[]).map(x=>{ const q=BK_RISK[x]||[x,'warn']; return tag(q[0],q[1]); }).join(' ');
    const actions=(d.jobs||[]).length?`<button class="btn sm" onclick="showCreateBackupJob()">添加任务</button>`:`<button class="btn sm primary" onclick="showCreateBackupJob()">创建任务</button>`;
    return [`<b>${esc(d.dataset_name)}</b><div class="sub code">${esc(d.mount_path)}</div>`,fmtBytes(d.used_bytes),jobs,`<div>${d.latest_success_at?fmtDate(d.latest_success_at):tag('无备份','err')}</div><div class="sub">${d.target_count||0} 个目标 · ${d.offsite_count||0} 个异地</div>`,`<div>${d.last_verified_at?fmtDate(d.last_verified_at):'—'}</div><div class="sub">演练：${d.last_drill_at?fmtDate(d.last_drill_at):'尚未演练'}</div>`,`<div class="row-actions" style="flex-wrap:wrap">${risks||tag('健康','ok')}</div>`,actions];
  });
  $('#bk-page').innerHTML=`<div class="grid g4">${cards.map(([l,v,h])=>`<div class="card stat"><div class="label">${l}</div><div class="value">${esc(v)}</div><div class="hint">${esc(h)}</div></div>`).join('')}</div>
  <section class="card" style="margin-top:14px"><div class="toolbar"><h3>保护覆盖度</h3><span class="sub">3-2-1 已强制执行：未同时具备 2 个不同目标、异地/离线副本和不可变副本时，系统不会清理旧恢复点</span></div>${table(['数据集','已用','备份任务','最近成功备份 / 目标','最近校验 / 演练','风险',''],rows,'尚未创建存储数据集')}</section>`;
}
async function bkLoadJobs(silent){
  const [t,j,o]=await Promise.all([api('/backup/targets'),api('/backup/jobs'),api('/backup/overview')]);
  window._BKT=t.items||[];
  const targetMap=new Map(window._BKT.map(x=>[x.id,x]));
  const running=new Map(); for(const c of (o.coverage||[])){ for(const jb of (c.jobs||[])){} }
  const runs=await Promise.all((j.items||[]).map(x=>api(`/backup/jobs/${x.id}/runs`).then(r=>({id:x.id,runs:r.items||[]})).catch(()=>({id:x.id,runs:[]}))));
  const runMap=new Map(runs.map(x=>[x.id,x.runs]));
  const body=table(['名称','目标 / 离站','数据集','计划 / 保留','状态','最近运行','操作'],(j.items||[]).map(x=>{
    const tgt=targetMap.get(x.target_id)||{}; const rs=runMap.get(x.id)||[]; const active=rs.find(r=>r.status==='running');
    return [`<b>${esc(x.name)}</b>${x.enabled?'':' '+tag('已暂停','warn')}`,`${esc(x.target_name||tgt.name||x.target_id)}${tgt.offsite?' '+tag('异地','ok'):''}`,`${(x.dataset_ids||[]).length} 个`,`<span class="code">${esc(x.schedule||'手动')}</span><div class="sub">保留 ${x.retention_keep_last} 份</div>`,active?tag('运行中','info'):(x.last_status?stateTag(x.last_status):'—'),fmtDate(x.last_run_at),`<div class="row-actions" style="flex-wrap:wrap">${active?`<button class="btn sm danger" onclick="bkCancelRun(${js(active.id)})">取消运行</button>`:`<button class="btn sm primary" onclick="bkRunJob(${js(x.id)},${js(x.name)})">立即备份</button>`}<button class="btn sm" onclick="showBackupRuns(${js(x.id)},${js(x.name)})">运行记录</button><button class="btn sm" onclick="showRestore(${js(x.id)},${js(x)})">从备份恢复</button><button class="btn sm" onclick="bkToggleJob(${js(x.id)},${x.enabled?1:0})">${x.enabled?'暂停计划':'恢复计划'}</button><button class="btn sm danger" onclick="delBackupJob(${js(x.id)})">删除</button></div>`]
  }),'暂无备份任务');
  $('#bk-page').innerHTML=`<section class="card">${body}</section><p class="sub" style="margin-top:8px">立即备份不会改变下次计划时间；取消运行会终止 restic 并清理未完成仓库锁，不产生成功恢复点。</p>`;
  if((j.items||[]).some(x=>(runMap.get(x.id)||[]).some(r=>r.status==='running'))) bkSchedulePoll();
}
window.bkLoadJobs=bkLoadJobs;
window.bkRunJob=async(id,name)=>{ if(!confirm('立即执行备份任务“'+name+'”？')) return; try{ await api(`/backup/jobs/${id}/run`,{method:'POST'}); toast('备份已启动','ok'); bkLoadJobs(); }catch(e){showErr(e)} };
window.bkCancelRun=async(id)=>{ if(!confirm('取消运行中的备份？已上传的未完成数据会被清理，不生成成功恢复点。')) return; try{ await api(`/backup/runs/${id}/cancel`,{method:'POST'}); toast('已请求取消备份','ok'); bkLoadJobs(); }catch(e){showErr(e)} };
window.bkToggleJob=async(id,enabled)=>{ try{ await api(`/backup/jobs/${id}`,{method:'PATCH',body:{enabled:!enabled}}); toast(enabled?'计划已暂停':'计划已恢复','ok'); bkLoadJobs(); }catch(e){showErr(e)} };
window.showBackupRuns=async(id,name)=>{ try{ const r=await api(`/backup/jobs/${id}/runs`); modal('运行记录 · '+name, table(['开始','结束','状态','文件 / 字节','仓库快照','操作 / 错误'],(r.items||[]).map(x=>[fmtDate(x.started_at),fmtDate(x.finished_at),stateTag(x.status),`${x.files_scanned??0} 个 · ${fmtBytes(x.bytes_processed??0)}`,`<span class="code">${esc((x.snapshot_id||'—').slice(0,16))}</span>`,`${x.status==='running'?`<button class="btn sm danger" onclick="bkCancelRun(${js(x.id)});closeModal()">取消</button>`:''} <span class="sub">${esc(x.error||'')}</span>`]),'暂无运行记录')); }catch(e){showErr(e)} };

async function bkLoadTargets(){
  const t=await api('/backup/targets'); window._BKT=t.items||[];
  const rows=(t.items||[]).map(x=>[`<b>${esc(x.name)}</b><div class="sub code">${esc(JSON.stringify(x.config))}</div>`,esc(String(x.kind).toUpperCase()),x.offsite?tag('异地副本','ok'):tag('本机/未标记','warn')+(x.immutable?' '+tag('不可变','ok'):'')+(x.offline?' '+tag('离线介质','info'):''),`<div>${x.last_test_status?stateTag(x.last_test_status):tag('未测试','warn')}</div><div class="sub">${x.last_test_at?fmtDate(x.last_test_at):''} ${esc(x.last_test_message||'')}</div>`,fmtDate(x.created_at),`<div class="row-actions" style="flex-wrap:wrap"><button class="btn sm primary" onclick="bkTestTarget(${js(x.id)},${js(x.name)})">测试连通</button><button class="btn sm" onclick="bkToggleOffsite(${js(x.id)},${x.offsite?1:0})">${x.offsite?'取消异地':'标记异地'}</button><button class="btn sm" onclick="bkToggleTargetFlag(${js(x.id)},'immutable',${x.immutable?1:0})">${x.immutable?'取消不可变':'设为不可变'}</button><button class="btn sm" onclick="bkToggleTargetFlag(${js(x.id)},'offline',${x.offline?1:0})">${x.offline?'取消离线介质':'标记离线介质'}</button><button class="btn sm" onclick="showTargetSnaps(${js(x.id)},${js(x.name)})">快照</button><button class="btn sm danger" onclick="delBackupTarget(${js(x.id)})">删除</button></div>`]);
  $('#bk-page').innerHTML=`<section class="card"><div class="toolbar"><h3>备份目标（restic 仓库）</h3><button class="btn sm primary" onclick="showCreateBackupTarget()">新建目标</button></div>${table(['名称 / 配置','类型','离站','最近连通测试','创建时间','操作'],rows,'暂无备份目标')}</section>`;
}
window.bkLoadTargets=bkLoadTargets;
window.bkTestTarget=async(id,name)=>{ toast('正在测试目标 '+name+'…'); try{ const r=await api(`/backup/targets/${id}/test`,{method:'POST'}); modal('目标连通性 · '+name,`<p>${tag('通过','ok')} ${esc(r.message)}</p><p class="sub">延迟 ${r.latency_ms} ms · ${fmtDate(r.tested_at)}</p><button class="btn primary" onclick="closeModal();bkLoadTargets()">完成</button>`); }catch(e){ showErr(e); bkLoadTargets(); } };
window.bkToggleOffsite=async(id,cur)=>{ try{ await api(`/backup/targets/${id}`,{method:'PATCH',body:{offsite:!cur}}); toast(!cur?'已标记为异地副本':'已取消异地标记','ok'); bkLoadTargets(); }catch(e){showErr(e)} };
window.bkToggleTargetFlag=async(id,field,cur)=>{ const body={}; body[field]=!cur; try{ await api(`/backup/targets/${id}`,{method:'PATCH',body}); toast(field==='immutable'?(!cur?'已设为不可变副本（下次备份后生效）':'已取消不可变标记'):(!cur?'已标记为离线介质':'已取消离线标记'),'ok'); bkLoadTargets(); }catch(e){showErr(e)} };

window.showRestore=async(id,job)=>{ try{
  const snapsRes=await api(`/backup/targets/${job.target_id}/snapshots`); const ds=await api('/files/datasets');
  const snaps=snapsRes.items||[]; const dsItems=(ds.items||[]).filter(d=>(job.dataset_ids||[]).includes(d.id));
  modal('从备份恢复', `<div class="form-row"><div><label>1. 恢复点（快照）</label><select id="bk-rs-snap">${snaps.map(s=>`<option value="${esc(s.id||s.short_id)}">${esc((s.short_id||s.id||'').slice(0,12))} · ${fmtDate(s.time)}</option>`).join('')}</select></div>
    <div><label>2. 目标数据集（仅任务来源）</label><select id="bk-rs-ds">${dsItems.map(d=>`<option value="${esc(d.id)}">${esc(d.name)} · ${esc(d.mount_path)}</option>`).join('')}</select></div></div>
    <div class="form-row"><div><label>目标子路径（留空恢复至数据集根）</label><input id="bk-rs-sub" placeholder="restore"></div><div><label>冲突策略</label><select id="bk-rs-conflict"><option value="rename">重命名（默认，不覆盖）</option><option value="skip">跳过已有文件</option><option value="overwrite">覆盖（旧文件备份到 restore_overwrites/作业ID）</option></select></div></div>
    <label class="acc-check"><input id="bk-rs-verify" type="checkbox" checked><span>恢复后逐文件校验 SHA-256</span></label>
    <div class="toolbar" style="margin-top:10px"><label style="flex:1;min-width:180px">3. 浏览恢复点路径</label><input id="bk-rs-q" placeholder="搜索路径（最多返回 200 项）"><button class="btn sm" onclick="bkBrowseRestore(${js(id)})">浏览</button><button class="btn sm" onclick="bkSelectAllBrowse()">全选当前</button></div>
    <div id="bk-browse-list" class="acc-browse"><div class="sub">未选择内容时恢复数据集路径下全部内容。可先浏览勾选具体文件或目录。</div></div>
    <div id="bk-rs-err" class="sub"></div><div class="form-actions"><button class="btn primary" onclick="bkSubmitRestore(${js(id)})">开始恢复</button></div>`);
  if(!snaps.length) $('#bk-rs-snap').innerHTML='<option value="">仓库中没有恢复点</option>';
}catch(e){showErr(e)} };
window.bkBrowseRestore=async(id)=>{ const snap=field('bk-rs-snap'), ds=field('bk-rs-ds'); if(!snap) return toast('未选择恢复点','err'); const el=$('#bk-browse-list'); el.innerHTML='<div class="empty">读取恢复点中…</div>'; try{ const qs=new URLSearchParams({dataset_id:ds,q:field('bk-rs-q')}); const r=await api(`/backup/jobs/${id}/snapshots/${encodeURIComponent(snap)}/browse?${qs}`); window._BK_BROWSE=r.items||[]; el.innerHTML=r.items?.length?`<div class="sub" style="margin-bottom:6px">共 ${r.total} 项${r.truncated?'，仅显示前 200 项，请搜索缩小范围':''}</div>`+r.items.map((x,i)=>`<label class="acc-browse-row"><input type="checkbox" class="bk-br-item" value="${esc(x.path)}"><span class="code">${esc(x.path)}</span><span class="sub">${x.type==='dir'?'目录':fmtBytes(x.size||0)}</span></label>`).join(''):'<div class="empty">恢复点中没有匹配的路径</div>'; }catch(e){ el.innerHTML=`<div class="empty">${esc(e.message)}</div>`; } };
window.bkSelectAllBrowse=()=>{ const items=window._BK_BROWSE||[]; $$('.bk-br-item').forEach(cb=>{ cb.checked=true; }); if(!items.length) toast('请先浏览恢复点','err'); };
window.bkSubmitRestore=async(id)=>{ const snap=field('bk-rs-snap'); if(!snap) return toast('未选择恢复点','err'); const include=$$('.bk-br-item:checked').map(x=>x.value); const body={snapshot:snap,dataset_id:field('bk-rs-ds'),target_subpath:field('bk-rs-sub'),include,conflict_policy:field('bk-rs-conflict'),verify_checksum:checked('bk-rs-verify')}; if(body.conflict_policy==='overwrite' && !confirm('覆盖策略会替换目标中已有同名文件（旧文件会备份到 restore_overwrites），继续？')) return; try{ const r=await api(`/backup/jobs/${id}/restore-jobs`,{method:'POST',body}); closeModal(); toast('恢复任务已启动','ok'); await bkTab('restore'); }catch(e){ $('#bk-rs-err').textContent=e.message||String(e); } };

async function bkLoadRestore(silent){
  const r=await api('/backup/restore-jobs');
  const rows=(r.items||[]).map(x=>[`<b>${esc(x.job_name||x.job_id)}</b><div class="sub">${fmtDate(x.created_at)}${x.attempt>1?` · 第 ${x.attempt} 次尝试`:''}</div>`,`${esc(x.dataset_name||x.dataset_id)}${x.target_subpath?' / '+esc(x.target_subpath):''}<div class="sub code">${esc((x.snapshot_id||'').slice(0,12))}</div>`,x.status==='running'?tag('运行中','info'):x.status==='success'?tag('成功','ok'):x.status==='canceled'?tag('已取消','warn'):tag('失败','err'),`${x.restored_files||0} 个 · ${fmtBytes(x.restored_bytes||0)}<div class="sub">跳过 ${x.skipped_files||0} · 失败 ${x.failed_files||0}</div>`,esc(x.conflict_policy),x.status==='running'?`<button class="btn sm danger" onclick="bkCancelRestore(${js(x.id)})">取消</button>`:`<div class="row-actions"><button class="btn sm" onclick="bkShowRestoreDetail(${js(x.id)})">详情</button>${x.status==='failed'||x.status==='canceled'?`<button class="btn sm primary" onclick="bkRetryRestore(${js(x.id)})">重试失败项</button>`:''}</div>`]);
  $('#bk-page').innerHTML=`<section class="card"><div class="toolbar"><h3>恢复作业</h3><span class="sub">恢复先写入数据集内临时目录 .linas-restore-&lt;id&gt;，校验后再移动到目标；已恢复文件在中断后保留</span></div>${table(['任务','目标','状态','结果','冲突策略','操作'],rows,'暂无恢复作业；可在“备份任务”中点击“从备份恢复”')}</section>`;
  if((r.items||[]).some(x=>x.status==='running')) bkSchedulePoll();
}
window.bkLoadRestore=bkLoadRestore;
window.bkCancelRestore=async(id)=>{ try{ await api(`/backup/restore-jobs/${id}/cancel`,{method:'POST'}); toast('已请求取消恢复','ok'); bkLoadRestore(); }catch(e){showErr(e)} };
window.bkRetryRestore=async(id)=>{ if(!confirm('创建新的恢复作业，仅重试上次失败/未完成的文件？')) return; try{ await api(`/backup/restore-jobs/${id}/retry`,{method:'POST'}); toast('重试恢复已启动','ok'); bkLoadRestore(); }catch(e){showErr(e)} };
window.bkShowRestoreDetail=async(id)=>{ try{ const x=await api(`/backup/restore-jobs/${id}`); const failed=(x.failed_items||[]).map(f=>`<div class="list-item"><div class="name"><span class="code">${esc(f.path)}</span><div class="sub">${esc(f.error)}</div></div></div>`).join(''); modal('恢复作业详情',`<div class="kv"><div class="k">状态</div><div>${stateTag(x.status)}</div><div class="k">恢复文件</div><div>${x.restored_files} 个 · ${fmtBytes(x.restored_bytes)}</div><div class="k">跳过 / 失败</div><div>${x.skipped_files} / ${x.failed_files}</div><div class="k">完成时间</div><div>${x.finished_at?fmtDate(x.finished_at):'—'}</div><div class="k">错误</div><div>${esc(x.error||'—')}</div></div>${failed?`<h3 style="margin-top:14px">失败文件</h3>${failed}`:''}<div class="form-actions"><button class="btn primary" onclick="closeModal()">关闭</button></div>`); }catch(e){showErr(e)} };

async function bkLoadVerify(silent){
  const [jobs,r]=await Promise.all([api('/backup/jobs'),api('/backup/verify-reports')]);
  const byJob=new Map(); for(const x of (r.items||[])){ if(!byJob.has(x.job_id)) byJob.set(x.job_id,[]); byJob.get(x.job_id).push(x); }
  const rows=(jobs.items||[]).map(j=>{ const reps=byJob.get(j.id)||[]; const last=reps[0]; const quick=reps.find(x=>x.mode==='quick'||x.mode==='subset5'||x.mode==='full'); const drill=reps.find(x=>x.mode==='drill'); const running=reps.find(x=>x.status==='running');
    return [`<b>${esc(j.name)}</b>`,`${esc(j.target_name||j.target_id)}`,quick?`${stateTag(quick.status)}<div class="sub">${esc(quick.mode)} · ${fmtDate(quick.created_at)}</div>`:'尚未校验',drill?`${stateTag(drill.status)}<div class="sub">${fmtDate(drill.created_at)}</div>`:'尚未演练',`<div class="row-actions" style="flex-wrap:wrap">${running?tag('校验中…','info'):`<button class="btn sm" onclick="bkVerify(${js(j.id)},'quick')">快速校验</button><button class="btn sm" onclick="bkVerify(${js(j.id)},'subset5')">抽样 5%</button><button class="btn sm" onclick="bkVerify(${js(j.id)},'full')">完整校验</button><button class="btn sm primary" onclick="bkVerify(${js(j.id)},'drill')">恢复演练</button>`}<button class="btn sm" onclick="bkVerifyHistory(${js(j.id)},${js(j.name)})">报告</button></div>`]
  });
  const recent=table(['任务','模式','结果','对象数 / 数据比例','恢复成功 / 失败','耗时','摘要'],(r.items||[]).slice(0,20).map(x=>[esc(x.job_name||x.job_id),esc(x.mode),x.status==='running'?tag('运行中','info'):x.status==='success'?tag('成功','ok'):x.status==='warning'?tag('警告','warn'):tag('失败','err'),`${x.checked_objects||0} 个 · ${x.data_read_pct||0}%`,`${x.restored_ok||0} / ${x.restored_failed||0}`,x.duration_ms?`${(x.duration_ms/1000).toFixed(1)} s`:'—',`<span class="sub">${esc(x.summary||'')}</span>`]),'暂无校验报告');
  $('#bk-page').innerHTML=`<section class="card"><div class="toolbar"><h3>任务校验与恢复演练</h3><span class="sub">快速校验只读元数据；抽样 5% 读取部分数据块；完整校验读取全部数据块；恢复演练从恢复点抽取最多 20 个文件校验内容</span></div>${table(['任务','目标','最近数据校验','最近恢复演练','操作'],rows,'暂无备份任务')}</section><section class="card" style="margin-top:14px"><h3>最近报告</h3>${recent}</section>`;
  if((r.items||[]).some(x=>x.status==='running')) bkSchedulePoll();
}
window.bkLoadVerify=bkLoadVerify;
window.bkVerify=async(id,mode)=>{ if(mode==='full' && !confirm('完整校验会读取全部数据块并可能降低备份速度，且需要较长时间。继续？')) return; try{ const r=await api(`/backup/jobs/${id}/verify`,{method:'POST',body:{mode}}); toast('校验已开始','ok'); bkLoadVerify(); }catch(e){showErr(e)} };
window.bkVerifyHistory=async(id,name)=>{ try{ const r=await api(`/backup/jobs/${id}/verify-reports`); modal('校验报告 · '+name,table(['时间','模式','结果','对象 / 比例','缺失 / 哈希错误','恢复成功 / 失败','耗时','摘要'],(r.items||[]).map(x=>[fmtDate(x.created_at),esc(x.mode),x.status==='running'?tag('运行中','info'):stateTag(x.status),`${x.checked_objects||0} · ${x.data_read_pct||0}%`,`${x.missing_blobs||0} / ${x.hash_errors||0}`,`${x.restored_ok||0} / ${x.restored_failed||0}`,x.duration_ms?`${(x.duration_ms/1000).toFixed(1)} s`:'—',`<div class="sub">${esc(x.summary||'')}</div>${(x.failed_files||[]).map(f=>`<div class="sub code">${esc(f.path||f)}: ${esc(f.error||'')}</div>`).join('')}`]),'暂无校验报告')); }catch(e){showErr(e)} };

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
        if(CURRENT==='backup' && typeof bkTab==='function') bkTab(BK_CUR, true).catch(()=>{});
      }
      if(v.action==='security.alert.created' || v.action==='alert.created') toast('新的系统告警','err');
    });
  } catch(_){ /* EventSource unavailable: polling remains active */ }
};
