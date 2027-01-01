/* LINAS 管理页面：按单个功能拆分页面与菜单；全部数据来自真实 API */
(function(){
  if (typeof VIEWS === 'undefined') return;
  const P = { defs:{}, views:{}, cur:null };
  const val = id => $('#'+id)?.value?.trim() ?? '';
  const chk = id => !!$('#'+id)?.checked;
  window.val = val; window.chk = chk;
  window.run = window.run || (async (fn, okMsg='') => { try { await fn(); if (okMsg) toast(okMsg,'ok'); } catch(e) { showErr(e); } });
  const S = async (p, fallback) => { try { return await api(p); } catch (e) { return fallback === undefined ? {} : fallback; } };
  const R = (r, extra=[]) => { if(Array.isArray(r)) return r; if(!r || typeof r!=='object') return []; const direct=r.items||r.events||r.runs||r.jobs||r.sites||r.devices||r.members||r.records||r.packages||r.folders||r.plans||r.providers||r.reports||r.entries||r.results; if(Array.isArray(direct)) return direct; const k=extra.find(k=>Array.isArray(r[k])); return k ? r[k] : []; };
  const B = (label, onclick, cls='sm') => `<button class="btn ${cls}" onclick="${onclick}">${label}</button>`;
  const E = (s) => esc(s == null ? '' : String(s));
  const list = (x, k='items') => R(x, k==='items' ? [] : [k]);
  const J = (o) => esc(JSON.stringify(o == null ? {} : o, null, 2));
  // 给人看的 JSON 一律走可视化：字段表/标签/表格 + 可折叠原始 JSON。
  // gap_ext.js 先于 pages.js 加载并暴露 window.geViz；缺失时降级为纯键值表。
  const V = (o) => (typeof window.geViz === 'function')
    ? window.geViz(o)
    : `<div class="kv">${Object.entries(o || {}).map(([k, v]) => `<div class="k">${E(k)}</div><div>${E(typeof v === 'object' ? JSON.stringify(v) : String(v))}</div>`).join('')}</div>`;
  // 状态键值卡片统一中文化：后端字段名不再直接暴露给用户，布尔/时间/空值做统一格式化
  const KV_LABELS = {
    enabled:'已启用', disabled:'已禁用', status:'状态', version:'版本', hostname:'主机名', message:'说明', service:'服务',
    available:'可用', model:'模型', total:'总数', valid:'校验通过', checked:'已校验条数', hmac_enabled:'HMAC 保护',
    head_hash:'链头哈希', first_bad_id:'首个异常记录', first_bad_kind:'异常类型', path:'路径', active_slot:'当前启动槽位',
    pending:'待安装更新', history:'更新历史', rollback_available:'可回滚', rollback_slot:'回滚槽位', root_device:'根设备',
    update_channel:'更新通道', boot_files:'启动文件', slots:'系统槽位', dimension:'向量维度', ocr_results:'OCR 结果数',
    last_indexed_at:'最近索引时间', by_type:'按类型统计', public_key:'公钥', relay_host:'中继主机', relay_port:'中继端口',
    relay_remote_port:'远端端口', port:'端口', active:'是否生效', configured:'已配置', config_path:'配置文件路径',
    days_remaining:'剩余天数', not_after:'到期时间', password_auth:'密码登录', root_login:'允许 root 登录', ssh_port:'SSH 端口',
    interface:'接口', address:'地址', gateway:'网关', dns:'DNS', mtu:'MTU', mac:'MAC 地址', speed:'速率', rx:'下行', tx:'上行',
    uptime:'运行时长', cpu:'处理器', memory:'内存', disk:'磁盘', filesystem:'文件系统', used:'已用', free:'可用',
    created_at:'创建时间', updated_at:'更新时间', last_check:'最近检查', current_version:'当前版本', signature_required:'要求签名',
    cluster:'集群', runtime:'运行时', image:'镜像', namespace:'命名空间', replicas:'副本数', ready_replicas:'就绪副本',
    last_error:'最近错误', provider:'服务提供方', embedding:'向量模型', backend:'后端', queue:'队列', workers:'工作进程',
    channel:'更新通道', interval_hours:'检查间隔（小时）', manifest_url:'清单地址', last_check:'最近检查'
  };
  const kvLabel = k => KV_LABELS[k] || k;
  const kvValue = (k, v) => {
    if (v === null || v === undefined || v === '') return '—';
    if (typeof v === 'boolean') return v ? '是' : '否';
    const KV_ENUM = { unknown:'未知', active:'运行中', inactive:'未启用', disabled:'已停用', enabled:'已启用', healthy:'正常', degraded:'降级', online:'在线', offline:'离线', running:'运行中', stopped:'已停止', error:'异常', ok:'正常', failed:'失败', success:'成功', pending:'等待中', revoked:'已撤销', expired:'已过期', exhausted:'已用尽', stable:'稳定版', beta:'测试版', nightly:'每日构建', production:'正式版', staging:'预发布' };
    if (typeof v === 'string' && KV_ENUM[v.toLowerCase()]) return KV_ENUM[v.toLowerCase()];
    if (/(_at|_time)$/.test(k) && typeof v === 'string' && /^\d{4}-\d{2}-\d{2}T/.test(v) && typeof fmtDate === 'function') return fmtDate(v);
    return String(v);
  };
  const KV = (obj) => `<div class="kv">${Object.entries(obj || {}).filter(([k,v])=>typeof v !== 'object' || v === null).slice(0, 24).map(([k,v])=>`<div class="k">${E(kvLabel(k))}</div><div>${E(kvValue(k,v))}</div>`).join('')}</div>`;
  const PRE = (title, obj) => `<details style="margin-top:10px"><summary><b>${E(title)}</b></summary>${V(obj)}</details>`;
  const refreshBtn = '<button class="btn sm" onclick="pgReload()">刷新</button>';
  window.pgReload = () => { if (P.cur && P.views[P.cur]) return pgRender(P.cur); if (typeof REFRESH === 'function') REFRESH(); };
  window.pgAct = (method, path, body, confirmText, okMsg) => run(async () => {
    if (confirmText && !await uiConfirm(confirmText)) return;
    await api(path, { method, body: (method === 'GET' || method === 'DELETE' && body === null) ? undefined : (body === null ? undefined : body) });
    toast(okMsg || '操作成功', 'ok'); pgReload();
  });
  window.pgBind = async () => {
    const list = (await api('/network/interfaces')).items || [];
    const sel = $('#pg-bw-if'); if (sel) sel.innerHTML = list.map(i=>`<option value="${E(i.name)}">${E(i.name)}</option>`).join('');
  };
  window.pgOpenLogs = (path, title) => run(async () => { const r = await api(path); const txt = typeof r === 'string' ? r : (r && (r.logs || r.lines) ? String(r.logs || r.lines) : null); modal(title, txt != null ? `<pre class="code" style="white-space:pre-wrap;max-height:60vh;overflow:auto">${esc(txt)}</pre>` : V(r)); });
  window.pgUploadAvatar = () => run(async () => {
    const f = $('#pg-avatar-file')?.files?.[0]; if (!f) throw new Error('请选择 PNG / JPEG / WebP 头像');
    const res = await fetch('/api/v1/account/avatar', { method:'PUT', credentials:'same-origin', headers:{'Content-Type': f.type}, body: f });
    const d = await res.json().catch(()=>({})); if (!res.ok) throw new Error(errText(d));
    toast('头像已更新', 'ok'); pgReload();
  });
  window.pgPasskeyRegister = async () => {
    try {
      if (!window.PublicKeyCredential) return toast('当前浏览器不支持通行密钥', 'err');
      const st = await api('/account/passkeys/registration/start', { method:'POST', body:{} });
      const pk = st.publicKey || st.options || st;
      const dec = s => { const b = atob(String(s).replace(/-/g,'+').replace(/_/g,'/')); const u = new Uint8Array(b.length); for (let i=0;i<b.length;i++) u[i]=b.charCodeAt(i); return u.buffer; };
      if (pk.challenge) pk.challenge = dec(pk.challenge);
      if (pk.user && pk.user.id) pk.user.id = dec(pk.user.id);
      (pk.excludeCredentials||[]).forEach(c => { if (c.id) c.id = dec(c.id); });
      const cred = await navigator.credentials.create({ publicKey: pk });
      const enc = buf => { const b = new Uint8Array(buf); let s=''; for (let i=0;i<b.length;i++) s += String.fromCharCode(b[i]); return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''); };
      const body = { id: cred.id, rawId: enc(cred.rawId), type: cred.type, response: { clientDataJSON: enc(cred.response.clientDataJSON), attestationObject: enc(cred.response.attestationObject) } };
      await api('/account/passkeys/registration/finish', { method:'POST', body });
      toast('通行密钥已注册', 'ok'); pgReload();
    } catch (e) { toast(e.message || '通行密钥注册已取消', 'err'); }
  };
  window.pgChangePassword = () => run(async () => {
    const cur = val('pg-cur-pass'), nw = val('pg-new-pass');
    if (!cur || !nw) throw new Error('请填写当前密码与新密码');
    if (nw !== val('pg-new-pass2')) throw new Error('两次输入的新密码不一致');
    await api('/account/password', { method:'POST', body:{ current_password: cur, new_password: nw } });
    toast('密码已修改', 'ok'); closeModal();
  });
  window.pgSaveProfile = (version) => run(async () => {
    const res = await fetch('/api/v1/account/profile', { method:'PATCH', credentials:'same-origin', headers:{'Content-Type':'application/json','If-Match':String(version)}, body:JSON.stringify({display_name:val('pg-display')}) });
    const d = await res.json().catch(()=>({})); if (!res.ok) throw new Error(errText(d));
    toast('资料已保存', 'ok'); if (ME && ME.user) ME.user.display_name = val('pg-display'); pgReload();
  });
  window.pgStartTotpEnable = () => run(async () => {
    const r = await api('/auth/mfa/totp/setup', { method:'POST' });
    modal('开启双因素认证', `<p class="sub">在身份验证器 App（如 Microsoft Authenticator、Google Authenticator）中选择“手动输入密钥”，填入下方密钥后输入 6 位验证码。</p><div class="card"><div class="sub">验证器密钥</div><div class="code" style="font-size:18px;letter-spacing:1px;word-break:break-all;margin:6px 0">${esc(r.secret.replace(/(.{4})/g,'$1 ').trim())}</div><details><summary class="sub" style="cursor:pointer">查看配置链接（otpauth://）</summary><div class="code" style="word-break:break-all;margin-top:6px">${esc(r.otpauth_uri)}</div></details></div><label>身份验证器显示的 6 位验证码</label><input id="pg-enroll-code" inputmode="numeric" autocomplete="one-time-code" placeholder="例如 123456"><div class="form-actions"><button class="btn primary" onclick="pgFinishTotpEnable()">验证并开启</button></div>`);
  });
  window.pgFinishTotpEnable = () => run(async () => {
    const code = val('pg-enroll-code'); if (!code) throw new Error('请输入 6 位验证码');
    const r = await api('/auth/mfa/totp/enable', { method:'POST', body:{ code } });
    ME = await api('/auth/me');
    modal('双因素认证已开启', `<p class="sub">10 个一次性恢复码仅显示这一次，请立即离线保存。</p><pre class="log">${esc((r.recovery_codes || []).join('\n'))}</pre><div class="form-actions"><button class="btn primary" onclick="closeModal();pgReload()">我已保存恢复码</button></div>`);
  });

  window.pgDisableTotp = () => run(async () => {
    await api('/account/mfa/totp/disable', { method:'POST', body:{ current_password: val('pg-totp-pass') || null, code: val('pg-totp-code') || null } });
    ME = await api('/auth/me'); toast('TOTP 已停用', 'ok'); pgReload();
  });

  async function pgRender(key) {
    const ref = P.views[key]; if (!ref) return;
    const def = P.defs[ref.id]; if (!def) return;
    const tab = def.tabs[ref.idx]; if (!tab) return;
    P.cur = key;
    // 每个子功能独立成页：不再在页面顶部堆一排标签
    const title = def.tabs.length > 1 ? (/^(总览|概览)$/.test(tab.label) ? def.title : tab.label) : def.title;
    setView(header(title, (def.actions || '') + refreshBtn) + (def.sub ? `<p class="sub" style="margin:-4px 0 14px">${E(def.sub)}</p>` : '') + `<div id="pg-body"><div class="empty">加载中…</div></div>`);
    const body = $('#pg-body'); if (!body) return;
    try { await tab.render(body); }
    catch (e) { body.innerHTML = `<div class="card"><div class="empty">加载失败：${E(e.message)}</div></div>`; }
  }
  function define(id, title, sub, tabs, actions='') {
    P.defs[id] = { title, sub, tabs, actions };
    const keys = tabs.map((t,i)=> i===0 ? id : `${id}__${i+1}`);
    keys.forEach((k,i)=>{ P.views[k] = { id, idx:i }; VIEWS[k] = () => pgRender(k); });
    if (tabs.length > 1 && typeof window.navReplaceWithGroup === 'function') {
      window.navReplaceWithGroup(id, title, keys.map((k,i)=>[k, tabs[i].label]));
    }
  }

  // ================= 个人账户：资料 / 安全 / 偏好 / 用量 =================
  define('account', '个人账户', '账户资料、登录安全、MFA 与个人行为记录按功能分页管理。', [
    { label:'资料与头像', render: async el => {
      const [pr, pf] = await Promise.all([S('/account/profile'), S('/account/preferences')]);
      el.innerHTML = `<div class="card"><h3>账户资料</h3>${KV(pr)}<div class="toolbar" style="margin-top:10px"><input id="pg-display" value="${E(pr.display_name||'')}" placeholder="显示名称"><button class="btn sm primary" onclick="pgSaveProfile(${Number(pr.version||0)})">保存显示名称</button></div><div class="toolbar"><input id="pg-avatar-file" type="file" accept="image/png,image/jpeg,image/webp"><button class="btn sm" onclick="pgUploadAvatar()">上传头像</button><a class="btn sm" href="/api/v1/account/avatar" target="_blank">查看头像</a></div></div>
        <div class="card" style="margin-top:14px"><div class="toolbar"><h3>界面偏好</h3>${B('编辑偏好','pgEditPreferences()')}</div>${KV({语言:(pf.preferences?.locale||pf.locale||'zh-CN'),时区:(pf.preferences?.timezone||pf.timezone||'—'),主题:({light:'浅色',dark:'深色',system:'跟随系统'}[pf.preferences?.theme||pf.theme]||'—'),减少动效:((pf.preferences?.reduce_motion??pf.reduce_motion)?'开启':'关闭'),每页条数:(pf.preferences?.page_size||pf.page_size||'—')})}</div>`;
    }},
    { label:'登录会话', render: async el => {
      const s = await S('/account/sessions', {items:[]}); const rows = R(s).map(x=>[E(x.device_name||x.user_agent||'-'),E(x.ip_address||x.ip||'-'),fmtDate(x.last_seen_at||x.created_at),x.current?tag('当前会话','ok'):'-',x.current?'':B('注销','pgAct(\'DELETE\',\'/account/sessions/'+encodeURIComponent(x.id)+'\',null,\'注销该会话？\',\'会话已注销\')','sm danger')]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>登录会话</h3><button class="btn sm danger" onclick="pgAct('POST','/account/sessions/revoke-others',{},'注销其他所有会话？','其他会话已注销')">注销其他全部会话</button></div>${table(['设备','IP','最近活动','状态','操作'],rows,'暂无登录会话')}</div>`;
    }},
    { label:'通行密钥与 MFA', render: async el => {
      const pk = await S('/account/passkeys',{items:[]}); const mfa = { methods: (ME?.user?.mfa_methods || []), totp_enabled: !!ME?.user?.totp_enabled, passkey_count: R(pk).length };
      const hasTotp = (ME?.user?.mfa_methods || []).includes('totp');
      const totpCard = hasTotp
        ? `<div class="card" style="margin-top:14px"><div class="toolbar"><h3>TOTP 动态验证码</h3><span class="tag ok">已开启</span></div><p class="sub">停用后下次登录将不再要求输入动态验证码。停用需要当前密码或 6 位动态码。</p><div class="form-row"><div><label>当前密码</label><input id="pg-totp-pass" type="password" autocomplete="current-password"></div><div><label>6 位动态码</label><input id="pg-totp-code" inputmode="numeric" autocomplete="one-time-code"></div></div><div class="form-actions"><button class="btn danger" onclick="pgDisableTotp()">停用 TOTP</button></div></div>`
        : `<div class="card" style="margin-top:14px"><div class="toolbar"><h3>TOTP 双因素认证</h3><span class="tag">未开启（可选）</span></div><p class="sub">开启后，每次登录除密码外还需输入身份验证器 App 的 6 位验证码。系统默认不强制开启。</p><div class="form-actions"><button class="btn primary" onclick="pgStartTotpEnable()">开启双因素认证</button></div></div>`;
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>通行密钥（WebAuthn）</h3><button class="btn sm primary" onclick="pgPasskeyRegister()">注册新通行密钥</button></div>${table(['名称','添加时间','最近使用','操作'],R(pk).map(k=>[E(k.name||'-'),fmtDate(k.created_at),k.last_used_at?fmtDate(k.last_used_at):'从未',B('移除','pgAct(\'POST\',\'/account/passkeys/'+encodeURIComponent(k.id)+'/remove\',{},\'移除该通行密钥？\',\'已移除\')','sm danger')]),'尚未注册通行密钥')}${PRE('MFA 状态详情',mfa)}</div>
        ${totpCard}`;
    }},
    { label:'密码与恢复码', render: async el => {
      el.innerHTML = `<div class="card"><h3>修改登录密码</h3><div class="form-row"><div><label>当前密码</label><input id="pg-cur-pass" type="password" autocomplete="current-password"></div><div><label>新密码</label><input id="pg-new-pass" type="password" autocomplete="new-password"></div><div><label>确认新密码</label><input id="pg-new-pass2" type="password" autocomplete="new-password"></div></div><div class="form-actions"><button class="btn primary" onclick="pgChangePassword()">修改密码</button></div></div>
        <div class="card" style="margin-top:14px"><h3>恢复码</h3><p class="sub">恢复码仅展示一次，请离线保存。重新生成会立即使旧恢复码失效。</p><button class="btn danger" onclick="pgRegenerateRecovery()">重新生成恢复码</button></div>`;
    }},
    { label:'用量与活动', render: async el => {
      const [usage, act] = await Promise.all([S('/account/usage'), S('/account/activity',{items:[]})]);
      el.innerHTML = `<div class="card"><h3>存储与资源用量</h3>${KV(usage)}${PRE('完整用量数据',usage)}</div><div class="card" style="margin-top:14px"><h3>最近活动</h3>${table(['时间','动作','对象','结果'],R(act).slice(0,100).map(a=>[fmtDate(a.created_at||a.at),E(a.action||a.event||'-'),E(a.resource||a.target||'-'),a.outcome||a.result||'-']),'暂无活动记录')}</div>`;
    }}
  ]);

  window.pgRegenerateRecovery = async () => {
    const pw = await uiPrompt({title:'重新生成恢复码',label:'输入当前账户密码',type:'password',hint:'旧恢复码将立即失效'}); if (pw === null) return;
    run(async () => { const r = await api('/account/recovery-codes/regenerate', { method:'POST', body:{ current_password: pw } }); const codes = r.codes || r.recovery_codes || []; modal('新恢复码', `<p class="sub">请立即离线保存，关闭后不再显示。</p>` + (codes.length ? `<div class="kv">${codes.map((c, i) => `<div class="k">#${i + 1}</div><div><span class="code">${E(String(c))}</span></div>`).join('')}</div>` : V(r))); });
  };

  // ================= 用户与群组 =================
  define('users', '用户与群组', '用户、群组、成员与角色分别管理；创建用户和群组不会混在同一张表单里。', [
    { label:'用户', render: async el => {
      const [u, g] = await Promise.all([S('/users?page_size=200',{items:[]}), S('/groups',{items:[]})]);
      const rows = R(u).map(x=>{ const disabled = x.status ? x.status !== 'active' : x.enabled === false; return [E(x.username),E(x.display_name||'-'),tag(enumCn(x.role||'user'),x.role==='owner'?'warn':'info'),disabled?tag('已停用','warn'):tag('已启用','ok'),x.quota_bytes?fmtBytes(x.quota_bytes):'不限',fmtDate(x.created_at),`<div class="row-actions">${B(disabled?'启用':'停用','pgAct(\'POST\',\'/users/'+encodeURIComponent(x.id)+(disabled?'/enable':'/disable')+'\',{},\'确认切换该用户状态？\',\'状态已更新\')')}${B('重置密码','pgResetUser('+js(String(x.id))+')')}${B('强制下线','pgAct(\'POST\',\'/users/'+encodeURIComponent(x.id)+'/revoke-sessions\',{},\'强制该用户全部会话下线？\',\'已下线\')')}${B('删除','pgAct(\'DELETE\',\'/users/'+encodeURIComponent(x.id)+'\',null,\'删除该用户？\',\'已删除\')','sm danger')}</div>`]; });
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>创建用户</h3><button class="btn sm primary" onclick="pgCreateUser()">新建用户</button></div>${table(['用户名','显示名','角色','状态','配额','创建时间','操作'],rows,'暂无用户')}</div>${PRE('群组概览',g)}`;
    }},
    { label:'群组与成员', render: async el => {
      const g = await S('/groups',{items:[]}); const users = R(await S('/users?page_size=200',{items:[]}));
      const rows = R(g).map(x=>[E(x.name),E(x.description||'-'),x.member_count??x.members_count??'-',fmtDate(x.created_at),`<div class="row-actions">${B('成员','pgGroupMembers('+js(String(x.id))+','+js(x.name||'')+')')}${B('删除','pgAct(\'DELETE\',\'/groups/'+encodeURIComponent(x.id)+'\',null,\'删除该群组？\',\'已删除\')','sm danger')}</div>`]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>创建群组</h3><input id="pg-gr-name" placeholder="群组名称"><input id="pg-gr-desc" placeholder="描述"></div><div class="toolbar">${B('创建群组','pgAct(\'POST\',\'/groups\',{name:val(\'pg-gr-name\'),description:val(\'pg-gr-desc\')},null,\'群组已创建\')','primary')}<span class="sub">创建后可在“成员”中选择用户加入</span></div>${table(['群组','描述','成员数','创建时间','操作'],rows,'暂无群组')}</div><input type="hidden" id="pg-users-json" value="${J(users)}">`;
    }}
  ]);
  window.pgCreateUser = () => {
    modal('新建用户', `<div class="form-row"><div><label>用户名</label><input id="pg-u-name" autocomplete="off"></div><div><label>显示名称</label><input id="pg-u-display"></div><div><label>角色</label><select id="pg-u-role"><option value="user">普通用户</option><option value="admin">管理员</option><option value="operator">运维</option></select></div><div><label>初始密码（留空由系统邀请）</label><input id="pg-u-pass" type="password" autocomplete="new-password"></div><div><label>配额（字节，留空不限）</label><input id="pg-u-quota" type="number"></div></div><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ const q=val('pg-u-quota'); await api('/users',{method:'POST',body:{username:val('pg-u-name'),display_name:val('pg-u-display'),role:val('pg-u-role'),password:val('pg-u-pass')||null,quota_bytes:q?Number(q):null,create_home:true}}); closeModal(); toast('用户已创建','ok'); pgReload(); })">创建</button></div>`);
  };
  window.pgResetUser = async id => { if (!await uiConfirm('为该用户生成新的临时密码？旧密码立即失效，用户下次登录必须修改。')) return; run(async()=>{ const r = await api('/users/'+encodeURIComponent(id)+'/reset-password',{method:'POST'}); modal('临时密码已重置', `<p class="sub">仅显示一次，请通过安全渠道交给用户。</p><div class="kv"><div class="k">临时密码</div><div><span class="code">${E(String(r.temp_password||r.password||''))}</span></div></div>`); }); };
  window.pgGroupMembers = async (id,name) => {
    const [g, users] = await Promise.all([S('/groups/'+encodeURIComponent(id)), S('/users?page_size=200',{items:[]})]);
    const all = R(users).map(u=>`<option value="${E(u.id)}">${E(u.display_name||u.username)}（${E(u.username)}）</option>`).join('');
    modal('群组成员 · '+name, `<p class="sub">当前成员：${E((R(g).map(x=>x.username||x.user_id||x)).join('、'))||'无'}</p><label>添加成员</label><select id="pg-gm-user">${all}</select><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ const uid=val('pg-gm-user'); await api('/groups/${encodeURIComponent(id)}/members',{method:'POST',body:{user_id:uid}}); closeModal(); toast('成员已添加','ok'); pgReload(); })">添加</button></div>`);
  };

  const PG_TZ = ['Asia/Shanghai','UTC','Asia/Hong_Kong','Asia/Taipei','Asia/Tokyo','Asia/Seoul','Asia/Singapore','America/New_York','America/Los_Angeles','Europe/London','Europe/Paris'];
  window.pgEditPreferences = async () => {
    try {
      const r = await api('/account/preferences'); const p = (r && r.preferences) || r || {};
      const tz = p.timezone || 'Asia/Shanghai'; let zoneList = PG_TZ; try { if (typeof Intl.supportedValuesOf === 'function') zoneList = Intl.supportedValuesOf('timeZone'); } catch (_) {} const zones = [...new Set([tz, ...zoneList])];
      const sel = (v, cur) => String(v) === String(cur) ? ' selected' : '';
      modal('编辑界面偏好', `<div class="form-row"><div><label>界面语言</label><select id="pg-pf-locale"><option value="zh-CN"${sel('zh-CN',p.locale||'zh-CN')}>简体中文</option><option value="en-US"${sel('en-US',p.locale)}>English (US)</option></select></div><div><label>时区</label><select id="pg-pf-tz">${zones.map(z=>`<option value="${E(z)}"${sel(z,tz)}>${E(z)}</option>`).join('')}</select></div><div><label>主题</label><select id="pg-pf-theme"><option value="system"${sel('system',p.theme||'system')}>跟随系统</option><option value="light"${sel('light',p.theme)}>浅色</option><option value="dark"${sel('dark',p.theme)}>深色</option></select></div><div><label>每页显示条数</label><select id="pg-pf-pagesize"><option value="20"${sel(20,p.page_size||20)}>20</option><option value="50"${sel(50,p.page_size)}>50</option><option value="100"${sel(100,p.page_size)}>100</option></select></div></div><label class="check-line"><input type="checkbox" id="pg-pf-motion" ${p.reduce_motion?'checked':''}><span>减少界面动效</span></label><label class="check-line"><input type="checkbox" id="pg-pf-skip" ${p.storage_setup_skipped?'checked':''}><span>已完成存储初始化引导（跳过首次设置提醒）</span></label><div class="form-actions"><button class="btn primary" onclick="pgSavePreferences()">保存</button></div>`);
    } catch (e) { showErr(e); }
  };
  window.pgSavePreferences = () => run(async () => {
    const body = { locale: val('pg-pf-locale'), timezone: val('pg-pf-tz'), theme: val('pg-pf-theme'), reduce_motion: chk('pg-pf-motion'), page_size: Number(val('pg-pf-pagesize') || 20), storage_setup_skipped: chk('pg-pf-skip') };
    await api('/account/preferences', { method:'PUT', body }); if (window.linasSetLang) window.linasSetLang(body.locale); closeModal(); toast('界面偏好已保存', 'ok'); pgReload();
  });

  // ================= 目录与单点登录 =================
  define('directory', '目录与单点登录', '外部目录接入与 SSO 身份源分开配置、测试与同步。', [
    { label:'LDAP / AD 目录', render: async el => {
      const d = await S('/directory', {});
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>目录连接</h3>${B('配置目录','pgEditDirectory()','primary')}${B('立即同步','pgAct(\'POST\',\'/directory/sync\',{},\'从目录同步用户与群组？\',\'同步已触发\')')}${B('停用目录','pgAct(\'POST\',\'/directory/disable\',{},\'停用外部目录登录？\',\'已停用\')','danger')}</div>${d.configured?KV({配置状态:'已配置',目录类型:(d.kind==='ad'?'Active Directory':'LDAP'),服务器地址:d.uri,'基准 DN':d.base_dn,'绑定 DN':d.bind_dn,同步用户:d.synced_users??0,同步群组:d.synced_groups??0,最近同步:fmtDate(d.last_sync_at),最近测试:fmtDate(d.last_test_at)}):'<p class="sub">尚未配置外部目录。配置后需先测试连接，测试通过后 10 分钟内保存。</p>'}</div>`;
    }},
    { label:'SSO 身份源', render: async el => {
      const r = await S('/sso/providers',{items:[]}); const rows = R(r).map(p=>[E(p.name||p.id),E(p.issuer||'OIDC'),E(p.allowed_domains||'不限域'),p.enabled===false?tag('停用','warn'):tag('启用','ok'),fmtDate(p.created_at),`<div class="row-actions">${B('测试','pgAct(\'POST\',\'/sso/providers/'+encodeURIComponent(p.id)+'/test\',{},\'测试该身份源？\',\'测试通过\')')}${B('删除','pgAct(\'DELETE\',\'/sso/providers/'+encodeURIComponent(p.id)+'\',null,\'删除该身份源？\',\'已删除\')','sm danger')}</div>`]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>SSO 身份源</h3>${B('新建身份源','pgCreateSso()','primary')}</div>${table(['名称','Issuer','允许域','状态','创建时间','操作'],rows,'暂无 SSO 身份源')}</div>`;
    }}
  ]);

  window.pgDirRoleRow = (dn='', role='user') => `<div class="toolbar pg-dir-role-row" style="margin:4px 0"><input class="pg-dir-role-dn" placeholder="目录组 DN，例如 CN=ops,OU=Groups,DC=example,DC=com" value="${E(dn)}"><select class="pg-dir-role-val"><option value="user"${role!=='operator'?' selected':''}>普通用户</option><option value="operator"${role==='operator'?' selected':''}>运维</option></select><button class="btn sm danger" type="button" onclick="this.closest('.pg-dir-role-row').remove()">移除</button></div>`;
  window.pgDirRoleAdd = () => { const box = $('#pg-dir-roles'); if (box) box.insertAdjacentHTML('beforeend', pgDirRoleRow()); };
  window.pgEditDirectory = async () => {
    try {
      const d = await api('/directory').catch(() => ({})); const sel = (v, cur) => v === cur ? ' selected' : '';
      const rows = Object.entries(d.role_mappings || {}).map(([dn, role]) => pgDirRoleRow(dn, role)).join('');
      modal('配置 LDAP / AD 目录', `<div class="form-row"><div><label>目录类型</label><select id="pg-dir-kind"><option value="ldap"${sel('ldap',d.kind||'ldap')}>LDAP</option><option value="ad"${sel('ad',d.kind)}>Active Directory</option></select></div><div><label>服务器地址</label><input id="pg-dir-uri" placeholder="ldaps://ldap.example.com:636 或 ldap://...:389" value="${E(d.uri||'')}"></div></div><div class="form-row"><div><label>基准 DN</label><input id="pg-dir-base" placeholder="dc=example,dc=com" value="${E(d.base_dn||'')}"></div><div><label>绑定 DN</label><input id="pg-dir-bind" placeholder="cn=admin,dc=example,dc=com" value="${E(d.bind_dn||'')}"></div></div><div class="form-row"><div><label>绑定密码${d.configured?'（留空表示保持不变）':''}</label><input id="pg-dir-pass" type="password" autocomplete="new-password" placeholder="${d.configured?'已保存，留空不修改':'必填'}"></div><div><label>CA 证书（PEM，可空${d.has_ca?'；留空保持现有证书':''}）</label><textarea id="pg-dir-ca" rows="3" placeholder="-----BEGIN CERTIFICATE-----"></textarea></div></div><div class="form-row"><div><label>用户过滤（必须包含 {username}）</label><input id="pg-dir-uf" value="${E(d.user_filter||'(uid={username})')}"></div><div><label>组过滤</label><input id="pg-dir-gf" value="${E(d.group_filter||'(objectClass=groupOfNames)')}"></div></div><div class="form-row"><div><label>用户名属性</label><input id="pg-dir-ua" value="${E(d.username_attr||'uid')}"></div><div><label>显示名属性</label><input id="pg-dir-da" value="${E(d.display_name_attr||'displayName')}"></div><div><label>组成员属性</label><input id="pg-dir-ga" value="${E(d.group_member_attr||'member')}"></div></div><label>目录组角色映射（仅 Owner 可保存映射）</label><div id="pg-dir-roles">${rows}</div><button class="btn sm" type="button" onclick="pgDirRoleAdd()">添加角色映射</button><div id="pg-dir-result" class="sub" style="margin-top:8px"></div><div class="form-actions"><button class="btn" onclick="pgDirTest()">测试连接</button><button class="btn primary" onclick="pgDirSave()">保存配置</button></div>`);
    } catch (e) { showErr(e); }
  };
  window.pgDirPayload = () => {
    const body = { kind: val('pg-dir-kind'), uri: val('pg-dir-uri'), base_dn: val('pg-dir-base'), bind_dn: val('pg-dir-bind') };
    const pw = $('#pg-dir-pass')?.value || ''; if (pw) body.bind_password = pw;
    const ca = $('#pg-dir-ca')?.value || ''; if (ca.trim()) body.ca_pem = ca;
    const uf = val('pg-dir-uf'), gf = val('pg-dir-gf'), ua = val('pg-dir-ua'), da = val('pg-dir-da'), ga = val('pg-dir-ga');
    if (uf) body.user_filter = uf; if (gf) body.group_filter = gf; if (ua) body.username_attr = ua; if (da) body.display_name_attr = da; if (ga) body.group_member_attr = ga;
    const roles = {}; document.querySelectorAll('.pg-dir-role-row').forEach(row => { const dn = row.querySelector('.pg-dir-role-dn')?.value.trim(); const role = row.querySelector('.pg-dir-role-val')?.value; if (dn) roles[dn] = role; }); body.role_mappings = roles;
    return body;
  };
  window.pgDirTest = () => run(async () => {
    const r = await api('/directory/test', { method:'POST', body: pgDirPayload() });
    const res = r.result || {}; const box = $('#pg-dir-result'); if (box) box.textContent = `连接测试通过：发现 ${res.users_found ?? 0} 个用户、${res.groups_found ?? 0} 个组，耗时 ${res.latency_ms ?? '-'} ms`;
    toast('目录连接测试通过，请在 10 分钟内保存', 'ok');
  });
  window.pgDirSave = () => run(async () => {
    await api('/directory', { method:'PUT', body: pgDirPayload() }); closeModal(); toast('目录配置已保存', 'ok'); pgReload();
  });

  window.pgCreateSso = () => modal('新建 SSO 身份源（OIDC）', `<label>名称</label><input id="pg-sso-name" placeholder="企业统一登录" maxlength="64"><label>Issuer（公网 HTTPS 地址）</label><input id="pg-sso-issuer" placeholder="https://sso.example.com"><div class="form-row"><div><label>Client ID</label><input id="pg-sso-cid" autocomplete="off"></div><div><label>Client Secret</label><input id="pg-sso-secret" type="password" autocomplete="new-password"></div></div><label>Scopes（空格分隔，必须包含 openid）</label><input id="pg-sso-scopes" value="openid profile email"><label>允许的邮箱域（逗号分隔，可空表示不限制）</label><input id="pg-sso-domains" placeholder="example.com,corp.example.com"><label class="check-line"><input type="checkbox" id="pg-sso-enabled" checked><span>启用该身份源</span></label><label class="check-line"><input type="checkbox" id="pg-sso-auto"><span>首次登录自动创建账户</span></label><div class="form-actions"><button class="btn primary" onclick="pgSaveSso()">创建</button></div>`);
  window.pgSaveSso = () => run(async () => {
    const scopes = val('pg-sso-scopes'); if (!scopes.split(/\s+/).includes('openid')) throw new Error('Scopes 必须包含 openid');
    await api('/sso/providers', { method:'POST', body:{ name:val('pg-sso-name'), issuer:val('pg-sso-issuer'), client_id:val('pg-sso-cid'), client_secret:val('pg-sso-secret'), scopes, enabled:chk('pg-sso-enabled'), auto_provision:chk('pg-sso-auto'), allowed_domains:val('pg-sso-domains') } });
    closeModal(); toast('SSO 身份源已创建', 'ok'); pgReload();
  });

  // ================= 安全中心 =================
  define('security', '安全中心', '入侵事件、病毒扫描、隔离区、令牌、Webhook 与系统日志逐页管理。', [
    { label:'安全总览', render: async el => { const o = await S('/security/overview'); el.innerHTML = `<div class="card"><h3>安全总览</h3>${KV(o)}${PRE('完整概览',o)}</div>`; }},
    { label:'入侵与封禁', render: async el => {
      const r = await S('/security/incidents',{items:[]}); const rows = R(r).map(x=>[fmtDate(x.created_at),E(enumCn(x.kind||x.type||'unknown')),tag(enumCn(x.severity||'unknown'),['critical','fatal','high'].includes(x.severity)?'err':'warn'),E(x.source_ip||x.ip||'-'),E(x.summary||x.message||'-'),stateTag(x.state||x.status||'open'),`<div class="row-actions">${B('确认','pgAct(\'POST\',\'/security/incidents/'+encodeURIComponent(x.id)+'/ack\',{},\'确认该事件？\',\'已确认\')')}${B('解决','pgAct(\'POST\',\'/security/incidents/'+encodeURIComponent(x.id)+'/resolve\',{},\'标记为已解决？\',\'已解决\')')}${B('封禁 IP','pgAct(\'POST\',\'/security/incidents/'+encodeURIComponent(x.id)+'/ban\',{},\'封禁关联来源 IP？\',\'已封禁\')','sm danger')}${B('注销用户会话','pgAct(\'POST\',\'/security/incidents/'+encodeURIComponent(x.id)+'/revoke-user\',{},\'注销关联用户的全部会话？\',\'已注销\')','sm danger')}</div>`]);
      el.innerHTML = `<div class="card"><h3>安全事件</h3>${table(['时间','类型','级别','来源','摘要','状态','操作'],rows,'暂无安全事件')}</div>`;
    }},
    { label:'病毒扫描', render: async el => {
      const r = await S('/security/scans',{}); const rows = R(r).map(x=>[fmtDate(x.created_at||x.started_at),E(x.path||x.target||'-'),stateTag(x.state||x.status),E(x.infected??x.threats??0),fmtDate(x.finished_at)]);
      el.innerHTML = `<div class="card"><h3>发起扫描</h3><div class="toolbar"><input id="pg-scan-path" placeholder="数据集内扫描路径（如 /photos 或 /）"><select id="pg-scan-type"><option value="quick">快速扫描</option><option value="full">全量扫描</option></select>${B('开始扫描','pgAct(\'POST\',\'/security/scans\',{path:val(\'pg-scan-path\')||\'/\',type:val(\'pg-scan-type\')},null,\'扫描已开始\')','primary')}</div></div><div class="card" style="margin-top:14px"><h3>扫描记录</h3>${table(['开始时间','路径','状态','威胁数','完成时间'],rows,'暂无扫描记录')}</div>`;
    }},
    { label:'ClamAV 与隔离区', render: async el => {
      const c = await S('/security/clamav',{}); const q = R(c.quarantine || await S('/security/clamav',{})).length ? R(c.quarantine) : [];
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>ClamAV 引擎</h3>${B('更新病毒库','pgAct(\'POST\',\'/security/clamav/update\',{},\'立即更新 ClamAV 病毒库？\',\'病毒库已更新\')')}</div>${KV(c)}${PRE('引擎详情',c)}</div><div class="card" style="margin-top:14px"><h3>隔离文件</h3>${table(['时间','原路径','威胁','操作'],q.map(x=>[fmtDate(x.quarantined_at||x.created_at),E(x.original_path||x.path||'-'),E(x.threat_name||x.signature||'-'),`<div class="row-actions">${B('恢复','pgAct(\'POST\',\'/security/quarantine/'+encodeURIComponent(x.id)+'/restore\',{},\'恢复该隔离文件？\',\'已恢复\')')}${B('删除','pgAct(\'DELETE\',\'/security/quarantine/'+encodeURIComponent(x.id)+'\',null,\'永久删除该隔离文件？\',\'已删除\')','sm danger')}</div>`]),'暂无隔离文件')}</div>`;
    }},
    { label:'API 令牌', render: async el => {
      const r = await S('/security/tokens',{items:[]}); const rows = R(r).map(t=>[E(t.name),E((t.scopes||[]).join(', ')||t.scope||'-'),fmtDate(t.created_at),t.last_used_at?fmtDate(t.last_used_at):'从未',fmtDate(t.expires_at),B('吊销','pgAct(\'DELETE\',\'/security/tokens/'+encodeURIComponent(t.id)+'\',null,\'吊销该 API 令牌？该操作不可恢复。\',\'令牌已吊销\')','sm danger')]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>API 令牌</h3>${B('新建令牌','pgCreateToken()','primary')}</div>${table(['名称','权限','创建时间','最近使用','过期时间','操作'],rows,'暂无 API 令牌')}</div>`;
    }},
    { label:'Webhook', render: async el => {
      const r = await S('/security/webhooks',{items:[]}); const rows = R(r).map(w=>[E(w.name||'-'),E(w.url||'-'),p2tag(w.enabled),fmtDate(w.created_at),`<div class="row-actions">${B('测试','pgAct(\'POST\',\'/security/webhooks/'+encodeURIComponent(w.id)+'/test\',{},\'发送测试事件？\',\'测试已发送\')')}${B('删除','pgAct(\'DELETE\',\'/security/webhooks/'+encodeURIComponent(w.id)+'\',null,\'删除该 Webhook？\',\'已删除\')','sm danger')}</div>`]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>安全事件 Webhook</h3>${B('新建安全 Webhook','pgCreateSecWebhook()','primary')}</div>${table(['名称','URL','状态','创建时间','操作'],rows,'暂无 Webhook')}</div>`;
    }},
    { label:'SSH 服务', render: async el => {
      const s = await S('/security/ssh',{}); el.innerHTML = `<div class="card"><div class="toolbar"><h3>SSH 服务配置</h3>${B('编辑 SSH 配置','pgEditSshConfig()','primary')}</div>${KV({服务状态:s.service_state||'未知',启用:s.enabled?'是':'否',端口:s.port??22,密码登录:s.password_authentication?'允许':'仅公钥',配置文件:s.config_path||'-'})}</div>`;
    }},
    { label:'远程 Syslog', render: async el => {
      const s = await S('/security/syslog',{}); const c = s.settings || s || {}; el.innerHTML = `<div class="card"><div class="toolbar"><h3>Syslog 外发</h3>${B('发送测试日志','pgAct(\'POST\',\'/security/syslog/test\',{},\'向远端 Syslog 发送测试消息？\',\'测试日志已发送\')')}${B('编辑 Syslog 配置','pgEditSyslogConfig()','primary')}</div>${KV({启用:c.enabled?'是':'否',服务器:c.host||'未配置',端口:c.port??514,协议:(c.protocol||'udp').toUpperCase(),设备类型:c.facility||'local0',日志格式:(c.format||'rfc5424')})}</div>`;
    }}
  ]);
  const p2tag = (en) => en === false ? tag('停用','warn') : tag('启用','ok');
  window.pgShowTokenCreated = () => { const r=window._pgTokenResult||{}; modal('API 令牌已创建', `<p>${tag('请立即保存','warn')} 令牌明文仅显示一次：</p><pre class="code" style="white-space:pre-wrap">${esc(r.token||r.api_token||'')}</pre><div class="form-actions"><button class="btn primary" onclick="closeModal();pgReload()">已保存</button></div>`); };
  window.pgCreateToken = () => modal('新建 API 令牌', `<label>名称</label><input id="pg-tk-tname" placeholder="自动化脚本" maxlength="64"><label>权限范围（逗号分隔；留空使用当前账户全部权限）</label><input id="pg-tk-tscopes" placeholder="files.read, storage.read"><label>到期时间（可选）</label><input id="pg-tk-texp" type="datetime-local"><p class="sub">令牌明文只在创建成功后显示一次，请妥善保存。</p><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ const scopes=val('pg-tk-tscopes').split(/[\s,，]+/).filter(Boolean); const exp=val('pg-tk-texp'); const r=await api('/security/tokens',{method:'POST',body:{name:val('pg-tk-tname'),scopes,expires_at:exp?new Date(exp).toISOString():null}}); window._pgTokenResult=r; closeModal(); pgShowTokenCreated(); })">创建</button></div>`);
  window.pgCreateSecWebhook = () => modal('新建安全事件 Webhook', `<label>名称</label><input id="pg-sw-name" placeholder="安全告警推送" maxlength="64"><label>HTTPS Webhook 地址</label><input id="pg-sw-url" placeholder="https://hooks.example.com/security"><label>签名密钥（8–256 字符）</label><input id="pg-sw-secret" type="password" autocomplete="new-password"><label>订阅事件（逗号分隔）</label><input id="pg-sw-events" value="alert.created, backup.failed, security.login_failed"><p class="sub">安全事件 Webhook 使用 HMAC 签名，事件名称须为服务端支持的类型。</p><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ await api('/security/webhooks',{method:'POST',body:{name:val('pg-sw-name'),url:val('pg-sw-url'),secret:val('pg-sw-secret'),events:val('pg-sw-events').split(/[\s,，]+/).filter(Boolean),enabled:true}}); closeModal(); toast('安全 Webhook 已创建','ok'); pgReload(); })">创建</button></div>`);
  window.pgCreateAppRepo = () => modal('新增应用仓库', `<label>仓库名称</label><input id="pg-ar-name" placeholder="团队应用仓库" maxlength="64"><label>HTTPS 仓库地址</label><input id="pg-ar-url" placeholder="https://apps.example.com/index.json"><label>签名公钥（PEM，PUBLIC KEY）</label><textarea id="pg-ar-pub" rows="6" placeholder="-----BEGIN PUBLIC KEY-----&#10;...&#10;-----END PUBLIC KEY-----"></textarea><p class="sub">自定义仓库必须提供发布者签名公钥；提交后需要再次确认系统计算出的公钥指纹。</p><div class="form-actions"><button class="btn primary" onclick="pgSubmitAppRepo()">下一步：确认指纹</button></div>`);
  window.pgSubmitAppRepo = () => run(async()=>{ const body={name:val('pg-ar-name'),url:val('pg-ar-url'),pubkey_pem:$('#pg-ar-pub').value}; const res=await api('/apps/repositories',{method:'POST',body,raw:true}); let d={}; try{d=await res.json();}catch(_){} if(res.status===422 && d.code==='LINAS-REPO-FINGERPRINT'){ const m=String(d.detail||'').match(/(?:[0-9A-Fa-f]{2}:){15,}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{16,}:[0-9A-Fa-f]{16,}|[0-9A-Fa-f]{32,}/); if(!m){ throw new Error('服务端未返回可确认的公钥指纹'); } const fp=m[0]; window._pgRepoDraft=body; closeModal(); modal('确认应用仓库公钥指纹', `<p>请核对仓库发布方提供的公钥指纹：</p><pre class="code" style="white-space:pre-wrap">${esc(fp)}</pre><label class="check-line"><input type="checkbox" id="pg-ar-confirm"><span>我已通过可信渠道核对以上指纹</span></label><div class="form-actions"><button class="btn primary" onclick="pgConfirmAppRepo(${js(fp)})">确认并创建</button></div>`); return; } if(!res.ok){ throw new Error(errText(d)); } closeModal(); toast('应用仓库已创建','ok'); pgReload(); });
  window.pgConfirmAppRepo = fp => run(async()=>{ if(!chk('pg-ar-confirm')) throw new Error('请先勾选确认指纹'); await api('/apps/repositories',{method:'POST',body:{...window._pgRepoDraft,confirmed_fingerprint:fp}}); closeModal(); toast('应用仓库已创建','ok'); pgReload(); });
  window.pgEditDeviceName = current => modal('修改设备名称', `<label>设备名称（1–64 字符）</label><input id="pg-dn-val" value="${esc(current||'')}" maxlength="64"><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ await api('/settings/device-name',{method:'PATCH',body:{device_name:val('pg-dn-val')}}); closeModal(); toast('设备名称已更新','ok'); pgReload(); })">保存</button></div>`);
  window.pgEditLocale = current => modal('修改界面语言', `<label>界面语言</label><select id="pg-loc-val"><option value="zh-CN" ${current==='en-US'?'':'selected'}>简体中文（zh-CN）</option><option value="en-US" ${current==='en-US'?'selected':''}>English（en-US）</option></select><p class="sub">当前支持简体中文与英文；保存后对应账户与系统默认语言使用所选值。</p><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ await api('/settings/locale',{method:'PUT',body:{locale:val('pg-loc-val')}}); if (window.linasSetLang) window.linasSetLang(val('pg-loc-val')); closeModal(); toast('语言设置已更新','ok'); pgReload(); })">保存</button></div>`);
  window.pgEditTimezone = current => modal('修改时区', `<label>IANA 时区</label><input id="pg-tz-val" value="${esc(current||'Asia/Shanghai')}" list="pg-tz-list"><datalist id="pg-tz-list"><option value="Asia/Shanghai"><option value="Asia/Hong_Kong"><option value="Asia/Taipei"><option value="Asia/Tokyo"><option value="UTC"></datalist><p class="sub">使用系统 tzdata 中的 IANA 时区名称，如 Asia/Shanghai。</p><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ await api('/settings/timezone',{method:'PUT',body:{timezone:val('pg-tz-val')}}); closeModal(); toast('时区已更新','ok'); pgReload(); })">保存</button></div>`);
  window.pgSetSystemTime = () => modal('设置系统时间', `<label>新的系统时间</label><input id="pg-st-val" type="datetime-local"><p class="sub">时间将转换为 RFC 3339 UTC 提交；如果已开启 NTP，设置后 NTP 可能再次校正时间。</p><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ const v=val('pg-st-val'); if(!v) throw new Error('请选择系统时间'); await api('/system/time',{method:'PUT',body:{utc_time:new Date(v).toISOString()}}); closeModal(); toast('系统时间已设置','ok'); pgReload(); })">保存</button></div>`);
  window.pgEditNtp = ntp => modal('修改 NTP 配置', `<label class="check-line"><input type="checkbox" id="pg-ntp-en" ${ntp&&ntp.enabled!==false?'checked':''}><span>启用 NTP 自动校时</span></label><label>NTP 服务器（每行一个，至少一个合法域名）</label><textarea id="pg-ntp-servers" rows="4">${esc(((ntp&&ntp.servers)||['ntp.aliyun.com','ntp.tencent.com','pool.ntp.org']).join('\n'))}</textarea><p class="sub">中国大陆推荐使用 ntp.aliyun.com、ntp.tencent.com；需填写含点的合法主机名。</p><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ const servers=($('#pg-ntp-servers').value||'').split(/\n|,/).map(x=>x.trim()).filter(Boolean); await api('/settings/ntp',{method:'PUT',body:{enabled:chk('pg-ntp-en'),servers}}); closeModal(); toast('NTP 配置已保存','ok'); pgReload(); })">保存</button></div>`);

  // ================= 审计 =================
  define('audit', '审计中心', '审计事件检索、链式校验与导出；保留期限与基线检查在“能力与治理 → 审计导出与保留”。', [
    { label:'审计事件', render: async el => {
      const r = await S('/audit/events?limit=200',{items:[]}); const rows = R(r).map(e=>[fmtDate(e.created_at||e.at),E(e.actor_name||e.username||e.user_id||'-'),E(enumCn(e.action)),E(enumCn(e.resource_type||e.resource||'-')),E(e.resource_id||e.target||'-'),e.outcome==='success'?tag('成功','ok'):(e.outcome?tag(e.outcome,'warn'):'-')]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>审计事件</h3><a class="btn sm" href="/api/v1/audit/export?format=csv&limit=100000" target="_blank">导出 CSV</a><a class="btn sm" href="/api/v1/audit/export?format=json&limit=100000" target="_blank">导出 JSON</a></div>${table(['时间','操作者','动作','资源类型','资源 ID','结果'],rows,'暂无审计事件')}</div>`;
    }},
    { label:'完整性校验', render: async el => {
      const v = await S('/audit/verify',{}); el.innerHTML = `<div class="card"><h3>审计链校验</h3>${KV(v)}${PRE('完整校验结果',v)}</div>`;
    }}
  ]);

  window.pgEditSshConfig = async () => {
    try {
      const s = await api('/security/ssh').catch(()=>({}));
      modal('编辑 SSH 配置', `<label class="check-line"><input type="checkbox" id="pg-ssh-en" ${s.enabled?'checked':''}><span>启用 SSH 服务</span></label><label>监听端口（1–65535）</label><input id="pg-ssh-port" type="number" min="1" max="65535" value="${E(s.port??22)}"><label class="check-line"><input type="checkbox" id="pg-ssh-pw" ${s.password_authentication?'checked':''}><span>允许密码登录（关闭后仅允许 SSH 公钥）</span></label><p class="sub">root 登录始终禁用；SSH 公钥与访问规则在“远程连接与 SSH → SSH 访问控制”中维护。</p><div class="form-actions"><button class="btn primary" onclick="pgSaveSshConfig()">保存</button></div>`);
    } catch (e) { showErr(e); }
  };
  window.pgSaveSshConfig = () => run(async () => {
    const port = Number(val('pg-ssh-port')); if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('端口必须为 1–65535');
    await api('/security/ssh', { method:'PUT', body:{ enabled:chk('pg-ssh-en'), port, password_authentication:chk('pg-ssh-pw') } }); closeModal(); toast('SSH 配置已保存', 'ok'); pgReload();
  });
  window.pgEditSyslogConfig = async () => {
    try {
      const r = await api('/security/syslog').catch(()=>({})); const c = r.settings || r || {}; const sel = (v, cur) => String(v) === String(cur) ? ' selected' : '';
      const fac = ['local0','local1','local2','local3','local4','local5','local6','local7'];
      modal('编辑 Syslog 外发配置', `<label class="check-line"><input type="checkbox" id="pg-sl-en" ${c.enabled?'checked':''}><span>启用远端 Syslog 外发</span></label><label>服务器地址</label><input id="pg-sl-host" value="${E(c.host||'')}" placeholder="192.168.1.20 或 syslog.example.com"><div class="form-row"><div><label>端口</label><input id="pg-sl-port" type="number" min="1" max="65535" value="${E(c.port??514)}"></div><div><label>传输协议</label><select id="pg-sl-proto"><option value="udp"${sel('udp',c.protocol||'udp')}>UDP</option><option value="tcp"${sel('tcp',c.protocol)}>TCP</option></select></div><div><label>Facility</label><select id="pg-sl-fac">${fac.map(f=>`<option value="${f}"${sel(f,c.facility||'local0')}>${f}</option>`).join('')}</select></div><div><label>日志格式</label><select id="pg-sl-fmt"><option value="rfc5424"${sel('rfc5424',c.format||'rfc5424')}>RFC 5424</option><option value="rfc3164"${sel('rfc3164',c.format)}>RFC 3164</option></select></div></div><div class="form-actions"><button class="btn primary" onclick="pgSaveSyslogConfig()">保存</button></div>`);
    } catch (e) { showErr(e); }
  };
  window.pgSaveSyslogConfig = () => run(async () => {
    await api('/security/syslog', { method:'PUT', body:{ enabled:chk('pg-sl-en'), host:val('pg-sl-host'), port:Number(val('pg-sl-port')||514), protocol:val('pg-sl-proto'), facility:val('pg-sl-fac'), format:val('pg-sl-fmt') } }); closeModal(); toast('Syslog 配置已保存', 'ok'); pgReload();
  });

  // ================= 硬件 =================
  define('hardware', '硬件监控', '温度传感器、GPU、UPS 与磁盘电源策略逐页查看与控制，避免把不同硬件能力堆到同一屏。', [
    { label:'传感器', render: async el => { const s = await S('/system/sensors',{}); el.innerHTML = `<div class="card"><h3>温度与风扇传感器</h3>${KV(s)}${PRE('传感器原始数据',s)}</div>`; }},
    { label:'GPU 设备', render: async el => { const g = await S('/system/gpus',{}); el.innerHTML = `<div class="card"><div class="toolbar"><h3>GPU 概览</h3>${B('进入加速器管理','openView(\'gaps\',\'accelerators\')')}</div>${KV(g)}${PRE('GPU 详情',g)}</div>`; }},
    { label:'UPS', render: async el => {
      const u = await S('/system/ups',{}); const rows = R(u).map(x=>[E(x.id||x.name),E(x.name||'-'),E(enumCn(x.state||x.status||'-')),x.battery_percent!=null?x.battery_percent+'%':'-',x.load_percent!=null?x.load_percent+'%':'-',`<div class="row-actions">${B('测试','pgAct(\'POST\',\'/system/ups/'+encodeURIComponent(x.id)+'/test\',{simulate_on_battery:true},\'模拟断电测试 UPS 联动？\',\'测试已触发\')')}${B('编辑策略','pgEditUps('+js(String(x.id))+')')}</div>`]);
      el.innerHTML = `<div class="card"><h3>UPS 状态</h3>${table(['ID','名称','状态','电量','负载','操作'],rows,'未检测到 UPS')}${PRE('完整 UPS 数据',u)}</div>`;
    }},
    { label:'磁盘电源与休眠', render: async el => {
      const p = await S('/storage/disk-power',{}); const rows = R(p).map(d=>[E(d.disk||d.device||d.name),E(d.state||d.power_mode||'ACTIVE'),E(d.spindown_minutes??'-'),E(d.apm_level??'-'),`<div class="row-actions">${B('编辑','pgDiskPower('+js(String(d.disk||d.device||d.name))+')')}${B('立即休眠','pgAct(\'POST\',\'/storage/disk-power/'+encodeURIComponent(d.disk||d.device||d.name)+'/sleep\',{},\'让该磁盘立即休眠？\',\'已发送休眠指令\')')}${B('唤醒','pgAct(\'POST\',\'/storage/disk-power/'+encodeURIComponent(d.disk||d.device||d.name)+'/wake\',{},\'唤醒该磁盘？\',\'已唤醒\')')}</div>`]);
      el.innerHTML = `<div class="card"><h3>磁盘电源管理</h3>${table(['磁盘','电源状态','空闲休眠分钟','APM','操作'],rows,'暂无磁盘电源数据')}</div>`;
    }},
    { label:'电源操作', render: async el => {
      el.innerHTML = `<div class="card"><h3>重启 / 关机</h3><p class="sub">仅 Owner 可执行；操作会立即影响所有服务，请先确认无进行中的备份、校验或虚拟机任务。</p><div class="form-row"><div><label>操作</label><select id="pg-pw-act"><option value="reboot">重启</option><option value="poweroff">关机</option></select></div><div><label>确认文本（输入 REBOOT 或 POWEROFF）</label><input id="pg-pw-confirm" autocomplete="off"></div></div><div class="form-actions"><button class="btn danger" onclick="run(async()=>{ const a=val('pg-pw-act'); await api('/system/power',{method:'POST',body:{action:a,confirm:val('pg-pw-confirm')}}); toast(a==='reboot'?'已请求重启':'已请求关机','ok'); })">执行</button></div></div>`;
    }}
  ]);
  window.pgEditUps = async id => {
    try {
      const r = await api('/system/ups'); const u = list(r).find(x => String(x.id) === String(id)) || { id };
      const sel = (v, cur) => v === cur ? ' selected' : ''; const drivers = ['usbhid-ups','nutdrv_qx','blazer_usb','blazer_ser','apcupsd-ups'];
      modal('UPS 策略 · ' + (u.name || id), `<div class="form-row"><div><label>名称</label><input id="pg-ups-name" maxlength="64" value="${E(u.name||'UPS')}"></div><div><label>数据来源</label><select id="pg-ups-source"><option value="sysfs"${sel('sysfs',u.source||'sysfs')}>内核 sysfs（USB HID）</option><option value="nut"${sel('nut',u.source)}>NUT 驱动</option></select></div></div><div class="form-row"><div><label>NUT UPS 名称（NUT 模式必填）</label><input id="pg-ups-nut-name" maxlength="32" value="${E(u.nut_name||'')}" placeholder="ups"></div><div><label>NUT 驱动</label><select id="pg-ups-nut-driver">${drivers.map(d=>`<option value="${d}"${sel(d,u.nut_driver||'usbhid-ups')}>${d}</option>`).join('')}</select></div></div><label class="check-line"><input type="checkbox" id="pg-ups-shutdown" ${u.shutdown_on_battery!==false?'checked':''}><span>市电中断后自动关机</span></label><div class="form-row"><div><label>断电后等待关机（分钟，1–1440）</label><input id="pg-ups-min" type="number" min="1" max="1440" value="${E(u.shutdown_after_minutes??5)}"></div><div><label>电量低于（%，5–95）</label><input id="pg-ups-pct" type="number" min="5" max="95" value="${E(u.shutdown_at_percent??30)}"></div></div><div class="form-actions"><button class="btn primary" onclick="pgSaveUps(${js(String(id))})">保存策略</button></div>`);
    } catch (e) { showErr(e); }
  };
  window.pgSaveUps = id => run(async () => {
    const source = val('pg-ups-source');
    const body = { name:val('pg-ups-name'), source, shutdown_on_battery:chk('pg-ups-shutdown'), shutdown_after_minutes:Number(val('pg-ups-min')), shutdown_at_percent:Number(val('pg-ups-pct')) };
    if (source === 'nut') { body.nut_name = val('pg-ups-nut-name'); body.nut_driver = val('pg-ups-nut-driver'); }
    await api('/system/ups/'+encodeURIComponent(id), { method:'PUT', body }); closeModal(); toast('UPS 策略已保存', 'ok'); pgReload();
  });
  window.pgDiskPower = async disk => {
    try {
      const p = await api('/storage/disk-power').catch(()=>({})); const row = list(p).find(d => String(d.disk || d.device || d.name) === String(disk)) || {};
      modal('磁盘电源策略 · ' + disk, `<p class="sub">空闲休眠设为 0 表示不休眠；APM 留空表示不设置。</p><div class="form-row"><div><label>空闲休眠时间（分钟，0–1440）</label><input id="pg-dp-min" type="number" min="0" max="1440" value="${E(row.spindown_minutes??20)}"></div><div><label>APM 级别（1–255，可空）</label><input id="pg-dp-apm" type="number" min="1" max="255" value="${row.apm_level!=null?E(row.apm_level):''}" placeholder="留空表示不设置"></div></div><div class="form-actions"><button class="btn primary" onclick="pgSaveDiskPower(${js(String(disk))})">保存策略</button></div>`);
    } catch (e) { showErr(e); }
  };
  window.pgSaveDiskPower = disk => run(async () => {
    const min = Number(val('pg-dp-min')); const apmRaw = val('pg-dp-apm');
    if (!Number.isInteger(min) || min < 0 || min > 1440) throw new Error('空闲休眠时间必须为 0–1440 的整数');
    let apm = null; if (apmRaw !== '') { apm = Number(apmRaw); if (!Number.isInteger(apm) || apm < 1 || apm > 255) throw new Error('APM 级别必须为 1–255 的整数'); }
    await api('/storage/disk-power/'+encodeURIComponent(disk), { method:'PUT', body:{ spindown_minutes:min, apm_level:apm } }); closeModal(); toast('磁盘电源策略已保存', 'ok'); pgReload();
  });
  window.openView = (v, gapPage) => {
    if (gapPage && typeof window.gapSetInitial === 'function') gapSetInitial(gapPage);
    if (APP_MODE) { const u = new URL(location.href); u.searchParams.set('app', v); u.hash = '#/'+v; location.href = u.toString(); return; }
    go(v);
  };

  // ================= 挂载管理 =================
  define('mounts', '挂载管理', '外接存储热插拔挂载与远程挂载（SMB/NFS/WebDAV）分页管理。', [
    { label:'外接存储', render: async el => {
      const r = await S('/storage/external',{devices:[],mounts:[]});
      const mounts = list(r, ['mounts']); const devices = list(r, ['devices']);
      const savedDev = new Set(mounts.map(m => m.device));
      const rows = mounts.map(x=>[E(x.device||'-'),E(x.label||'-'),E(x.fs_type||'-'),x.mounted?tag('已挂载','ok'):tag('未挂载','warn'),E(x.mount_path||'-'),x.auto_mount?tag('已开启','ok'):tag('未开启','warn'),`<div class="row-actions">${B(x.auto_mount?'关闭自动挂载':'开启自动挂载','pgSetExternalAuto('+js(String(x.mount_path||''))+','+(!x.auto_mount)+')')}${B(x.mounted?'卸载':'挂载','pgToggleExternal('+js(String(x.mount_path||''))+','+js(String(x.device||''))+','+String(!!x.mounted)+','+String(!!x.readonly)+','+String(!!x.auto_mount)+')','sm')}</div>`]);
      const devRows = devices.filter(d=>!savedDev.has(d.device)).map(d=>[E(d.device||'-'),E(d.label||'-'),E(d.fs_type||'未识别'),fmtBytes(d.size_bytes||0),d.mountpoint?tag('已挂载','ok'):tag('未挂载','warn'),`<div class="row-actions">${B('挂载并记录','pgAct(\'POST\',\'/storage/external/mount\',{device:'+js(String(d.device||''))+'},\'挂载该外接设备并保存挂载记录？\',\'已挂载\')','sm primary')}</div>`]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>外接存储</h3><button class="btn sm" onclick="pgScanExternal()">重新扫描</button></div>${table(['设备','标签','文件系统','状态','挂载点','自动挂载','操作'],rows,'暂无外接存储挂载记录')}<p class="sub">自动挂载在设备重新接入时生效；手动卸载后需重新接入或重新开启自动挂载才会自动挂载。</p></div><div class="card" style="margin-top:14px"><h3>已发现设备</h3>${table(['设备','标签','文件系统','容量','状态','操作'],devRows,'没有未记录的外接设备')}</div>`;
    }},
    { label:'远程挂载', render: async el => {
      const r = await S('/storage/remote-mounts',{items:[]}); const rows = R(r).map(x=>[E(x.name),E(x.protocol),`<span class="code">${E(x.source)}</span>`,E(x.mount_path||'-'),x.mounted?tag('已挂载','ok'):tag('未挂载','warn'),`<div class="row-actions">${B(x.mounted?'卸载':'挂载','pgAct(\'POST\',\'/storage/remote-mounts/'+encodeURIComponent(x.id)+(x.mounted?'/unmount':'/mount')+'\',{},\'确认切换该远程挂载？\',\'操作完成\')')}${B('删除','pgAct(\'DELETE\',\'/storage/remote-mounts/'+encodeURIComponent(x.id)+'\',null,\'删除该远程挂载配置？\',\'已删除\')','sm danger')}</div>`]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>远程挂载</h3>${B('新增远程挂载','pgCreateRemoteMount()','primary')}</div>${table(['名称','协议','来源','挂载点','状态','操作'],rows,'暂无远程挂载')}</div>`;
    }}
  ]);
  window.pgScanExternal = () => run(async()=>{ await api('/storage/external'); toast('扫描完成','ok'); pgReload(); });
  window.pgSetExternalAuto = (mountPath, auto) => run(async()=>{ await api('/storage/external/auto-mount',{method:'PUT',body:{mount_path:mountPath,auto_mount:!!auto}}); toast(auto?'已开启自动挂载':'已关闭自动挂载','ok'); pgReload(); });
  window.pgToggleExternal = (mountPath, device, mounted, readonly, auto) => run(async()=>{
    if (mounted) { if (!await uiConfirm('确认卸载外接设备 '+mountPath+'？')) return; await api('/storage/external/unmount',{method:'POST',body:{mount_path:mountPath}}); toast('外接设备已卸载','ok'); }
    else { const name=String(mountPath||'').split('/').filter(Boolean).pop()||''; if (!await uiConfirm('确认将 '+device+' 挂载到 '+mountPath+'？')) return; if (!name) throw new Error('挂载点名称无效'); await api('/storage/external/mount',{method:'POST',body:{device, mount_path:name, readonly:!!readonly, auto_mount:!!auto}}); toast('外接设备已挂载','ok'); }
    pgReload();
  });
  window.pgCreateRemoteMount = () => modal('新增远程挂载', `<div class="form-row"><div><label>名称</label><input id="pg-rm-name" placeholder="nas-share"></div><div><label>协议</label><select id="pg-rm-proto"><option value="smb">SMB / CIFS</option><option value="nfs">NFS</option></select></div><div><label>来源</label><input id="pg-rm-src" placeholder="//192.168.1.10/share 或 192.168.1.10:/export"></div><div><label>用户名（可空）</label><input id="pg-rm-user" autocomplete="off"></div><div><label>密码（可空）</label><input id="pg-rm-pass" type="password" autocomplete="new-password"></div><div><label>挂载选项（可空）</label><input id="pg-rm-opts" placeholder="vers=3.0"></div></div><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ await api('/storage/remote-mounts',{method:'POST',body:{name:val('pg-rm-name'),protocol:val('pg-rm-proto'),source:val('pg-rm-src'),username:val('pg-rm-user'),password:val('pg-rm-pass')||null,options:val('pg-rm-opts'),mount_now:true}}); closeModal(); toast('远程挂载已创建','ok'); pgReload(); })">创建并挂载</button></div>`);

  // ================= 文件版本与同步 =================
  define('versions', '文件版本与同步任务', '文件历史版本与本地目录同步任务分别管理。', [
    { label:'文件历史版本', render: async el => {
      const r = await S('/files/versions',{items:[]}); const rows = R(r).slice(0,200).map(v=>[fmtDate(v.created_at),E(v.path),fmtBytes(v.size_bytes||0),E(v.dataset_id||'-'),`<div class="row-actions">${B('恢复','pgAct(\'POST\',\'/files/versions/'+encodeURIComponent(v.id)+'/restore\',{},\'用该历史版本覆盖当前文件？\',\'版本已恢复\')')}${B('删除','pgAct(\'DELETE\',\'/files/versions/'+encodeURIComponent(v.id)+'\',null,\'永久删除该历史版本？\',\'已删除\')','sm danger')}</div>`]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>历史版本</h3>${B('为文件创建版本','pgCreateFileVersion()','primary')}</div>${table(['时间','路径','大小','数据集','操作'],rows,'暂无文件历史版本')}</div>`;
    }},
    { label:'本地同步任务', render: async el => {
      const r = await S('/sync/jobs',{items:[]}); const rows = R(r).map(j=>[E(j.name),E(j.mode||'-'),`<span class="code">${E(j.source_path||'')}</span>`,`<span class="code">${E(j.target_path||'')}</span>`,j.enabled?tag('启用','ok'):tag('停用','warn'),j.last_run_at?fmtDate(j.last_run_at):'从未',`<div class="row-actions">${B('立即运行','pgAct(\'POST\',\'/sync/jobs/'+encodeURIComponent(j.id)+'/run\',{},\'立即运行该同步任务？\',\'同步已启动\')')}${B('删除','pgAct(\'DELETE\',\'/sync/jobs/'+encodeURIComponent(j.id)+'\',null,\'删除该同步任务？\',\'已删除\')','sm danger')}</div>`]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>本地目录同步</h3>${B('新建同步任务','pgCreateSyncJob()','primary')}</div>${table(['名称','模式','源路径','目标路径','状态','最近运行','操作'],rows,'暂无本地同步任务')}</div>`;
    }}
  ]);
  window.pgCreateFileVersion = () => modal('为文件创建版本', `<label>数据集</label><input id="pg-fv-ds" placeholder="数据集 ID"><label>文件相对路径</label><input id="pg-fv-path" placeholder="docs/report.docx"><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ await api('/files/versions',{method:'POST',body:{dataset_id:val('pg-fv-ds'),path:val('pg-fv-path')}}); closeModal(); toast('历史版本已创建','ok'); pgReload(); })">创建版本</button></div>`);
  window.pgCreateSyncJob = () => modal('新建本地同步任务', `<div class="form-row"><div><label>名称</label><input id="pg-sj-name"></div><div><label>模式</label><select id="pg-sj-mode"><option value="manual">手动</option><option value="hourly">每小时</option><option value="daily">每天</option></select></div></div><label>源目录（服务器绝对路径）</label><input id="pg-sj-src" placeholder="/mnt/pool/docs"><label>目标目录（服务器绝对路径）</label><input id="pg-sj-dst" placeholder="/mnt/pool/backup/docs"><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ await api('/sync/jobs',{method:'POST',body:{name:val('pg-sj-name'),mode:val('pg-sj-mode'),source_path:val('pg-sj-src'),target_path:val('pg-sj-dst'),enabled:true,delete_extra:false}}); closeModal(); toast('同步任务已创建','ok'); pgReload(); })">创建</button></div>`);

  // ================= 远程复制 =================
  define('replication', '远程复制', '远端站点、复制任务与运行记录分开管理；支持 SSH 密钥扫描与连通性测试。', [
    { label:'远端站点', render: async el => {
      const r = await S('/replication/sites',{items:[]}); const rows = R(r).map(s=>[E(s.name),E(s.kind||'-'),E(s.host)+':'+E(s.port||22),E(s.username),s.last_test_ok?tag('连通','ok'):tag('未验证','warn'),`<div class="row-actions">${B('测试','pgAct(\'POST\',\'/replication/sites/'+encodeURIComponent(s.id)+'/test\',{},\'测试远端站点连通性？\',\'连通性测试通过\')')}${B('删除','pgAct(\'DELETE\',\'/replication/sites/'+encodeURIComponent(s.id)+'\',null,\'删除该远端站点？\',\'已删除\')','sm danger')}</div>`]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>远端站点</h3>${B('扫描 SSH 主机密钥','pgAct(\'POST\',\'/replication/sites/scan\',{},\'扫描目标主机 SSH 密钥？\',\'扫描完成\')')}${B('新增站点','pgCreateRepSite()','primary')}</div>${table(['名称','类型','主机','用户','状态','操作'],rows,'暂无远端站点')}</div>`;
    }},
    { label:'复制任务', render: async el => {
      const [j, s] = await Promise.all([S('/replication/jobs',{items:[]}), S('/replication/sites',{items:[]})]);
      const rows = R(j).map(x=>[E(x.name),E(x.direction||'push'),E(x.dataset_id),E(x.site_id),E(x.remote_dataset||'-'),E(x.schedule||'手动'),x.enabled?tag('启用','ok'):tag('停用','warn'),`<div class="row-actions">${B('立即运行','pgAct(\'POST\',\'/replication/jobs/'+encodeURIComponent(x.id)+'/run\',{},\'立即运行该复制任务？\',\'复制已启动\')')}${B('运行记录','pgRepRuns('+js(String(x.id))+','+js(x.name||'')+')')}${B('删除','pgAct(\'DELETE\',\'/replication/jobs/'+encodeURIComponent(x.id)+'\',null,\'删除该复制任务？\',\'已删除\')','sm danger')}</div>`]);
      window._pgRepSites = R(s);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>复制任务</h3>${B('新建复制任务','pgCreateRepJob()','primary')}</div>${table(['名称','方向','数据集','站点','远端数据集','计划','状态','操作'],rows,'暂无复制任务')}</div>`;
    }}
  ]);
  window.pgCreateRepSite = () => modal('新增复制站点', `<div class="form-row"><div><label>名称</label><input id="pg-rs-name"></div><div><label>主机</label><input id="pg-rs-host" placeholder="192.168.1.20"></div><div><label>端口</label><input id="pg-rs-port" type="number" value="22"></div><div><label>用户名</label><input id="pg-rs-user" value="root"></div></div><label>SSH 主机密钥指纹（ed25519 / RSA SHA256）</label><input id="pg-rs-fp" placeholder="SHA256:..."><label>远端根目录（可空）</label><input id="pg-rs-root" placeholder="/mnt/pool"><label class="sub"><input id="pg-rs-gen" type="checkbox" style="width:auto"> 生成新的专用密钥对</label><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ await api('/replication/sites',{method:'POST',body:{name:val('pg-rs-name'),kind:'ssh',host:val('pg-rs-host'),port:Number(val('pg-rs-port')||22),username:val('pg-rs-user'),host_key_fingerprint:val('pg-rs-fp'),remote_root:val('pg-rs-root'),generate_key:chk('pg-rs-gen')}}); closeModal(); toast('站点已创建','ok'); pgReload(); })">创建</button></div>`);
  window.pgCreateRepJob = () => modal('新建复制任务', `<label>名称</label><input id="pg-rj-name"><label>数据集 ID</label><input id="pg-rj-ds"><label>站点</label><select id="pg-rj-site">${(window._pgRepSites||[]).map(s=>`<option value="${E(s.id)}">${E(s.name)}</option>`).join('')}</select><label>远端数据集</label><input id="pg-rj-remote" placeholder="backup/docs"><div class="form-row"><div><label>方向</label><select id="pg-rj-dir"><option value="push">推送</option><option value="pull">拉取</option></select></div><div><label>计划（可空）</label><input id="pg-rj-sched" placeholder="0 2 * * *"></div></div><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ await api('/replication/jobs',{method:'POST',body:{name:val('pg-rj-name'),dataset_id:val('pg-rj-ds'),site_id:val('pg-rj-site'),remote_dataset:val('pg-rj-remote'),direction:val('pg-rj-dir'),schedule:val('pg-rj-sched')||null,enabled:true}}); closeModal(); toast('复制任务已创建','ok'); pgReload(); })">创建</button></div>`);
  window.pgRepRuns = (id,name) => run(async()=>{ const r=await api('/replication/jobs/'+encodeURIComponent(id)+'/runs'); modal('运行记录 · '+name, table(['开始时间','状态','结束时间','摘要'],R(r).map(x=>[fmtDate(x.started_at),stateTag(x.state||x.status),fmtDate(x.finished_at),E(x.summary||x.error||'-')]),'暂无运行记录')); });

  // ================= DDNS 与 ACME =================
  const ddnsDefaultMeta = [
    {id:'alidns',name:'阿里云 DNS',username_label:'AccessKey ID',username_placeholder:'LTAI...',secret_label:'AccessKey Secret',domain_placeholder:'nas.example.com'},
    {id:'dnspod',name:'腾讯云 DNSPod',username_label:'SecretId',username_placeholder:'AKID...',secret_label:'SecretKey',domain_placeholder:'nas.example.com'},
    {id:'cloudflare',name:'Cloudflare',username_label:'Zone ID',username_placeholder:'32 位 Zone ID',secret_label:'API Token',domain_placeholder:'nas.example.com'},
    {id:'duckdns',name:'DuckDNS',username_label:'无需填写',username_placeholder:'',secret_label:'Token',domain_placeholder:'mynas 或 mynas.duckdns.org',username_required:false},
    {id:'dynv6',name:'dynv6',username_label:'无需填写',username_placeholder:'',secret_label:'Token',domain_placeholder:'mynas.dynv6.net',username_required:false},
    {id:'noip',name:'No-IP',username_label:'用户名 / 邮箱',username_placeholder:'user@example.com',secret_label:'密码',domain_placeholder:'nas.ddns.net'},
    {id:'custom',name:'自定义更新 URL',username_label:'用户名（可选）',username_placeholder:'',secret_label:'密码 / 令牌',domain_placeholder:'nas.example.com'}
  ];
  const acmeDefaultMeta = [
    {id:'alidns',name:'阿里云 DNS',username_label:'AccessKey ID',username_placeholder:'LTAI...',secret_label:'AccessKey Secret',username_required:true},
    {id:'dnspod',name:'腾讯云 DNSPod',username_label:'SecretId',username_placeholder:'AKID...',secret_label:'SecretKey',username_required:true},
    {id:'cloudflare',name:'Cloudflare',username_label:'Zone ID',username_placeholder:'32 位 Zone ID',secret_label:'API Token',username_required:true},
    {id:'duckdns',name:'DuckDNS',username_label:'无需填写',username_placeholder:'',secret_label:'Token',username_required:false}
  ];
  const ddnsMetaOf = id => (window._pgDdnsMeta||ddnsDefaultMeta).find(x=>x.id===id) || ddnsDefaultMeta[0];
  const acmeMetaOf = id => (window._pgAcmeMeta||acmeDefaultMeta).find(x=>x.id===id) || acmeDefaultMeta[0];
  window.pgDdnsProviderChange = () => {
    const id = val('pg-dd-p'); const m = ddnsMetaOf(id); const needU = m.username_required !== false;
    $('#pg-dd-u-label').textContent = m.username_label || '用户名 / ID' + (needU?'（必填）':'（可留空）');
    const u = $('#pg-dd-u'); u.placeholder = m.username_placeholder || ''; u.disabled = !needU; if(!needU) u.value='';
    $('#pg-dd-pw-label').textContent = m.secret_label || '令牌 / 密码';
    $('#pg-dd-d').placeholder = m.domain_placeholder || 'nas.example.com';
    $('#pg-dd-url-wrap').style.display = id==='custom' ? '' : 'none';
    const hints = {alidns:'阿里云 DNS 使用 AccessKey ID 与 AccessKey Secret；域名填完整记录名（如 nas.example.com），系统自动识别托管区域。',dnspod:'腾讯云 DNSPod 使用 SecretId 与 SecretKey；域名填完整记录名，系统自动识别托管区域。',cloudflare:'Zone ID 在 Cloudflare 域名概览页右下角（32 位十六进制）；API Token 建议仅授予 Zone.DNS 编辑权限。',duckdns:'令牌在 DuckDNS 首页获取；域名填子域名（如 mynas）或 mynas.duckdns.org。'};
    $('#pg-dd-hint').textContent = hints[id] || (id==='custom' ? '更新 URL 支持 {ip}、{domain}、{username}、{password} 占位符。' : '');
  };
  window.pgCreateDdns = () => {
    const metas = window._pgDdnsMeta || ddnsDefaultMeta; const m0 = metas[0];
    modal('新增 DDNS', `<div class="form-row"><div><label>服务商</label><select id="pg-dd-p" onchange="pgDdnsProviderChange()">${metas.map(m=>`<option value="${E(m.id)}">${E(m.name)}</option>`).join('')}</select></div><div><label>域名 / 记录名</label><input id="pg-dd-d" placeholder="${E(m0.domain_placeholder||'nas.example.com')}"></div><div><label id="pg-dd-u-label">${E(m0.username_label||'用户名 / ID')}</label><input id="pg-dd-u" placeholder="${E(m0.username_placeholder||'')}" autocomplete="off"></div><div><label id="pg-dd-pw-label">${E(m0.secret_label||'令牌 / 密码')}</label><input id="pg-dd-pw" type="password" autocomplete="new-password"></div></div><p class="sub" id="pg-dd-hint" style="margin:8px 0"></p><div id="pg-dd-url-wrap" style="display:none"><label>自定义更新 URL</label><input id="pg-dd-url" placeholder="https://example.com/update?ip={ip}&domain={domain}"></div><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ const p=val('pg-dd-p'); const m=ddnsMetaOf(p); await api('/ddns',{method:'POST',body:{provider:p,domain:val('pg-dd-d'),username:m.username_required===false?'':val('pg-dd-u'),password:val('pg-dd-pw')||null,update_url:p==='custom'?val('pg-dd-url'):'',enabled:true}}); closeModal(); toast('DDNS 已创建','ok'); pgReload(); })">创建</button></div>`);
    pgDdnsProviderChange();
  };
  window.pgAcmeChallengeChange = () => {
    const ch = val('pg-ac-ch'); const isDns = ch==='dns01';
    $('#pg-ac-dns-fields').style.display = isDns ? '' : 'none';
    $('#pg-ac-dp-wrap').style.display = isDns ? '' : 'none';
    $('#pg-ac-http-hint').style.display = isDns ? 'none' : '';
    if (isDns) pgAcmeProviderChange();
  };
  window.pgAcmeProviderChange = () => {
    const id = val('pg-ac-dp'); const m = acmeMetaOf(id); const needU = m.username_required !== false;
    $('#pg-ac-du-label').textContent = (m.username_label||'用户名 / ID') + (needU?'（必填）':'（可留空）');
    const u = $('#pg-ac-du'); u.placeholder = m.username_placeholder || ''; u.disabled = !needU; if(!needU) u.value='';
    $('#pg-ac-ds-label').textContent = m.secret_label || '密钥 / 令牌';
  };
  window.pgCreateAcme = () => {
    const metas = window._pgAcmeMeta || acmeDefaultMeta;
    modal('申请 ACME 证书', `<label>域名</label><input id="pg-ac-d" placeholder="nas.example.com"><label>联系邮箱</label><input id="pg-ac-e" type="email" placeholder="admin@example.com"><div class="form-row"><div><label>验证方式</label><select id="pg-ac-ch" onchange="pgAcmeChallengeChange()"><option value="http01">HTTP-01（需要公网 80 端口）</option><option value="dns01">DNS-01（推荐，适合内网与端口受限）</option></select></div><div id="pg-ac-dp-wrap"><label>DNS 服务商</label><select id="pg-ac-dp" onchange="pgAcmeProviderChange()">${metas.map(m=>`<option value="${E(m.id)}">${E(m.name)}</option>`).join('')}</select></div></div><p class="sub" id="pg-ac-http-hint">HTTP-01 使用 Let's Encrypt 与 webroot 校验，需要域名解析到公网且 80 端口可被访问。</p><div id="pg-ac-dns-fields" style="display:none"><div class="form-row"><div><label id="pg-ac-du-label">用户名 / ID</label><input id="pg-ac-du" autocomplete="off"></div><div><label id="pg-ac-ds-label">密钥 / 令牌</label><input id="pg-ac-ds" type="password" autocomplete="new-password"></div></div><p class="sub">DNS-01 通过服务商 API 自动创建 _acme-challenge TXT 记录并在验证后清理；凭据加密保存，不会回显。</p></div><label class="sub"><input id="pg-ac-auto" type="checkbox" checked style="width:auto"> 自动续期（到期前 30 天自动续期）</label><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ const ch=val('pg-ac-ch'); const body={domain:val('pg-ac-d'),email:val('pg-ac-e'),challenge:ch,auto_renew:chk('pg-ac-auto')}; if(ch==='dns01'){ body.dns_provider=val('pg-ac-dp'); const m=acmeMetaOf(body.dns_provider); body.dns_username=m.username_required===false?'':val('pg-ac-du'); body.dns_secret=val('pg-ac-ds'); } await api('/acme',{method:'POST',body}); closeModal(); toast('证书申请已提交，可在列表查看状态','ok'); pgReload(); })">申请证书</button></div>`);
    pgAcmeChallengeChange();
  };
  define('ddns', '动态域名与证书', 'DDNS 更新与 ACME 自动证书分开管理；支持阿里云 DNS、腾讯云 DNSPod、Cloudflare、DuckDNS、dynv6、No-IP 与自定义接口。', [
    { label:'DDNS', render: async el => {
      const r = await S('/ddns',{items:[]}); window._pgDdnsMeta = r.provider_meta || null;
      const metaName = p => (ddnsMetaOf(p).name || p);
      const rows = R(r).map(d=>[E(metaName(d.provider)),E(d.domain),E(d.username||'-'),d.enabled?tag('启用','ok'):tag('停用','warn'),d.last_run_at?fmtDate(d.last_run_at):'从未',`${E(d.last_status||'-')}${d.failure_count?` <span class="sub">连续失败 ${d.failure_count} 次${d.next_retry_at?'，下次重试 '+fmtDate(d.next_retry_at):''}</span>`:''}`,`<div class="row-actions">${B('立即更新','pgAct(\'POST\',\'/ddns/'+encodeURIComponent(d.id)+'/run\',{},\'立即执行 DDNS 更新？\',\'DDNS 更新成功\')')}${B('删除','pgAct(\'DELETE\',\'/ddns/'+encodeURIComponent(d.id)+'\',null,\'删除该 DDNS 配置？\',\'已删除\')','sm danger')}</div>`]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>DDNS 配置</h3>${B('新增 DDNS','pgCreateDdns()','primary')}</div>${table(['服务商','域名','用户名 / ID','状态','最近更新','结果','操作'],rows,'暂无 DDNS 配置')}</div>`;
    }},
    { label:'Let\'s Encrypt 证书', render: async el => {
      const r = await S('/acme',{items:[]}); window._pgAcmeMeta = r.dns_providers || null;
      const metaName = id => (acmeMetaOf(id).name || id);
      const rows = R(r).map(a=>[E(a.domain),E(a.email),a.challenge==='dns01'?tag('DNS-01 · '+metaName(a.dns_provider),'info'):tag('HTTP-01','info'),a.auto_renew?tag('自动续期','ok'):tag('手动','warn'),a.status==='issued'?tag('已签发','ok'):a.status==='failed'?tag('失败','err'):tag(a.status||'-','warn'),a.expires_at?fmtDate(a.expires_at):'-',`${a.last_error?`<span class="sub">${E(a.last_error)}</span>`:''}${B('续期','pgAct(\'POST\',\'/acme/'+encodeURIComponent(a.id)+'/renew\',{},\'立即续期该证书？\',\'续期请求已提交\')')}`]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>ACME 证书</h3>${B('申请证书','pgCreateAcme()','primary')}</div>${table(['域名','邮箱','验证方式','续期','状态','到期时间','操作'],rows,'暂无 ACME 证书记录')}</div>`;
    }}
  ]);

  // ================= 组合应用 =================
  define('compose', '组合应用与模板', '应用仓库、目录、模板与 Docker Compose 项目逐页管理。', [
    { label:'应用仓库', render: async el => {
      const r = await S('/apps/repositories',{items:[]}); const rows = R(r).map(x=>[E(x.name||x.url),E(x.url||'-'),fmtDate(x.last_refreshed_at||x.last_sync_at),`<div class="row-actions">${B('刷新','pgAct(\'POST\',\'/apps/repositories/'+encodeURIComponent(x.id)+'/refresh\',{},\'刷新该应用仓库？\',\'刷新完成\')')}${B('删除','pgAct(\'DELETE\',\'/apps/repositories/'+encodeURIComponent(x.id)+'\',null,\'删除该应用仓库？\',\'已删除\')','sm danger')}</div>`]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>应用仓库</h3>${B('新增仓库','pgCreateAppRepo()','primary')}</div>${table(['名称','地址','最近刷新','操作'],rows,'暂无应用仓库')}</div>`;
    }},
    { label:'应用目录', render: async el => {
      const r = await S('/apps/catalog',{items:[]}); const rows = R(r).map(a=>[E(a.name),E(a.version||'-'),E(a.description||'-'),a.installed?tag('已安装','ok'):B('安装','pgAct(\'POST\',\'/apps/catalog/'+encodeURIComponent(a.id)+'/install\',{},\'从目录安装该应用？\',\'安装任务已创建\')','sm primary')]);
      el.innerHTML = `<div class="card"><h3>目录应用</h3>${table(['应用','版本','说明','操作'],rows,'目录为空')}</div>`;
    }},
    { label:'模板', render: async el => {
      const r = await S('/apps/templates',{items:[]}); const rows = R(r).map(t=>[E(t.name||t.id),E(t.description||'-'),B('部署','pgAct(\'POST\',\'/apps/templates/'+encodeURIComponent(t.id)+'/deploy\',{},\'使用该模板部署应用？\',\'部署已开始\')','sm primary')]);
      el.innerHTML = `<div class="card"><h3>应用模板</h3>${table(['模板','说明','操作'],rows,'暂无应用模板')}</div>`;
    }},
    { label:'Compose 项目', render: async el => {
      const r = await S('/apps/compose',{items:[]}); const rows = R(r).map(c=>[E(c.name),stateTag(c.status||c.state),fmtDate(c.created_at),`<div class="row-actions">${['up','down','restart'].map(a=>B(a==='up'?'启动':a==='down'?'停止':'重启','pgAct(\'POST\',\'/apps/compose/'+encodeURIComponent(c.id)+'/'+a+'\',{},\'确认对该 Compose 项目执行 '+a+'？\',\'操作已执行\')')).join('')}${B('日志','pgOpenLogs(\'/apps/compose/'+encodeURIComponent(c.id)+'/logs\',\'Compose 日志 · '+E(c.name)+'\')')}${B('删除','pgAct(\'DELETE\',\'/apps/compose/'+encodeURIComponent(c.id)+'\',null,\'删除该 Compose 项目？\',\'已删除\')','sm danger')}</div>`]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>Compose 项目</h3>${B('新建项目','pgCreateCompose()','primary')}</div>${table(['名称','状态','创建时间','操作'],rows,'暂无 Compose 项目')}</div>`;
    }}
  ]);
  window.pgCreateCompose = () => modal('新建 Compose 项目', `<div class="form-row"><div><label>项目名称</label><input id="pg-cp-name" placeholder="wordpress"></div><div><label>Compose YAML 文件路径（服务器上）</label><input id="pg-cp-path" placeholder="/mnt/pool/compose/app/compose.yml"></div></div><label>项目说明（可空）</label><input id="pg-cp-desc"><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ await api('/apps/compose',{method:'POST',body:{name:val('pg-cp-name'),compose_path:val('pg-cp-path'),description:val('pg-cp-desc')}}); closeModal(); toast('Compose 项目已创建','ok'); pgReload(); })">创建</button></div>`);

  // ================= 计划任务 =================
  define('tasks', '计划任务', '定时任务的创建、编辑、运行与输出清理；Shell 任务入口见“能力与治理 → 计划任务（Shell）”。', [
    { label:'任务列表', render: async el => {
      const r = await S('/system/tasks',{items:[]}); const rows = R(r).map(t=>[E(t.name),E(t.action||'-'),`<span class="code">${E(t.schedule||t.cron||'-')}</span>`,t.enabled?tag('启用','ok'):tag('停用','warn'),t.last_run_at?fmtDate(t.last_run_at):'从未',`<div class="row-actions">${B('立即运行','pgAct(\'POST\',\'/system/tasks/'+encodeURIComponent(t.id)+'/run\',{},\'立即在后台运行该任务？\',\'任务已启动\')')}${B('删除','pgAct(\'DELETE\',\'/system/tasks/'+encodeURIComponent(t.id)+'\',null,\'删除该计划任务？\',\'已删除\')','sm danger')}</div>`]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>计划任务</h3>${B('新建任务','pgCreateTask()','primary')}${B('打开 Shell 任务页','openView(\'gaps\',\'shell-tasks\')')}</div>${table(['名称','动作','Cron','状态','最近运行','操作'],rows,'暂无计划任务')}</div>`;
    }}
  ]);
  window.pgTaskPayloadFields = (act) => {
    const d = window._pgTaskSources || {}; const box = $('#pg-tk-payload-box'); if (!box) return;
    if (act === 'backup_job') {
      const jobs = d.jobs || [];
      box.innerHTML = `<label>备份任务</label><select id="pg-tk-job">${jobs.length ? jobs.map(j=>`<option value="${E(j.id)}">${E(j.name||j.id)}</option>`).join('') : '<option value="">暂无备份任务，请先创建</option>'}</select><p class="sub">到期时运行所选备份任务。</p>`;
    } else if (act === 'snapshot') {
      const ds = d.datasets || [];
      box.innerHTML = `<div class="form-row"><div><label>数据集</label><select id="pg-tk-ds">${ds.length ? ds.map(x=>`<option value="${E(x.id)}">${E(x.name||x.id)}${x.readonly?'（只读）':''}</option>`).join('') : '<option value="">暂无数据集</option>'}</select></div><div><label>快照名称</label><input id="pg-tk-snapname" maxlength="80" placeholder="auto-snap"></div></div><p class="sub">快照名称仅允许字母、数字、点、下划线和短横线，最长 80 字符。</p>`;
    } else if (act === 'scrub') {
      const pools = d.pools || [];
      box.innerHTML = `<label>存储池</label><select id="pg-tk-pool">${pools.length ? pools.map(p=>`<option value="${E(p.name||p.id)}">${E(p.name||p.id)}</option>`).join('') : '<option value="">暂无存储池</option>'}</select><p class="sub">到期时对所选存储池执行数据校验（scrub）。</p>`;
    }
  };
  window.pgCreateTask = async () => {
    try {
      const [jobs, datasets, ov] = await Promise.all([api('/backup/jobs').catch(()=>({items:[]})), api('/files/datasets').catch(()=>({items:[]})), api('/storage/overview').catch(()=>({pools:[]}))]);
      window._pgTaskSources = { jobs: list(jobs), datasets: list(datasets), pools: Array.isArray(ov.pools) ? ov.pools : list(ov, ['pools']) };
      modal('新建计划任务', `<div class="form-row"><div><label>名称</label><input id="pg-tk-name" maxlength="64"></div><div><label>Cron（5 段）</label><input id="pg-tk-cron" placeholder="0 3 * * *"></div><div><label>动作</label><select id="pg-tk-act" onchange="pgTaskPayloadFields(val('pg-tk-act'))"><option value="backup_job">运行备份任务</option><option value="snapshot">创建快照</option><option value="scrub">存储池校验</option></select></div></div><div id="pg-tk-payload-box" style="margin-top:8px"></div><label class="check-line"><input type="checkbox" id="pg-tk-enabled" checked><span>创建后立即启用</span></label><div class="form-actions"><button class="btn primary" onclick="pgSaveTask()">创建</button></div>`);
      pgTaskPayloadFields('backup_job');
    } catch (e) { showErr(e); }
  };
  window.pgSaveTask = () => run(async () => {
    const act = val('pg-tk-act'); let payload = {};
    if (act === 'backup_job') { const id = val('pg-tk-job'); if (!id) throw new Error('请选择备份任务'); payload = { job_id: id }; }
    else if (act === 'snapshot') { const ds = val('pg-tk-ds'); const name = val('pg-tk-snapname'); if (!ds) throw new Error('请选择数据集'); if (!name) throw new Error('请输入快照名称'); payload = { dataset_id: ds, name }; }
    else if (act === 'scrub') { const pool = val('pg-tk-pool'); if (!pool) throw new Error('请选择存储池'); payload = { pool }; }
    await api('/system/tasks', { method:'POST', body:{ name:val('pg-tk-name'), schedule:val('pg-tk-cron'), action:act, payload, enabled:chk('pg-tk-enabled') } }); closeModal(); toast('计划任务已创建', 'ok'); pgReload();
  });

  // ================= 系统日志与诊断 =================
  define('logs', '系统日志与诊断', '系统日志查看与诊断包生成/下载分开管理。', [
    { label:'系统日志', render: async el => {
      const r = await S('/system/logs?limit=300',{}); el.innerHTML = `<div class="card"><div class="toolbar"><h3>最近系统日志</h3>${B('打开原始日志','pgOpenLogs(\'/system/logs?limit=500\',\'系统日志\')')}</div>${(typeof r === 'string' || (r && (r.logs || r.lines))) ? `<pre class="code" style="white-space:pre-wrap;max-height:60vh;overflow:auto">${esc(typeof r === 'string' ? r : (r.logs || r.lines))}</pre>` : V(r)}</div>`;
    }},
    { label:'诊断包', render: async el => {
      const r = await S('/system/diagnostics/packages',{items:[]}); const rows = R(r).map(p=>[E(p.id),E(p.kind||p.status||'-'),fmtBytes(p.size_bytes||0),fmtDate(p.created_at),`<div class="row-actions"><a class="btn sm" href="/api/v1/system/diagnostics/packages/${encodeURIComponent(p.id)}/download">下载</a>${B('删除','pgAct(\'DELETE\',\'/system/diagnostics/packages/'+encodeURIComponent(p.id)+'\',null,\'删除该诊断包？\',\'已删除\')','sm danger')}</div>`]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>诊断包</h3><button class="btn sm primary" onclick="pgMakeDiag()">生成诊断包</button></div>${table(['ID','类型','大小','创建时间','操作'],rows,'暂无诊断包')}</div>`;
    }}
  ]);
  window.pgMakeDiag = () => run(async()=>{ const res = await fetch('/api/v1/system/diagnostics',{method:'GET',credentials:'same-origin'}); if(!res.ok){ const d=await res.json().catch(()=>({})); throw new Error(errText(d)); } const blob=await res.blob(); const a=document.createElement('a'); a.href=URL.createObjectURL(blob); a.download='linas-diagnostics.zip'; a.click(); setTimeout(()=>URL.revokeObjectURL(a.href),4000); toast('诊断包已生成并开始下载','ok'); pgReload(); });

  // ================= 系统更新与生命周期 =================
  define('ops', '系统更新与运行模式', '更新检查、前置检查/应用/确认/回滚、自动更新与系统模式按单功能分页。', [
    { label:'在线更新', render: async el => {
      const [st, auto, dl] = await Promise.all([S('/updates/status',{}), S('/updates/auto',{}), S('/updates/download',{state:'idle'})]);
      window._upState = st; window._upAuto = auto; window._upDl = dl; window._upPageEl = el;
      const cfg = auto.config || {};
      const lc = st.last_check || {};
      const ready = (dl && dl.state === 'ready' && dl.bundle_dir) ? dl : (st.download && st.download.state === 'ready' && st.download.bundle_dir ? st.download : null);
      const pending = st.pending;
      const hist = Array.isArray(st.history) ? st.history : [];
      const histRows = hist.map(h => [E(h.version || '—'), E(h.from_version || '—'), E(h.target_slot || '—'), tag(pgUpDlLabel(h.status), h.status === 'success' ? 'ok' : (h.status === 'rolled_back' || h.status === 'failed' ? 'warn' : '')), E(h.message || ''), E(pgUpTime(h.created_at))]);
      const latest = lc.latest_version || '';
      const updateAvailable = lc.update_available === true;
      const checkBox = lc.checked_at ? `<div class="kv" style="margin-top:10px"><div class="k">最近检查</div><div>${E(pgUpTime(lc.checked_at))} · 签名校验${lc.signature_verified ? '通过' : '未记录'}</div><div class="k">清单版本</div><div>${E(latest || '—')}（${E(lc.channel || cfg.channel || 'stable')}） ${updateAvailable ? tag('有新版本','ok') : tag('已是最新','')}</div><div class="k">说明</div><div style="white-space:pre-wrap">${E(lc.notes || '—')}</div></div>` : '<p class="sub">尚未检查更新。先配置更新通道，然后点击“检查更新”。</p>';
      el.innerHTML = `
        <div id="pg-up-page">
          <div class="card"><div class="toolbar"><h3>在线更新</h3>${B('检查更新',"pgUpdateCheck()")}${B('刷新状态','pgReload()')}</div>
            <div class="kv"><div class="k">当前版本</div><div><b>${E(st.version || '—')}</b></div><div class="k">当前启动槽位</div><div>${E(st.active_slot || '—')}</div><div class="k">上一版本可回滚</div><div>${st.rollback_available ? tag('可回滚','ok') : '不可回滚'}</div><div class="k">更新包签名</div><div>${st.update_channel?.signed ? 'Ed25519 / RSA 签名校验已启用' : '未配置公钥'}</div></div>
            ${checkBox}
            ${updateAvailable ? `<div class="card" style="margin-top:12px;background:rgba(0,122,255,.06)"><h3>发现新版本 ${E(latest)}</h3><p class="sub">${lc.notes ? E(lc.notes) : '包含系统与启动槽位更新。'}</p><div class="toolbar">${(!ready || ready.version !== latest) && !dl.active ? `<button class="btn primary" onclick="pgUpdateDownload()">下载更新包${lc.size_bytes ? '（约 '+E(pgBytes(lc.size_bytes))+'）' : ''}</button>` : ''}${(ready && ready.version === latest) ? `<button class="btn primary" onclick="pgUpdateOpenInstall()">安装更新</button>` : ''}</div></div>` : ''}
            ${(ready && (!updateAvailable || ready.version !== latest)) ? `<div class="card" style="margin-top:12px"><h3>已下载更新包 v${E(ready.version)}</h3><p class="sub">已完成签名、哈希和解压校验。</p><div class="toolbar"><button class="btn primary" onclick="pgUpdateOpenInstall()">安装更新</button></div></div>` : ''}
            <div id="pg-up-dlbox" style="margin-top:12px">${pgUpDlHtml(dl)}</div>
            <div id="pg-up-installbox" style="margin-top:12px"></div>
          </div>
          ${pending ? `<div class="card" style="margin-top:14px"><div class="toolbar"><h3>待确认更新</h3><button class="btn sm" onclick="pgUpdateConfirm()">确认当前新版本</button><button class="btn sm danger" onclick="pgUpdateRollback()">回滚上一版本</button></div><div class="kv"><div class="k">目标版本</div><div>${E(pending.version || '')}</div><div class="k">目标槽位</div><div>${E(pending.target_slot || '')}</div><div class="k">状态</div><div>${E(pgUpDlLabel(pending.status || 'installed'))}</div><div class="k">健康检查</div><div>已通过 ${E(pending.health_ok_checks || 0)} 次，失败 ${E(pending.health_failures || 0)} 次</div>${pending.health_last_error ? `<div class="k">最近错误</div><div>${E(pending.health_last_error)}</div>` : ''}</div><p class="sub">新版本启动后会自动进行健康检查；连续通过后自动确认并保留。若新槽启动失败，systemd-boot 会在 3 次尝试后自动回退。</p></div>` : ''}
          ${st.rollback_available && !pending ? `<div class="card" style="margin-top:14px"><div class="toolbar"><h3>回滚到上一版本</h3><button class="btn sm danger" onclick="pgUpdateRollback()">回滚并重启</button></div><p class="sub">回滚会同时恢复更新前的数据库快照与双 ESP 启动项，当前槽位文件会保留以便重新切换。</p></div>` : ''}
          <div class="card" style="margin-top:14px"><h3>更新通道</h3><div class="form-row"><div><label>签名清单地址（manifest.json）</label><input id="pg-up-url" placeholder="https://github.com/caidiekeji/LINAS/releases/latest/download/manifest.json" value="${E(cfg.manifest_url || '')}"></div><div><label>检查间隔（小时）</label><input id="pg-up-int" type="number" min="1" max="168" value="${E(cfg.interval_hours || 24)}"></div><div><label>通道</label><select id="pg-up-chan"><option value="stable" ${cfg.channel === 'beta' ? '' : 'selected'}>稳定版 stable</option><option value="beta" ${cfg.channel === 'beta' ? 'selected' : ''}>测试版 beta</option></select></div></div><label style="display:flex;align-items:center;gap:8px;margin-bottom:6px"><input id="pg-up-enabled" type="checkbox" style="width:auto" ${cfg.enabled ? 'checked' : ''}><span>开启自动检查更新</span></label><label style="display:flex;align-items:center;gap:8px;margin-bottom:10px"><input id="pg-up-autodl" type="checkbox" style="width:auto" ${cfg.auto_download ? 'checked' : ''}><span>发现新版本后后台预下载并校验（不会自动安装或重启；需约 1 GiB 数据分区空闲空间）</span></label><div class="form-actions"><button class="btn primary" onclick="pgUpdateSaveAuto()">保存更新通道</button></div><p class="sub">在线更新只写非活动系统槽位，用户数据与系统配置不变，不是重装或刷机。更新包必须由内置公钥验签；签名、根镜像 SHA-256、A/B 双槽 UKI 哈希全部通过后才允许安装。</p></div>
          <div class="card" style="margin-top:14px"><h3>更新历史</h3>${table(['版本','原版本','槽位','状态','说明','时间'], histRows, '暂无更新记录')}</div>
        </div>`;
      window._upLastDlState = dl.state;
      if (dl.state === 'downloading' || dl.state === 'verifying' || dl.state === 'extracting' || (st.active_install && st.active_install.id)) pgUpdatePoll(el);
    }},
    { label:'手动更新包', render: async el => {
      const st = await S('/updates/status',{});
      el.innerHTML = `<div class="card"><h3>使用本地更新包目录</h3><p class="sub">仅支持已签名的 format 2 更新包目录，且目录必须位于 /system-data/updates/ 或 /mnt/。安装前仍会校验签名、根镜像 SHA-256 和 A/B 双槽 UKI 哈希。</p><div class="form-row"><div><label>更新包目录</label><input id="pg-up-manual-dir" placeholder="/mnt/updates/0.1.0.1"></div></div><div class="form-actions"><button class="btn primary" onclick="pgUpdateManualInstall()">检查并安装</button></div></div>
        <div class="card" style="margin-top:14px"><h3>当前槽位</h3><div class="kv"><div class="k">当前版本</div><div>${E(st.version || '—')}</div><div class="k">当前槽位</div><div>${E(st.active_slot || '—')}</div><div class="k">可回滚</div><div>${st.rollback_available ? '是' : '否'}</div></div><p class="sub">如需配置在线更新通道或查看历史，请使用“在线更新”页。</p></div>`;
    }},
    { label:'系统模式与离线', render: async el => {
      const [m, off] = await Promise.all([S('/system/modes'), S('/system/privacy/outbound',{})]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>运行模式</h3>${B('打开离线与预约安装','openView(\'gaps\',\'install-schedules\')')}</div>${V(m)}</div><div class="card" style="margin-top:14px"><h3>出站隐私</h3>${V(off)}</div>`;
    }},
    { label:'设备、时间与认证策略', render: async el => {
      const [loc, tz, ntp, name, idn, auth] = await Promise.all([S('/settings/locale'), S('/settings/timezone'), S('/settings/ntp'), S('/settings/device-name'), S('/system/identity'), S('/settings/auth-policy')]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>设备标识</h3><button class="btn sm" onclick="pgEditDeviceName(${js(name.device_name||name.name||'')})">修改名称</button></div>${KV(name)}${PRE('系统身份',idn)}</div>
      <div class="card" style="margin-top:14px"><div class="toolbar"><h3>区域与语言</h3><button class="btn sm" onclick="pgEditLocale(${js(loc.locale||'zh-CN')})">编辑</button></div>${V(loc)}</div>
      <div class="card" style="margin-top:14px"><div class="toolbar"><h3>时区与系统时间</h3><button class="btn sm" onclick="pgEditTimezone(${js(tz.timezone||'Asia/Shanghai')})">修改时区</button><button class="btn sm" onclick="pgSetSystemTime()">设置时间</button><button class="btn sm" onclick="pgAct('POST','/system/ntp/sync',{},\'立即与 NTP 服务器同步时间？\',\'时间已同步\')">立即 NTP 同步</button></div>${KV(tz)}</div>
      <div class="card" style="margin-top:14px"><div class="toolbar"><h3>NTP 服务</h3><button class="btn sm" onclick="pgEditNtp(${js(ntp)})">编辑 NTP</button></div>${V(ntp)}</div>
      <div class="card" style="margin-top:14px"><div class="toolbar"><h3>双因素认证与登录策略</h3><button class="btn sm" onclick="pgEditAuthPolicy()">编辑完整认证策略</button></div>
        <p class="sub">双因素认证默认关闭，各角色按需勾选；开启后对应角色的用户下次登录会被要求绑定身份验证器；若当前账户尚未绑定，保存后需先完成绑定。</p>
        <div style="display:grid;gap:10px;margin:10px 0 14px">
          <label style="display:flex;align-items:center;gap:8px"><input id="pg-ap-admin" type="checkbox" style="width:auto" ${(auth.policy?.admin_mfa_required)?'checked':''}><span>强制 Owner / 管理员开启双因素认证（默认关闭）</span></label>
          <label style="display:flex;align-items:center;gap:8px"><input id="pg-ap-operator" type="checkbox" style="width:auto" ${(auth.policy?.operator_mfa_required)?'checked':''}><span>强制运维角色开启双因素认证（默认关闭）</span></label>
          <label style="display:flex;align-items:center;gap:8px"><input id="pg-ap-user" type="checkbox" style="width:auto" ${(auth.policy?.user_mfa_required)?'checked':''}><span>强制普通用户开启双因素认证（默认关闭）</span></label>
          <label style="display:flex;align-items:center;gap:8px"><input id="pg-ap-passkey" type="checkbox" style="width:auto" ${(auth.policy?.passkey_enabled ?? true)?'checked':''}><span>允许使用通行密钥（Passkey / WebAuthn）登录</span></label>
        </div>
        <div class="form-actions"><button class="btn primary" onclick="pgSaveMfaPolicy()">保存认证策略</button></div>
        ${PRE('认证策略详情（含版本号）', auth)}</div>`;
    }}
  ]);
  window.pgSaveMfaPolicy = () => run(async () => {
    const cur = await api('/settings/auth-policy');
    const body = { ...cur.policy,
      admin_mfa_required: chk('pg-ap-admin'),
      operator_mfa_required: chk('pg-ap-operator'),
      user_mfa_required: chk('pg-ap-user'),
      passkey_enabled: chk('pg-ap-passkey') };
    await pgPutAuthPolicy(body, cur.version || 1);
    toast('认证策略已保存', 'ok');
    ME = await api('/auth/me').catch(() => ME);
    if (ME?.mfa_enrollment_required) {
      toast('已开启管理员强制双因素认证，请先绑定身份验证器', 'warn');
      return enterApp();
    }
    pgReload();
  });
  window.pgEditAuthPolicy = async () => {
    try {
      const cur = await api('/settings/auth-policy'); const p = cur.policy || {};
      const cb = (id, key, text) => `<label class="check-line"><input type="checkbox" id="${id}" ${p[key]?'checked':''}><span>${text}</span></label>`;
      modal('编辑认证策略', `<p class="sub">保存时会带上当前版本号（version ${cur.version ?? 1}）做并发冲突校验；修改可能需要二次验证当前身份。</p><h3>登录与锁定</h3><div class="form-row"><div><label>连续登录失败阈值（3–10 次）</label><input id="pg-apf-fail" type="number" min="3" max="10" value="${E(p.login_failure_threshold??5)}"></div><div><label>锁定时长（5–60 分钟）</label><input id="pg-apf-lock" type="number" min="5" max="60" value="${E(p.lock_minutes??15)}"></div></div><label class="check-line"><input type="checkbox" checked disabled><span>允许 Owner 在本机解锁账户（固定开启）</span></label><h3 style="margin-top:12px">双因素认证与通行密钥</h3>${cb('pg-apf-admin','admin_mfa_required','强制 Owner / 管理员开启双因素认证')}${cb('pg-apf-operator','operator_mfa_required','强制运维角色开启双因素认证')}${cb('pg-apf-user','user_mfa_required','强制普通用户开启双因素认证')}${cb('pg-apf-passkey','passkey_enabled','允许使用通行密钥（Passkey / WebAuthn）登录')}<h3 style="margin-top:12px">会话与设备</h3><div class="form-row"><div><label>网页空闲超时（10–120 分钟）</label><input id="pg-apf-webidle" type="number" min="10" max="120" value="${E(p.web_idle_minutes??30)}"></div><div><label>桌面空闲超时（1–120 分钟）</label><input id="pg-apf-deskidle" type="number" min="1" max="120" value="${E(p.desktop_idle_minutes??15)}"></div><div><label>会话最长时长（4–24 小时）</label><input id="pg-apf-abs" type="number" min="4" max="24" value="${E(p.session_absolute_hours??12)}"></div></div><div class="form-row"><div><label>记住设备天数（1–30 天）</label><input id="pg-apf-remember" type="number" min="1" max="30" value="${E(p.remember_device_days??7)}"></div><div><label>最大并发会话数（1–32）</label><input id="pg-apf-conc" type="number" min="1" max="32" value="${E(p.max_concurrent_sessions??5)}"></div></div><h3 style="margin-top:12px">API 令牌</h3>${cb('pg-apf-token','api_token_enabled','允许创建 API 令牌')}<div class="form-row"><div><label>令牌最长有效期（30–365 天）</label><input id="pg-apf-tokendays" type="number" min="30" max="365" value="${E(p.api_token_max_validity_days??90)}"></div></div>${cb('pg-apf-tokennever','api_token_allow_never_expire','允许创建永不过期的 API 令牌')}<div class="form-actions"><button class="btn primary" onclick="pgSaveAuthPolicy(${Number(cur.version||1)})">保存认证策略</button></div>`);
    } catch (e) { showErr(e); }
  };
  window.pgSaveAuthPolicy = (version) => run(async () => {
    const body = { login_failure_threshold:Number(val('pg-apf-fail')), lock_minutes:Number(val('pg-apf-lock')), owner_local_unlock:true, admin_mfa_required:chk('pg-apf-admin'), operator_mfa_required:chk('pg-apf-operator'), user_mfa_required:chk('pg-apf-user'), passkey_enabled:chk('pg-apf-passkey'), web_idle_minutes:Number(val('pg-apf-webidle')), desktop_idle_minutes:Number(val('pg-apf-deskidle')), session_absolute_hours:Number(val('pg-apf-abs')), remember_device_days:Number(val('pg-apf-remember')), max_concurrent_sessions:Number(val('pg-apf-conc')), api_token_enabled:chk('pg-apf-token'), api_token_max_validity_days:Number(val('pg-apf-tokendays')), api_token_allow_never_expire:chk('pg-apf-tokennever') };
    await pgPutAuthPolicy(body, version);
    closeModal(); toast('认证策略已保存', 'ok');
    ME = await api('/auth/me').catch(() => ME);
    if (ME?.mfa_enrollment_required) return enterApp();
    pgReload();
  });
  window.pgPutAuthPolicy = async (body, version) => {
    try {
      return await api('/settings/auth-policy', { method:'PUT', headers:{ 'If-Match':`"${version}"` }, body });
    } catch (e) {
      if (!e.data?.reverify_required) throw e;
      return new Promise((resolve, reject) => {
        modal('验证当前身份后保存', `<p class="sub">开启或调整认证策略属于安全敏感操作，请输入当前账户密码（已绑定身份验证器也可填 6 位动态码）完成二次验证。</p><label>当前密码</label><input id="ap-re-pw" type="password" autocomplete="current-password"><label>或 6 位动态验证码</label><input id="ap-re-code" inputmode="numeric" autocomplete="one-time-code" placeholder="留空则使用密码验证"><div class="form-actions"><button class="btn primary" id="ap-re-ok">验证并保存</button></div>`);
        $('#ap-re-ok').onclick = async () => {
          const pw = $('#ap-re-pw').value, code = $('#ap-re-code').value.trim();
          if (!pw && !code) return toast('请输入当前密码或动态验证码', 'err');
          const btn = $('#ap-re-ok'); btn.disabled = true; btn.textContent = '正在验证…';
          try {
            await api('/auth/reverify', { method:'POST', body: pw ? { password: pw } : { code } });
            const r = await api('/settings/auth-policy', { method:'PUT', headers:{ 'If-Match':`"${version}"` }, body });
            closeModal(); resolve(r);
          } catch (err) { btn.disabled = false; btn.textContent = '验证并保存'; showErr(err); }
        };
      });
    }
  };
  // ---------- 在线更新交互与轮询 ----------
  const pgUpDlLabel = (s) => ({idle:'空闲', downloading:'下载中', verifying:'校验中', extracting:'解压中', ready:'已就绪', failed:'失败', cancelled:'已取消', installed:'等待重启确认', health_check:'新槽健康检查中', success:'已完成', rolled_back:'已回滚'}[s] || s || '未知');
  const pgUpTime = (v) => { try { return v && typeof fmtDate === 'function' ? fmtDate(v) : (v || '—'); } catch (_) { return v || '—'; } };
  const pgBytes = (n) => { n = Number(n) || 0; if (n >= 1073741824) return (n/1073741824).toFixed(2) + ' GiB'; if (n >= 1048576) return (n/1048576).toFixed(1) + ' MiB'; if (n >= 1024) return (n/1024).toFixed(0) + ' KiB'; return n + ' B'; };
  function pgUpDlHtml(d) {
    d = d || {state:'idle'};
    const state = d.state || (d.phase) || 'idle';
    if (state === 'idle' || (!d.version && !d.phase)) return '<p class="sub">尚未下载更新包。</p>';
    const pct = (d.percent == null ? 0 : Number(d.percent));
    const active = !!d.active || state === 'downloading' || state === 'verifying' || state === 'extracting';
    const bar = `<div style="height:8px;border-radius:999px;background:rgba(127,127,127,.22);overflow:hidden;margin:8px 0"><div style="height:100%;width:${Math.max(0,Math.min(100,pct))}%;background:var(--accent,#0a84ff);transition:width .3s"></div></div>`;
    if (active) return `<div><div class="toolbar"><b>正在处理 v${E(d.version || '')}：${pgUpDlLabel(d.phase || state)}</b><button class="btn sm" onclick="pgUpdateCancelDownload()">取消下载</button></div>${bar}<div class="sub">${E(d.file || '')} · ${E(pgBytes(d.downloaded_bytes || 0))} / ${E(d.total_bytes ? pgBytes(d.total_bytes) : '未知')} · ${pct}%</div></div>`;
    if (state === 'ready') return `<div><div class="toolbar"><b>更新包 v${E(d.version || '')} 已就绪</b><button class="btn sm primary" onclick="pgUpdateOpenInstall()">安装更新</button></div><div class="sub">${E(d.bundle_dir || '')}</div></div>`;
    if (state === 'failed') return `<div><div class="toolbar"><b style="color:var(--danger,#d00)">更新包处理失败</b><button class="btn sm" onclick="pgUpdateDownload()">重新下载</button></div><div class="sub">${E(d.error || '未知错误')}</div></div>`;
    if (state === 'cancelled') return `<div><div class="toolbar"><b>已取消下载</b><button class="btn sm" onclick="pgUpdateDownload()">重新下载</button></div></div>`;
    return `<p class="sub">${E(pgUpDlLabel(state))}</p>`;
  }
  function pgUpInstallHtml(a) {
    if (!a || !a.active) return '';
    return `<div class="toolbar"><b>正在安装 v${E(a.version || '')} → 槽位 ${E(a.target_slot || '')}</b>${a.cancellable ? '<button class="btn sm danger" onclick="pgUpdateCancelInstall()">取消写槽</button>' : ''}</div><p class="sub">阶段：${a.phase === 'writing' ? '写入非活动槽位（可取消）' : (a.phase === 'switching' ? '校验并切换启动项（不可取消）' : E(a.phase))}${a.cancel_requested ? ' · 已请求取消' : ''}</p>`;
  }
  window.pgUpdatePoll = (el) => {
    if (window.pgUpdateTimer) clearInterval(window.pgUpdateTimer);
    const tick = async () => {
      const pageRoot = document.getElementById('pg-up-page');
      if (!el || !el.isConnected || !pageRoot || (el !== pageRoot && !el.contains(pageRoot))) { clearInterval(window.pgUpdateTimer); window.pgUpdateTimer = null; return; }
      try {
        const [d, a] = await Promise.all([api('/updates/download'), api('/updates/install-jobs/active')]);
        window._upDl = d;
        const box = document.getElementById('pg-up-dlbox'); if (box) box.innerHTML = pgUpDlHtml(d);
        const ibox = document.getElementById('pg-up-installbox'); if (ibox) ibox.innerHTML = pgUpInstallHtml(a);
        if (window._upLastDlState && window._upLastDlState !== d.state && (d.state === 'ready' || d.state === 'failed' || d.state === 'cancelled')) {
          clearInterval(window.pgUpdateTimer); window.pgUpdateTimer = null; pgReload(); return;
        }
        window._upLastDlState = d.state;
        if (!a || !a.active) {
          if (window._upWasInstalling) { window._upWasInstalling = false; clearInterval(window.pgUpdateTimer); window.pgUpdateTimer = null; pgReload(); return; }
        } else { window._upWasInstalling = true; }
      } catch (_) {}
    };
    tick(); window.pgUpdateTimer = setInterval(tick, 1200);
  };
  window.pgUpdateCheck = () => run(async () => {
    const r = await api('/updates/check', {method:'POST', body:{}});
    toast(r.update_available ? `发现新版本 ${r.latest_version}` : `当前已是最新版本（${r.latest_version}）`, 'ok');
    pgReload();
  });
  window.pgUpdateSaveAuto = () => run(async () => {
    const body = { enabled: chk('pg-up-enabled'), manifest_url: val('pg-up-url'), interval_hours: Number(val('pg-up-int') || 24), channel: val('pg-up-chan') || 'stable', auto_download: chk('pg-up-autodl') };
    await api('/updates/auto', {method:'PUT', body});
    toast('更新通道已保存', 'ok'); pgReload();
  });
  window.pgUpdateDownload = () => run(async () => {
    const v = window._upState?.last_check?.latest_version || null;
    await api('/updates/download', {method:'POST', body:{ version: v }});
    toast('已开始下载并校验更新包', 'ok');
    if (window._upPageEl) pgUpdatePoll(window._upPageEl); else pgReload();
  });
  window.pgUpdateCancelDownload = () => run(async () => { await api('/updates/download/cancel', {method:'POST', body:{}}); toast('已请求取消下载', 'ok'); });
  window.pgUpdateCancelInstall = () => run(async () => { await api('/updates/install-jobs/active/cancel', {method:'POST', body:{}}); toast('已请求取消写槽，正在清理非活动槽位', 'ok'); });
  window.pgUpdateConfirm = () => run(async () => { await api('/updates/confirm', {method:'POST', body:{}}); toast('新版本已确认保留', 'ok'); pgReload(); });
  window.pgUpdateRollback = () => run(async () => {
    const txt = await uiPrompt({title:'回滚系统更新',label:'回滚会切换回上一版本并恢复更新前数据库快照，系统将重启。请输入 ROLLBACK 确认',placeholder:'ROLLBACK'});
    if (txt === null) return;
    if (txt !== 'ROLLBACK') { toast('确认文本必须为 ROLLBACK','err'); return; }
    const r = await api('/updates/rollback', {method:'POST', body:{confirm: txt}});
    toast(`已切回槽位 ${r.to_slot || ''}，系统即将重启`, 'ok');
  });
  window.pgUpdateOpenInstall = () => {
    const d = window._upDl || {};
    if (!d.bundle_dir || d.state !== 'ready') { toast('请先完成更新包下载与校验', 'warn'); return; }
    window._upPendingDir = d.bundle_dir;
    const v = d.version || '';
    modal('安装系统更新', `<p>即将把 <b>v${E(v)}</b> 写入非活动系统槽并重启。安装过程会停止受管应用与虚拟机，更新前自动保存配置和数据库快照。</p><div class="form-row"><div><label>当前账户密码</label><input id="pg-up-pass" type="password" autocomplete="current-password"></div></div><div class="form-actions"><button class="btn primary" id="pg-up-pre-btn" onclick="pgUpdateStartPreflight()">验证并执行更新前检查</button><button class="btn" onclick="closeModal()">取消</button></div><div id="pg-up-pre-result"></div>`);
  };
  window.pgUpdateManualInstall = () => {
    const dir = val('pg-up-manual-dir'); if (!dir) { toast('请输入更新包目录', 'warn'); return; }
    window._upPendingDir = dir;
    modal('使用本地更新包安装', `<p>目录：<code>${E(dir)}</code></p><div class="form-row"><div><label>当前账户密码</label><input id="pg-up-pass" type="password" autocomplete="current-password"></div></div><div class="form-actions"><button class="btn primary" id="pg-up-pre-btn" onclick="pgUpdateStartPreflight()">验证并执行更新前检查</button><button class="btn" onclick="closeModal()">取消</button></div><div id="pg-up-pre-result"></div>`);
  };
  window.pgUpdateStartPreflight = async () => {
    const btn = document.getElementById('pg-up-pre-btn'); if (btn) { btn.disabled = true; btn.textContent = '检查中…'; }
    try {
      const r = await api('/updates/preflight', {method:'POST', body:{bundle_dir: window._upPendingDir, current_password: val('pg-up-pass')}});
      window._upPre = r;
      const checks = (r.checks || []).map(c => `<tr><td>${E(c.name || '')}</td><td>${c.ok ? tag('通过','ok') : tag('阻止','warn')}</td><td>${E(c.detail || '')}</td></tr>`).join('');
      const apps = (r.stop_apps || []).length + (r.stop_vms || []).length;
      document.getElementById('pg-up-pre-result').innerHTML = `<hr style="opacity:.15;margin:14px 0"><h4>更新前检查通过：v${E(r.from_version || '')} → v${E(r.version || '')}</h4>${table(['检查项','结果','说明'], checks, '无检查项')}<p class="sub">目标槽位 ${E(r.target_slot || '')}；将停止 ${apps} 个受管应用/虚拟机；预计中断约 ${E(r.estimated_downtime_seconds || 180)} 秒。</p><div class="form-row"><div><label>确认文本（请输入 APPLY UPDATE）</label><input id="pg-up-confirm" autocomplete="off" placeholder="APPLY UPDATE"></div></div><div class="form-actions"><button class="btn danger" id="pg-up-apply-btn" onclick="pgUpdateApply()">写入非活动槽并重启</button><button class="btn" onclick="closeModal()">取消</button></div>`;
      if (btn) { btn.disabled = false; btn.textContent = '验证并执行更新前检查'; }
    } catch (e) { if (btn) { btn.disabled = false; btn.textContent = '验证并执行更新前检查'; } showErr(e); }
  };
  window.pgUpdateApply = async () => {
    if (val('pg-up-confirm') !== 'APPLY UPDATE') { toast('确认文本必须为 APPLY UPDATE', 'warn'); return; }
    const btn = document.getElementById('pg-up-apply-btn'); if (btn) { btn.disabled = true; btn.textContent = '正在写入并切换…'; }
    try {
      const r = await api('/updates/apply', {method:'POST', body:{ bundle_dir: window._upPendingDir, version: window._upPre?.version || null, preflight_token: window._upPre?.preflight_token || null, confirm:'APPLY UPDATE', reboot:true }});
      closeModal();
      window._upWasInstalling = true;
      const ibox = document.getElementById('pg-up-installbox'); if (ibox) ibox.innerHTML = `<div class="toolbar"><b>更新已写入槽位 ${E(r.target_slot || '')}</b></div><p class="sub">读回校验通过，双 ESP 已同步，系统正在重启。重启后新槽会自动健康检查，失败则 3 次尝试后自动回滚。</p>`;
      toast(r.reboot_requested ? '更新已应用，系统即将重启' : '更新已应用，请手动重启系统', 'ok');
      if (window._upPageEl) pgUpdatePoll(window._upPageEl);
    } catch (e) { if (btn) { btn.disabled = false; btn.textContent = '写入非活动槽并重启'; } showErr(e); }
  };

  // ================= 网络带宽 =================
  define('bandwidth', '带宽管理', '按网络接口设置上下行限速；列表与编辑分开。', [
    { label:'接口限速', render: async el => {
      const r = await S('/network/bandwidth',{}); const items = R(r, ['interfaces']);
      const rows = items.map(x=>{ const name=x.iface||x.interface||x.name||'-'; const down=x.ingress_kbps??x.download_kbps??0; const up=x.egress_kbps??x.upload_kbps??0; const limited=Number(down)>0||Number(up)>0;
        return [E(name), down>0?E(down+' kbps'):'不限', up>0?E(up+' kbps'):'不限', limited?tag('已限速','ok'):tag('未限速','warn'), `<div class="row-actions">${B('编辑','pgBwEdit('+js(String(name))+','+js({ingress_kbps:down,egress_kbps:up})+')')}${limited?B('清除','pgAct(\'DELETE\',\'/network/bandwidth/'+encodeURIComponent(String(name))+'\',null,\'清除该接口限速？\',\'限速已清除\')','danger'):''}</div>`]; });
      el.innerHTML = `<div class="card"><h3>接口带宽限制</h3><p class="sub">下行限制进入 NAS 的流量，上行限制 NAS 发出的流量；0 表示不限。</p>${table(['接口','下行','上行','状态','操作'],rows,'尚未发现可限速的接口')}</div>`;
    }}
  ]);
  window.pgBwEdit = (iface, cur) => { const down = cur.ingress_kbps ?? cur.download_kbps ?? cur.upload_kbps ?? 0; const up = cur.egress_kbps ?? cur.upload_kbps ?? cur.download_kbps ?? 0; modal('接口限速 · '+iface, `<div class="form-row"><div><label>下行限速（kbps，0 表示不限）</label><input id="pg-bw-down" type="number" min="0" value="${E(down)}"></div><div><label>上行限速（kbps，0 表示不限）</label><input id="pg-bw-up" type="number" min="0" value="${E(up)}"></div></div><p class="sub">提交后立即写入系统流量整形规则。</p><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ await api('/network/bandwidth/${encodeURIComponent(iface)}',{method:'PUT',body:{ingress_kbps:Number(val('pg-bw-down')||0),egress_kbps:Number(val('pg-bw-up')||0)}}); closeModal(); toast('限速已保存','ok'); pgReload(); })">保存</button></div>`); };

  // ================= 远程访问 =================
  define('remote', '远程访问与云同步', '远程访问状态与云端远端/传输任务分开管理。', [
    { label:'远程访问', render: async el => { const r = await S('/remote-access/status',{}); el.innerHTML = `<div class="card"><h3>远程访问状态</h3>${KV(r)}${PRE('完整状态',r)}</div>`; }},
    { label:'云端存储', render: async el => {
      const r = await S('/cloud/remotes',{items:[]}); const rows = R(r).map(x=>[E(x.name||x.id),E(({s3:'S3 对象存储',webdav:'WebDAV',sftp:'SFTP',ftp:'FTP',custom:'自定义'}[x.provider]||x.provider||'-')),x.enabled===false?tag('停用','warn'):tag('启用','ok'),x.last_test_ok?tag('可用','ok'):tag('未验证','warn'),`<div class="row-actions">${B('测试','pgAct(\'POST\',\'/cloud/remotes/'+encodeURIComponent(x.id)+'/test\',{},\'测试云端远端连通性？\',\'连接测试通过\')')}${B('删除','pgAct(\'DELETE\',\'/cloud/remotes/'+encodeURIComponent(x.id)+'\',null,\'删除该云端远端？\',\'已删除\')','sm danger')}</div>`]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>云端远端</h3>${B('新增远端','pgCreateCloudRemote()','primary')}</div>${table(['名称','类型','状态','连通性','操作'],rows,'暂无云端远端')}</div>`;
    }},
    { label:'云端传输任务', render: async el => {
      const r = await S('/cloud/jobs',{items:[]}); const rows = R(r).map(j=>[E(j.name||j.id),E(j.direction||'-'),E(j.remote_id||'-'),E(j.local_path||'-'),E(j.remote_path||'-'),stateTag(j.state||j.status||'idle'),`<div class="row-actions">${B('运行','pgAct(\'POST\',\'/cloud/jobs/'+encodeURIComponent(j.id)+'/run\',{},\'立即运行该云端传输任务？\',\'任务已启动\')')}${B('删除','pgAct(\'DELETE\',\'/cloud/jobs/'+encodeURIComponent(j.id)+'\',null,\'删除该云端传输任务？\',\'已删除\')','sm danger')}</div>`]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>云端传输任务</h3>${B('新建任务','pgCreateCloudJob()','primary')}</div>${table(['名称','方向','远端','本地路径','远端路径','状态','操作'],rows,'暂无云端传输任务')}</div>`;
    }}
  ]);

  window.pgCloudProviderFields = (provider) => {
    const box = $('#pg-cr-provider-box'); if (!box) return;
    let html = '';
    if (provider === 's3') html = `<div class="form-row"><div><label>Endpoint</label><input id="pg-cr-s3-endpoint" placeholder="https://oss-cn-hangzhou.aliyuncs.com"></div><div><label>Bucket</label><input id="pg-cr-s3-bucket"></div></div><div class="form-row"><div><label>Access Key ID</label><input id="pg-cr-s3-ak" autocomplete="off"></div><div><label>Secret Access Key</label><input id="pg-cr-s3-sk" type="password" autocomplete="new-password"></div></div><div class="form-row"><div><label>厂商（可空）</label><input id="pg-cr-s3-vendor" placeholder="Aliyun / Tencent / AWS"></div><div><label>Region（可空）</label><input id="pg-cr-s3-region" placeholder="cn-hangzhou"></div></div>`;
    else if (provider === 'webdav') html = `<label>URL</label><input id="pg-cr-wd-url" placeholder="https://dav.example.com/remote.php/dav/files/user"><div class="form-row"><div><label>用户名</label><input id="pg-cr-wd-user" autocomplete="off"></div><div><label>密码</label><input id="pg-cr-wd-pass" type="password" autocomplete="new-password"></div></div>`;
    else if (provider === 'sftp') html = `<div class="form-row"><div><label>主机</label><input id="pg-cr-sftp-host" placeholder="backup.example.com"></div><div><label>端口（可空）</label><input id="pg-cr-sftp-port" type="number" min="1" max="65535"></div></div><div class="form-row"><div><label>用户名</label><input id="pg-cr-sftp-user" autocomplete="off"></div><div><label>密码（必填）</label><input id="pg-cr-sftp-pass" type="password" autocomplete="new-password"></div></div><label>私钥路径（可空）</label><input id="pg-cr-sftp-key" placeholder="/root/.ssh/id_ed25519"><p class="sub">密码为必填项；私钥路径可额外指定，文件需对控制面可读。</p>`;
    else if (provider === 'ftp') html = `<div class="form-row"><div><label>主机</label><input id="pg-cr-ftp-host" placeholder="ftp.example.com"></div><div><label>端口（可空）</label><input id="pg-cr-ftp-port" type="number" min="1" max="65535"></div></div><div class="form-row"><div><label>用户名</label><input id="pg-cr-ftp-user" autocomplete="off"></div><div><label>密码</label><input id="pg-cr-ftp-pass" type="password" autocomplete="new-password"></div></div><label class="check-line"><input type="checkbox" id="pg-cr-ftp-tls"><span>使用显式 FTPS（TLS）</span></label>`;
    else if (provider === 'custom') html = `<label>自定义配置键值（必须包含 type；所有值均为字符串）</label><div id="pg-cr-custom-kv">${uiKvHtml({type:''})}</div><button class="btn sm" type="button" onclick="uiKvAdd('pg-cr-custom-kv')">添加配置项</button><p class="sub">用于 rclone 后端未内置的自定义类型；配置会加密保存，创建后密文显示为 ***。</p>`;
    box.innerHTML = html;
  };
  window.pgCreateCloudRemote = () => { modal('新增云端远端', `<div class="form-row"><div><label>名称（字母、数字、_、-、.，最长 48 字符）</label><input id="pg-cr-name" maxlength="48" placeholder="oss-backup"></div><div><label>类型</label><select id="pg-cr-provider" onchange="pgCloudProviderFields(this.value)"><option value="s3">S3 对象存储</option><option value="webdav">WebDAV</option><option value="sftp">SFTP</option><option value="ftp">FTP</option><option value="custom">自定义</option></select></div></div><label class="check-line"><input type="checkbox" id="pg-cr-enabled" checked><span>启用该远端</span></label><div id="pg-cr-provider-box" style="margin-top:8px"></div><div class="form-actions"><button class="btn primary" onclick="pgSaveCloudRemote()">创建</button></div>`); pgCloudProviderFields('s3'); };
  window.pgSaveCloudRemote = () => run(async () => {
    const provider = val('pg-cr-provider'); let config = {};
    if (provider === 's3') config = { endpoint:val('pg-cr-s3-endpoint'), bucket:val('pg-cr-s3-bucket'), access_key_id:val('pg-cr-s3-ak'), secret_access_key:val('pg-cr-s3-sk') };
    else if (provider === 'webdav') config = { url:val('pg-cr-wd-url'), user:val('pg-cr-wd-user'), password:val('pg-cr-wd-pass') };
    else if (provider === 'sftp') { config = { host:val('pg-cr-sftp-host'), user:val('pg-cr-sftp-user'), password:val('pg-cr-sftp-pass') }; const port=val('pg-cr-sftp-port'); const key=val('pg-cr-sftp-key'); if(port) config.port=Number(port); if(key) config.key_file=key; }
    else if (provider === 'ftp') { config = { host:val('pg-cr-ftp-host'), user:val('pg-cr-ftp-user'), password:val('pg-cr-ftp-pass'), tls:chk('pg-cr-ftp-tls') }; const port=val('pg-cr-ftp-port'); if(port) config.port=Number(port); }
    else if (provider === 'custom') { config = uiKvRead('pg-cr-custom-kv'); if (!config.type || !String(config.type).trim()) throw new Error('自定义配置必须包含 type'); }
    if (!config.endpoint && provider === 's3') throw new Error('请填写 S3 Endpoint');
    await api('/cloud/remotes', { method:'POST', body:{ name:val('pg-cr-name'), provider, config, enabled:chk('pg-cr-enabled') } }); closeModal(); toast('云端远端已创建', 'ok'); pgReload();
  });

  window.pgCreateCloudJob = async () => {
    try {
      const remotes = R(await api('/cloud/remotes').catch(()=>({items:[]})));
      if (!remotes.length) { toast('请先新增云端远端', 'warn'); return; }
      modal('新建云端传输任务', `<div class="form-row"><div><label>任务名称</label><input id="pg-cj-name" maxlength="64"></div><div><label>云端远端</label><select id="pg-cj-remote">${remotes.map(x=>`<option value="${E(x.id)}">${E(x.name||x.id)}（${E(x.provider||'-')}）</option>`).join('')}</select></div><div><label>传输方向</label><select id="pg-cj-dir"><option value="push">上传（本地 → 云端）</option><option value="pull">下载（云端 → 本地）</option></select></div></div><div class="form-row"><div><label>本地目录（服务器绝对路径，必须存在）</label><input id="pg-cj-local" placeholder="/mnt/pool/photos"></div><div><label>远端路径（相对路径，可空）</label><input id="pg-cj-remote-path" placeholder="backup/photos"></div></div><label>定时计划 Cron（5 段，可空表示仅手动运行）</label><input id="pg-cj-schedule" placeholder="0 2 * * *"><label class="check-line"><input type="checkbox" id="pg-cj-delete"><span>传输时删除云端/本地多出的文件（镜像模式）</span></label><label class="check-line"><input type="checkbox" id="pg-cj-enabled" checked><span>启用该任务</span></label><div class="form-actions"><button class="btn primary" onclick="pgSaveCloudJob()">创建</button></div>`);
    } catch (e) { showErr(e); }
  };
  window.pgSaveCloudJob = () => run(async () => {
    await api('/cloud/jobs', { method:'POST', body:{ name:val('pg-cj-name'), remote_id:val('pg-cj-remote'), remote_path:val('pg-cj-remote-path'), local_path:val('pg-cj-local'), direction:val('pg-cj-dir'), schedule:val('pg-cj-schedule'), delete_extra:chk('pg-cj-delete'), enabled:chk('pg-cj-enabled') } }); closeModal(); toast('云端传输任务已创建', 'ok'); pgReload();
  });

  // ================= 客户端同步 =================
  define('sync', '客户端同步', '多端设备、同步文件夹、配对与 PC/移动端备份计划分开管理。', [
    { label:'同步文件夹', render: async el => {
      const r = await S('/client-sync',{}); const folders = R(r, ['folders']);
      const rows = folders.map(f=>[E(f.name||f.path||f.id),E(f.path||f.dataset_id||'-'),fmtDate(f.created_at),`<div class="row-actions">${B('配对设备','pgPairSync('+js(String(f.id))+')')}${B('删除','pgAct(\'DELETE\',\'/client-sync/folders/'+encodeURIComponent(f.id)+'\',null,\'删除该同步文件夹？\',\'已删除\')','sm danger')}</div>`]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>同步文件夹</h3>${B('新建文件夹','pgCreateSyncFolder()','primary')}</div>${table(['文件夹','路径','创建时间','操作'],rows,'暂无同步文件夹')}</div>`;
    }},
    { label:'设备与配对', render: async el => {
      const r = await S('/client-sync',{}); const devs = R(r, ['devices']);
      const rows = devs.map(d=>[E(d.name||d.device_name||d.id),E(d.kind||d.platform||'-'),fmtDate(d.last_seen_at||d.paired_at||d.created_at),B('撤销设备','pgAct(\'DELETE\',\'/client-sync/devices/'+encodeURIComponent(d.id)+'\',null,\'撤销该设备同步权限？\',\'设备已撤销\')','sm danger')]);
      el.innerHTML = `<div class="card"><h3>已配对设备</h3>${table(['设备','平台','最近活动','操作'],rows,'暂无配对设备')}${PRE('设备原始数据',devs)}</div>`;
    }},
    { label:'PC 备份计划', render: async el => {
      const r = await S('/client-backup/pc/plans',{items:[]}); const rows = R(r).map(p=>[E(p.name||p.id),E(p.schedule||'-'),E(p.target||p.path||'-'),fmtDate(p.created_at),`<div class="row-actions">${B('删除','pgAct(\'DELETE\',\'/client-backup/pc/plans/'+encodeURIComponent(p.id)+'\',null,\'删除该 PC 备份计划？\',\'已删除\')','sm danger')}</div>`]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>PC 备份计划</h3>${B('新建计划','pgCreatePcPlan()','primary')}</div>${table(['名称','计划','目标','创建时间','操作'],rows,'暂无 PC 备份计划')}</div>`;
    }},
    { label:'移动端备份', render: async el => {
      const r = await S('/client-backup/mobile',{items:[]}); const rows = R(r).map(m=>[E(m.name||m.id),E(m.platform||'-'),E(m.status||'-'),fmtDate(m.created_at),B('删除','pgAct(\'DELETE\',\'/client-backup/mobile/'+encodeURIComponent(m.id)+'\',null,\'删除该移动端备份记录？\',\'已删除\')','sm danger')]);
      el.innerHTML = `<div class="card"><h3>移动端备份</h3>${table(['设备','平台','状态','创建时间','操作'],rows,'暂无移动端备份')}</div>`;
    }}
  ]);
  window.pgPairSync = id => run(async()=>{ const r = await api('/client-sync/folders/'+encodeURIComponent(id)+'/pairings',{method:'POST',body:{}}); modal('设备配对码', `<div class="kv"><div class="k">配对码</div><div>${E(r.code||r.pairing_code||'-')}</div><div class="k">过期时间</div><div>${fmtDate(r.expires_at)}</div></div><p class="sub">在客户端输入配对码完成同步文件夹绑定。</p><div class="form-actions"><button class="btn primary" onclick="closeModal()">关闭</button></div>`); });
  window.pgCreateSyncFolder = () => modal('新建同步文件夹', `<label>文件夹名称（最长 64 字符，不能包含 /）</label><input id="pg-sf-name" maxlength="64" placeholder="照片备份"><label>服务器本地目录（绝对路径，必须已存在）</label><input id="pg-sf-path" placeholder="/mnt/pool/sync/photos"><label class="check-line"><input type="checkbox" id="pg-sf-enabled" checked><span>启用该同步文件夹</span></label><div class="form-actions"><button class="btn primary" onclick="pgSaveSyncFolder()">创建</button></div>`);
  window.pgSaveSyncFolder = () => run(async () => {
    await api('/client-sync/folders', { method:'POST', body:{ name:val('pg-sf-name'), local_path:val('pg-sf-path'), enabled:chk('pg-sf-enabled') } }); closeModal(); toast('同步文件夹已创建', 'ok'); pgReload();
  });

  window.pgCreatePcPlan = async () => {
    try {
      const targets = R(await api('/backup/targets').catch(()=>({items:[]})));
      if (!targets.length) { toast('请先创建备份目标', 'warn'); return; }
      modal('新建 PC 备份计划', `<label>计划名称</label><input id="pg-pcp-name" maxlength="64" placeholder="办公室电脑"><label>备份目标</label><select id="pg-pcp-target">${targets.map(t=>`<option value="${E(t.id)}">${E(t.name||t.id)}（${E(t.kind||'-')}）</option>`).join('')}</select><label>要备份的路径（每行一个绝对路径，最多 32 个）</label><textarea id="pg-pcp-includes" rows="4" placeholder="/Users/me/Documents&#10;/Users/me/Pictures"></textarea><label>排除模式（每行一个，可空）</label><textarea id="pg-pcp-excludes" rows="3" placeholder="*.tmp&#10;node_modules"></textarea><div class="form-actions"><button class="btn primary" onclick="pgSavePcPlan()">创建</button></div>`);
    } catch (e) { showErr(e); }
  };
  window.pgSavePcPlan = () => run(async () => {
    const include_paths = ($('#pg-pcp-includes').value||'').split(/\n/).map(x=>x.trim()).filter(Boolean);
    const exclude = ($('#pg-pcp-excludes').value||'').split(/\n/).map(x=>x.trim()).filter(Boolean);
    if (!include_paths.length) throw new Error('至少填写一个要备份的路径');
    if (include_paths.length > 32) throw new Error('最多填写 32 个备份路径');
    await api('/client-backup/pc/plans', { method:'POST', body:{ name:val('pg-pcp-name'), target_id:val('pg-pcp-target'), include_paths, exclude } }); closeModal(); toast('PC 备份计划已创建', 'ok'); pgReload();
  });

  // ================= K8s 服务 =================
  define('k8s', 'K8s 轻量编排', '集群服务状态、Deployment 与 Pod 日志分开管理。', [
    { label:'服务与部署', render: async el => {
      const r = await S('/k8s/status',{}); const deps = R(r, ['deployments']);
      const rows = deps.map(d=>[E(d.namespace||'default'),E(d.name),E(d.replicas??d.ready_replicas??'-'),E(d.image||'-'),`<div class="row-actions">${B('扩缩容','pgScaleK8s('+js(String(d.namespace||'default'))+','+js(String(d.name))+','+js(Number(d.replicas||1))+')')}${B('日志','pgK8sLogs('+js(String(d.namespace||'default'))+','+js(String(d.name))+')')}${B('删除','pgAct(\'DELETE\',\'/k8s/deployments/'+encodeURIComponent(d.namespace||'default')+'/'+encodeURIComponent(d.name)+'\',null,\'删除该 Deployment？\',\'已删除\')','sm danger')}</div>`]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>K3s 服务</h3>${['start','stop','restart'].map(a=>B(a==='start'?'启动':a==='stop'?'停止':'重启','pgAct(\'POST\',\'/k8s/service\',{action:'+js(a)+'},\'确认对 K3s 服务执行 '+a+'？\',\'操作已执行\')')).join('')}${B('创建 Deployment','pgCreateK8sDeployment()','primary')}</div>${KV(r)}${table(['命名空间','名称','副本','镜像','操作'],rows,'暂无 Deployment')}</div>`;
    }}
  ]);
  window.pgCreateK8sDeployment = () => modal('创建 Deployment', `<div class="form-row"><div><label>命名空间（小写 DNS 标签）</label><input id="pg-kd-ns" value="default" placeholder="default"></div><div><label>名称（小写 DNS 标签）</label><input id="pg-kd-name" placeholder="demo-app"></div></div><label>容器镜像</label><input id="pg-kd-image" placeholder="nginx:1.27"><label>副本数（1–50）</label><input id="pg-kd-replicas" type="number" min="1" max="50" value="1"><div class="form-actions"><button class="btn primary" onclick="pgSaveK8sDeployment()">创建</button></div>`);
  window.pgSaveK8sDeployment = () => run(async () => {
    const replicas = Number(val('pg-kd-replicas')); if (!Number.isInteger(replicas) || replicas < 1 || replicas > 50) throw new Error('副本数必须为 1–50 的整数');
    await api('/k8s/deployments', { method:'POST', body:{ namespace:val('pg-kd-ns'), name:val('pg-kd-name'), image:val('pg-kd-image'), replicas } }); closeModal(); toast('Deployment 已创建', 'ok'); pgReload();
  });
  window.pgScaleK8s = async (ns,name,cur) => { const n = await uiPrompt({title:'调整副本数',label:'目标副本数（1–50）',type:'number',value:String(cur),min:1,max:50}); if (n===null) return; const replicas=Number(n); if(!Number.isInteger(replicas)||replicas<1||replicas>50){ toast('副本数必须为 1–50 的整数','err'); return; } pgAct('POST','/k8s/deployments/'+encodeURIComponent(ns)+'/'+encodeURIComponent(name)+'/scale',{replicas},null,'副本数已更新'); };
  window.pgK8sLogs = (ns,name) => run(async()=>{ const r=await api('/k8s/logs?namespace='+encodeURIComponent(ns)+'&deployment='+encodeURIComponent(name)); modal('K8s 日志 · '+name, (typeof r === 'string' || (r && r.logs)) ? `<pre class="code" style="white-space:pre-wrap;max-height:60vh;overflow:auto">${esc(typeof r === 'string' ? r : r.logs)}</pre>` : V(r)); });

  // ================= AI 与检索 =================
  define('ai', 'AI 助手与检索', '模型对话、OCR 搜索与向量语义检索分开使用。', [
    { label:'AI 助手', render: async el => {
      const r = await S('/ai/assistant',{}); const hist = R(r, ['messages','history']);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>AI 助手</h3><button class="btn sm danger" onclick="pgAct('POST','/ai/assistant/clear',{},'清空全部助手对话历史？','历史已清空')">清空历史</button></div><div id="pg-ai-hist" style="max-height:44vh;overflow:auto">${hist.length?hist.map(m=>`<div class="card" style="margin:6px 0;padding:10px"><b>${E(m.role||m.role_name||'-')}</b><p style="white-space:pre-wrap">${E(m.content||m.text||m.message||'')}</p></div>`).join(''):'<div class="empty">暂无对话记录</div>'}</div><label style="margin-top:10px">提问</label><textarea id="pg-ai-q" rows="3" placeholder="输入问题，例如：整理最近备份失败的告警原因"></textarea><div class="form-actions"><button class="btn primary" onclick="pgAskAi()">发送</button></div></div>`;
    }},
    { label:'OCR 文本搜索', render: async el => {
      el.innerHTML = `<div class="card"><h3>搜索图片中的文字</h3><div class="toolbar"><input id="pg-ocr-q" placeholder="输入关键字"><button class="btn sm primary" onclick="pgOcrSearch()">搜索</button><button class="btn sm" onclick="pgAct('POST','/ai/ocr',{},'对尚未识别的图片执行 OCR？','OCR 任务已启动')">运行 OCR 索引</button></div><div id="pg-ocr-res" class="sub">输入关键字后开始搜索</div><div id="pg-ocr-all" class="sub"></div></div>`;
      const r = await S('/ai/ocr',{items:[]}); const el2 = $('#pg-ocr-all'); if(el2) el2.innerHTML = `<h3 style="margin-top:12px">最近 OCR 记录</h3>` + table(['媒体','文本摘要','时间'],R(r).slice(0,50).map(o=>[E(o.media_path||o.path||'-'),E((o.text||o.ocr_text||'').slice(0,120)),fmtDate(o.updated_at||o.created_at)]),'暂无 OCR 记录');
    }},
    { label:'向量语义检索', render: async el => {
      const st = await S('/ai/vectors',{}); el.innerHTML = `<div class="card"><h3>向量索引</h3>${KV(st)}<div class="toolbar"><button class="btn sm primary" onclick="pgAct('POST','/ai/vectors/index',{},'启动向量索引构建？','索引任务已启动')">构建/更新索引</button><button class="btn sm danger" onclick="pgAct('POST','/ai/vectors/clear',{},'清空全部向量索引？','向量索引已清空')">清空索引</button></div></div><div class="card" style="margin-top:14px"><h3>语义搜索</h3><div class="toolbar"><input id="pg-vec-q" placeholder="例如：海边日落照片"><button class="btn sm primary" onclick="pgVecSearch()">搜索</button></div><div id="pg-vec-res" class="sub">输入描述后开始搜索</div></div>`;
    }}
  ]);
  window.pgAskAi = () => run(async()=>{ const q=val('pg-ai-q'); if(!q) throw new Error('请输入问题'); const r=await api('/ai/assistant',{method:'POST',body:{message:q}}); toast('已回答','ok'); pgReload(); return r; });
  window.pgOcrSearch = () => run(async()=>{ const q=val('pg-ocr-q'); const r=await api('/ai/ocr/search?q='+encodeURIComponent(q)); const items=R(r); $('#pg-ocr-res').innerHTML=table(['媒体','匹配文本'],items.slice(0,50).map(o=>[E(o.media_path||o.path||'-'),E(o.text||o.snippet||o.ocr_text||'')]),'没有匹配的 OCR 记录'); });
  window.pgVecSearch = () => run(async()=>{ const q=val('pg-vec-q'); const r=await api('/ai/vectors/search?q='+encodeURIComponent(q)); const items=R(r); $('#pg-vec-res').innerHTML=table(['媒体','相似度'],items.slice(0,50).map(o=>[E(o.media_path||o.path||o.name||'-'),E(o.score!=null?Number(o.score).toFixed(3):'-')]),'没有匹配结果'); });

  // ================= 个人空间 =================
  define('seek', '我的空间（Seek）', '个人空间项目与成员管理分开；成员只在项目详情中维护。', [
    { label:'项目列表', render: async el => {
      const r = await S('/seek/projects',{items:[]}); const rows = R(r).map(p=>[E(p.name),E(p.description||'-'),E(p.role||'-'),fmtDate(p.created_at),`<div class="row-actions">${B('成员','pgSeekMembers('+js(String(p.id))+','+js(p.name||'')+')')}${B('浏览','pgSeekBrowse('+js(String(p.id))+','+js(p.name||'')+')')}${B('删除','pgAct(\'DELETE\',\'/seek/projects/'+encodeURIComponent(p.id)+'\',null,\'删除该项目？\',\'已删除\')','sm danger')}</div>`]);
      el.innerHTML = `<div class="card"><div class="toolbar"><h3>个人空间项目</h3>${B('新建项目','pgCreateSeekProject()','primary')}</div>${table(['项目','说明','角色','创建时间','操作'],rows,'暂无个人空间项目')}</div>`;
    }}
  ]);
  window.pgCreateSeekProject = () => modal('新建个人空间项目', `<label>项目名称（最长 64 字符）</label><input id="pg-sk-name" maxlength="64" placeholder="家庭影音"><label>项目说明（可空）</label><textarea id="pg-sk-desc" rows="2"></textarea><label>授权目录（每行一个服务器绝对路径，可空，最多 32 个）</label><textarea id="pg-sk-folders" rows="3" placeholder="/mnt/pool/media"></textarea><label>允许的扩展名（逗号分隔，可空使用默认媒体扩展名）</label><input id="pg-sk-exts" placeholder="jpg,png,mp4,mp3,pdf"><div class="form-actions"><button class="btn primary" onclick="pgSaveSeekProject()">创建</button></div>`);
  window.pgSaveSeekProject = () => run(async () => {
    const allowed_folders = ($('#pg-sk-folders').value||'').split(/\n/).map(x=>x.trim()).filter(Boolean);
    const allowed_extensions = val('pg-sk-exts').split(/[\s,，]+/).map(x=>x.trim()).filter(Boolean);
    await api('/seek/projects', { method:'POST', body:{ name:val('pg-sk-name'), description:val('pg-sk-desc'), allowed_folders, allowed_extensions } }); closeModal(); toast('个人空间项目已创建', 'ok'); pgReload();
  });
  window.pgSeekMembers = (id,name) => run(async()=>{ const [m,u] = await Promise.all([api('/seek/projects/'+encodeURIComponent(id)+'/members'), api('/users?page_size=200').catch(()=>({items:[]}))]); modal('项目成员 · '+name, `<p class="sub">当前成员：${m.items&&m.items.length?esc(m.items.map(x=>x.username||x.display_name||x.user_id).join('、')):'无'}</p><label>添加成员</label><select id="pg-sm-user">${R(u).map(x=>`<option value="${E(x.id)}">${E(x.display_name||x.username)}</option>`).join('')}</select><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ await api('/seek/projects/${encodeURIComponent(id)}/members',{method:'POST',body:{user_id:val('pg-sm-user')}}); closeModal(); toast('成员已添加','ok'); })">添加</button></div>`); });
  window.pgSeekBrowse = (id,name) => run(async()=>{ const r=await api('/seek/projects/'+encodeURIComponent(id)+'/browse'); modal('浏览 · '+name, table(['名称','类型','大小','修改时间'],R(r).map(x=>[E(x.name),x.is_dir?'目录':'文件',x.is_dir?'-':fmtBytes(x.size||0),fmtDate(x.modified_at||x.updated_at)]),'目录为空')); });

  // ================= 网络页扩展：逻辑接口 / 无线 / 配置试用 / UPnP =================
  window.loadNetworkExtras = async (ifaces=[]) => {
    const log = $('#net-logical'), wifi = $('#net-wifi'), trial = $('#net-trial');
    if (log) {
      try {
        const r = await api('/network/interfaces/logical'); const items = R(r);
        log.innerHTML = `<div class="toolbar"><h3>逻辑接口（VLAN / Bond / Bridge）</h3>${B('新建逻辑接口','pgCreateLogical()','primary')}</div>${table(['名称','类型','父接口/成员','VLAN','状态','操作'],items.map(x=>[E(x.name||'-'),E(x.kind||'-'),E(x.parent||(x.members||[]).join(', ')||'-'),E(x.vlan_id??'-'),x.up===false?tag('未启用','warn'):tag('可用','ok'),B('删除','pgAct(\'DELETE\',\'/network/interfaces/'+encodeURIComponent(x.name||'')+'\',null,\'删除该逻辑接口？\',\'已删除\')','sm danger')]),'暂无逻辑接口')}`;
      } catch(e) { log.innerHTML = `<div class="empty">逻辑接口加载失败：${E(e.message)}</div>`; }
    }
    if (trial) {
      try {
        const tr = await api('/network/trials/active');
        trial.innerHTML = tr.active ? `<div class="card" style="border-color:#b45309"><h3>网络配置试用中 ${tag('待确认','warn')}</h3><p class="sub">动作：${E(tr.action||'-')} · 目标：${E(tr.target||'-')} · 到期：${fmtDate(tr.expires_at)}</p><div class="toolbar"><button class="btn sm primary" onclick="pgAct('POST','/network/trials/${encodeURIComponent(tr.trial_token)}/commit',{},'提交并保留本次网络配置？','网络配置已提交')">提交并保留</button><button class="btn sm danger" onclick="pgAct('POST','/network/trials/${encodeURIComponent(tr.trial_token)}/rollback',{},'回滚到修改前的网络配置？','已回滚')">回滚</button></div></div>` : '';
      } catch(_) { trial.innerHTML = ''; }
    }
    if (wifi) {
      wifi.innerHTML = `<div class="toolbar"><h3>无线网络</h3>${B('扫描附近 Wi-Fi','pgWifiScan()')}<span class="sub">无线配置保存后进入试用期，需在顶部提示条提交</span></div><div id="pg-wifi-list" class="sub">点击“扫描附近 Wi-Fi”发现网络</div>`;
    }
    if (!window._pgNetIfaces || !window._pgNetIfaces.length) window._pgNetIfaces = ifaces.map(i=>i.name).filter(Boolean);
  };
  window.pgCreateLogical = () => modal('新建逻辑接口', `<div class="form-row"><div><label>类型</label><select id="pg-li-kind"><option value="vlan">VLAN</option><option value="bond">Bond</option><option value="bridge">Bridge</option></select></div><div><label>名称（可空自动生成）</label><input id="pg-li-name" placeholder="br0"></div><div><label>父接口（VLAN 必填）</label><input id="pg-li-parent" placeholder="eth0"></div><div><label>VLAN ID（VLAN 必填）</label><input id="pg-li-vlan" type="number" min="1" max="4094"></div></div><label>成员接口（Bond / Bridge，逗号分隔）</label><input id="pg-li-members" placeholder="eth0,eth1"><label>Bond 模式（可空，默认 802.3ad）</label><input id="pg-li-mode" placeholder="active-backup"></div><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ await api('/network/interfaces/logical',{method:'POST',body:{kind:val('pg-li-kind'),name:val('pg-li-name')||null,parent:val('pg-li-parent')||null,vlan_id:val('pg-li-vlan')?Number(val('pg-li-vlan')):null,members:val('pg-li-members').split(',').map(x=>x.trim()).filter(Boolean),mode:val('pg-li-mode')||null}}); closeModal(); toast('逻辑接口已创建','ok'); go('network'); })">创建</button></div>`);
  window.pgWifiScan = () => run(async()=>{ const box=$('#pg-wifi-list'); box.textContent='扫描中…'; const r=await api('/network/wifi/scan'); const ifs=R(r, ['interfaces']), nets=R(r, ['networks']); window._pgWifi = {ifs, nets, raw:r}; if(!r.supported && !nets.length){ box.innerHTML=`<div class="empty">${E(r.message||'未发现受支持的无线网卡')}</div>`; return; } box.innerHTML = table(['网络名称（SSID）','接口','信号','加密','操作'],nets.map(n=>[E(n.ssid||'(隐藏网络)'),E(n.interface||n.iface||'-'),n.signal!=null?E(n.signal)+' dBm':'-',E((n.security||[]).join('/')||'开放'),B('连接','pgWifiConnect('+js(String(n.ssid||''))+','+js(String(n.interface||n.iface||(ifs[0]||'')))+','+js((n.security||[]).join(','))+')','sm primary')]),'未扫描到无线网络'); });
  window.pgWifiConnect = (ssid,iface,sec) => modal('连接 Wi-Fi · '+ssid, `<label>无线接口</label><input id="pg-wc-if" value="${E(iface)}"><label>SSID</label><input id="pg-wc-ssid" value="${E(ssid)}"><label>加密方式</label><input id="pg-wc-sec" value="${E(sec||'WPA2')}"><label>密码</label><input id="pg-wc-pass" type="password" autocomplete="new-password"><label class="sub"><input id="pg-wc-hidden" type="checkbox" style="width:auto"> 隐藏网络</label><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ await api('/network/wifi/connect',{method:'POST',body:{interface:val('pg-wc-if'),ssid:val('pg-wc-ssid'),security:val('pg-wc-sec'),password:val('pg-wc-pass'),hidden:chk('pg-wc-hidden')}}); closeModal(); toast('无线配置已保存，请在提示条确认试用','ok'); go('network'); })">连接</button></div>`);
  window.showUpnp = () => run(async()=>{
    const r = await api('/network/upnp'); const rows = R(r).map(x=>[E(x.protocol),E(x.external_port),E(x.internal_ip)+':'+E(x.internal_port),E(x.description||'-'),x.enabled===false?tag('停用','warn'):tag('启用','ok'),B('删除','pgAct(\'DELETE\',\'/network/upnp/'+encodeURIComponent(x.id)+'\',null,\'删除该 UPnP 映射？\',\'已删除\')','sm danger')]);
    modal('UPnP 端口映射', `<div class="toolbar"><select id="pg-upnp-proto"><option value="tcp">TCP</option><option value="udp">UDP</option></select><input id="pg-upnp-ext" type="number" placeholder="外部端口" style="max-width:120px"><input id="pg-upnp-ip" placeholder="内网 IPv4" style="max-width:150px"><input id="pg-upnp-int" type="number" placeholder="内部端口" style="max-width:120px"><input id="pg-upnp-desc" placeholder="描述"></div><div class="toolbar"><button class="btn sm primary" onclick="run(async()=>{ await api('/network/upnp',{method:'POST',body:{protocol:val('pg-upnp-proto'),external_port:Number(val('pg-upnp-ext')),internal_ip:val('pg-upnp-ip'),internal_port:Number(val('pg-upnp-int')),description:val('pg-upnp-desc')}}); closeModal(); toast('UPnP 映射已添加','ok'); showUpnp(); })">添加映射</button></div>${table(['协议','外部端口','内网目标','描述','状态','操作'],rows,'暂无 UPnP 映射')}`);
  });


  // ================= 补齐既有页面缺失的交互回调 =================
  window.delBackupTarget = async id => { if (!await uiConfirm('删除该备份目标？已有仓库文件不会被删除。')) return; run(async()=>{ await api('/backup/targets/'+encodeURIComponent(id),{method:'DELETE'}); toast('备份目标已删除','ok'); loadBackup(); }); };
  window.delBackupJob = async id => { if (!await uiConfirm('删除该备份任务？已生成的恢复点仍保留在目标仓库中。')) return; run(async()=>{ await api('/backup/jobs/'+encodeURIComponent(id),{method:'DELETE'}); toast('备份任务已删除','ok'); loadBackup(); }); };
  window.showTargetSnaps = (id,name) => run(async()=>{ const r=await api('/backup/targets/'+encodeURIComponent(id)+'/snapshots'); const items=R(r); modal('仓库快照 · '+name, table(['快照 ID','时间','大小'],items.map(x=>[`<span class="code">${E(x.id||x.snapshot_id||'-')}</span>`,fmtDate(x.time||x.created_at),x.size_bytes!=null?fmtBytes(x.size_bytes):'-']),'暂无仓库快照')); });
  window.saveManagementPorts = () => run(async()=>{ const http=Number($('#mp-http')?.value), https=Number($('#mp-https')?.value); if(!http||!https) throw new Error('请输入 HTTP 与 HTTPS 端口'); await api('/network/management-ports',{method:'PUT',body:{http_port:http,https_port:https}}); toast('管理端口已保存','ok'); netTab(0); });
  window.refreshPackages = async () => { await api('/system/packages/refresh',{method:'POST',body:{}}); toast('组件仓库索引已刷新','ok'); };
  window.showAppSandbox = a => { a = a || {}; modal('应用沙箱 · '+(a.name||a.id), `<div class="form-row"><div><label>沙箱</label><select id="pg-sb-en"><option value="true" ${a.sandbox_enabled?'selected':''}>开启</option><option value="false" ${a.sandbox_enabled?'':'selected'}>关闭</option></select></div><div><label>根文件系统</label><select id="pg-sb-ro"><option value="false" ${a.read_only?'':'selected'}>可写</option><option value="true" ${a.read_only?'selected':''}>只读</option></select></div><div><label>PID 上限</label><input id="pg-sb-pids" type="number" min="16" value="${E(a.pids_limit||256)}"></div><div><label>内存上限（MiB，0 不限）</label><input id="pg-sb-mem" type="number" min="0" value="${E(a.memory_mb||0)}"></div><div><label>CPU 核数（可空）</label><input id="pg-sb-cpu" value="${E(a.cpu_limit||'')}"></div></div><p class="sub">修改沙箱参数会重建容器，请确认应用可短暂中断。</p><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ await api('/apps/${encodeURIComponent(a.id||'')}/sandbox',{method:'PUT',body:{sandbox_enabled:val('pg-sb-en')==='true',read_only:val('pg-sb-ro')==='true',pids_limit:Number(val('pg-sb-pids')),memory_mb:Number(val('pg-sb-mem')||0),cpu_limit:val('pg-sb-cpu')}}); closeModal(); toast('沙箱设置已保存','ok'); loadApps(); })">保存</button></div>`); };
  window.addPoolCache = pool => run(async()=>{ const disk=$('#pc-disk')?.value, tier=$('#pc-tier')?.value; if(!disk) throw new Error('请选择 SSD 磁盘'); await api('/storage/ssd-cache/'+encodeURIComponent(pool),{method:'POST',body:{disk,tier}}); closeModal(); toast('缓存设备已添加','ok'); if(typeof loadStorage==='function') await loadStorage({force:true}); });
  window.showNewFileRequest = () => run(async()=>{
    const ds = R(await api('/files/datasets').catch(()=>({items:[]})));
    modal('新建文件收集请求', `<div class="form-row"><div><label>数据集</label><select id="pg-fr-ds">${ds.map(d=>`<option value="${E(d.id)}">${E(d.name)}</option>`).join('')}</select></div><div><label>收件目录（可空）</label><input id="pg-fr-sub" placeholder="uploads/2026"></div><div><label>标题</label><input id="pg-fr-title" placeholder="请上传活动照片"></div></div><label>说明（可空）</label><textarea id="pg-fr-desc" rows="2"></textarea><div class="form-row"><div><label>有效期（天 1–90）</label><input id="pg-fr-days" type="number" value="7" min="1" max="90"></div><div><label>最多文件数</label><input id="pg-fr-max" type="number" value="100" min="1" max="10000"></div><div><label>最大总容量（MiB）</label><input id="pg-fr-total" type="number" value="1024" min="1"></div><div><label>单文件上限（MiB，可空）</label><input id="pg-fr-one" type="number" min="1"></div></div><label>访问密码（可空）</label><input id="pg-fr-pass" type="password" autocomplete="new-password"><label>允许扩展名（逗号分隔，可空）</label><input id="pg-fr-exts" placeholder="jpg,png,pdf"><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ const one=val('pg-fr-one'); const r=await api('/file-requests',{method:'POST',body:{dataset_id:val('pg-fr-ds'),subpath:val('pg-fr-sub'),title:val('pg-fr-title'),description:val('pg-fr-desc'),password:val('pg-fr-pass')||null,expires_in_days:Number(val('pg-fr-days')||7),max_files:Number(val('pg-fr-max')||100),max_total_bytes:Number(val('pg-fr-total')||1024)*1024*1024,max_file_bytes:one?Number(one)*1024*1024:null,allowed_extensions:val('pg-fr-exts').split(',').map(x=>x.trim()).filter(Boolean)}}); closeModal(); toast('文件请求已创建','ok'); FILE.view='requests'; renderFileArea(); })">创建</button></div>`);
  });
  window.copyFileRequestUrl = async slug => { const u = location.origin + '/r/' + encodeURIComponent(slug); if (navigator.clipboard) { try { await navigator.clipboard.writeText(u); toast('公开上传链接已复制','ok'); return; } catch(_) {} } await uiPrompt({title:'复制公开上传链接',label:'请手动复制以下公开上传链接',value:u,okText:'关闭'}); };
  window.revokeFileRequest = async id => { if (!await uiConfirm('撤销该文件收集请求？撤销后公开链接立即失效。')) return; run(async()=>{ await api('/file-requests/'+encodeURIComponent(id)+'/revoke',{method:'POST',body:{}}); toast('请求已撤销','ok'); renderFileArea(); }); };
  window.doPasskeyLogin = async () => {
    try {
      if (!window.PublicKeyCredential) return toast('当前浏览器不支持通行密钥', 'err');
      const st = await api('/auth/mfa/passkey/start',{method:'POST',body:{}});
      const pk = st.publicKey || st.options || st;
      const dec = s => { const b = atob(String(s).replace(/-/g,'+').replace(/_/g,'/')); const u = new Uint8Array(b.length); for (let i=0;i<b.length;i++) u[i]=b.charCodeAt(i); return u.buffer; };
      if (pk.challenge) pk.challenge = dec(pk.challenge);
      (pk.allowCredentials||[]).forEach(c => { if (c.id) c.id = dec(c.id); });
      const cred = await navigator.credentials.get({ publicKey: pk });
      const enc = buf => { const b = new Uint8Array(buf); let s=''; for (let i=0;i<b.length;i++) s += String.fromCharCode(b[i]); return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''); };
      const body = { id: cred.id, rawId: enc(cred.rawId), type: cred.type, response: { clientDataJSON: enc(cred.response.clientDataJSON), authenticatorData: enc(cred.response.authenticatorData), signature: enc(cred.response.signature), userHandle: cred.response.userHandle ? enc(cred.response.userHandle) : null } };
      await api('/auth/mfa/passkey/finish',{method:'POST',body});
      toast('通行密钥登录成功','ok'); location.reload();
    } catch (e) { toast(e.message || '通行密钥登录已取消', 'err'); }
  };
  // ================= 快捷跳转到“能力与治理”的单功能页 =================
  if (typeof window.gapSetInitial !== 'function') { /* gap_ext 未加载时保留独立页 */ }
  ['iscsi'].forEach(id => { if (!VIEWS[id]) VIEWS[id] = () => { if (window.gapSetInitial) { gapSetInitial(id); return VIEWS.gaps(); } $('#page').innerHTML = '<div class="empty">能力与治理模块未加载</div>'; }; });
  if (!VIEWS.taskcenter) VIEWS.taskcenter = VIEWS.tasks;
  // ================= 公开分享 / 文件收集页面与启动偏好 =================
  window.initAccountPreferences = window.initAccountPreferences || (() => { try { if (localStorage.getItem('linas.reduce_motion') === '1') document.documentElement.dataset.reduceMotion = '1'; } catch (_) {} });
  window.renderPublic = async token => {
    $('#app').innerHTML = '<div class="auth-wrap"><div class="auth-card"><h1>LINAS 分享</h1><p class="sub">正在加载分享内容…</p></div></div>';
    try {
      const info = await api('/public/links/' + encodeURIComponent(token), { noAuthRedirect:true });
      const needPw = !!info.requires_password;
      const base = '/api/v1/public/links/' + encodeURIComponent(token);
      $('#app').innerHTML = `<div class="auth-wrap"><div class="auth-card"><h1>LINAS 分享</h1><h2>${E(info.name || '共享文件')}</h2><p class="sub">${info.kind === 'directory' ? '目录' : '文件'}${info.size ? ' · ' + fmtBytes(info.size) : ''}${info.expires_at ? ' · 有效期至 ' + fmtDate(info.expires_at) : ''}</p>${needPw ? '<label for="pub-pw">访问密码</label><input id="pub-pw" type="password" autocomplete="off">' : ''}${info.kind === 'file' ? `<div class="form-actions"><button class="btn primary" onclick="pubDownload('${E(token)}',${needPw})">下载文件</button></div>` : ''}${info.allow_upload ? `<hr><h3>上传文件</h3><label for="pub-file">选择文件</label><input id="pub-file" type="file"><div class="form-actions"><button class="btn primary" onclick="pubUpload('${E(token)}',${needPw})">上传</button></div><div id="pub-msg" class="sub"></div>` : ''}</div></div>`;
      if (needPw) { const pw = info.requires_password ? '' : ''; }
    } catch (e) { $('#app').innerHTML = `<div class="auth-wrap"><div class="auth-card"><h1>LINAS 分享</h1><p class="sub">${E(e.message)}</p></div></div>`; }
  };
  window.pubDownload = async (token, needPw) => {
    const pw = needPw ? ($('#pub-pw')?.value || '') : '';
    try {
      const res = await fetch('/api/v1/public/links/' + encodeURIComponent(token) + '/download' + (pw ? '?password=' + encodeURIComponent(pw) : ''), { credentials:'same-origin' });
      if (!res.ok) { let d = {}; try { d = await res.json(); } catch (_) {} throw new Error(errText(d || { title:'下载失败' })); }
      const blob = await res.blob(); const cd = res.headers.get('content-disposition') || ''; const m = cd.match(/filename\*?=(?:UTF-8'')?"?([^";]+)"?/i);
      const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = m ? decodeURIComponent(m[1]) : 'download'; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 3000);
    } catch (e) { toast(e.message || '下载失败', 'err'); }
  };
  window.pubUpload = async (token, needPw) => {
    const f = $('#pub-file')?.files?.[0], msg = $('#pub-msg'); if (!f) return toast('请选择文件', 'err');
    const pw = needPw ? ($('#pub-pw')?.value || '') : '';
    try { if (msg) msg.textContent = '正在上传…'; const res = await fetch('/api/v1/public/links/' + encodeURIComponent(token) + '/upload?name=' + encodeURIComponent(f.name) + (pw ? '&password=' + encodeURIComponent(pw) : ''), { method:'POST', credentials:'same-origin', headers:{ 'Content-Type':'application/octet-stream' }, body:f }); let d = {}; try { d = await res.json(); } catch (_) {} if (!res.ok) throw new Error(errText(d || { title:'上传失败' })); if (msg) msg.textContent = '上传成功'; toast('上传成功', 'ok'); } catch (e) { if (msg) msg.textContent = e.message || '上传失败'; toast(e.message || '上传失败', 'err'); }
  };
  window.renderFileRequest = async slug => {
    $('#app').innerHTML = '<div class="auth-wrap"><div class="auth-card"><h1>LINAS 文件收集</h1><p class="sub">正在加载…</p></div></div>';
    try {
      const r = await api('/public/file-requests/' + encodeURIComponent(slug), { noAuthRedirect:true }); const info = r.item || r;
      if (!r.active && info.state !== 'active') { $('#app').innerHTML = `<div class="auth-wrap"><div class="auth-card"><h1>${E(info.title || '文件收集')}</h1><p class="sub">该文件收集请求已失效（${E(info.state || '')}）。</p></div></div>`; return; }
      $('#app').innerHTML = `<div class="auth-wrap"><div class="auth-card"><h1>${E(info.title || '文件收集')}</h1><p class="sub">${E(info.description || '')}</p><div class="kv"><div class="k">有效期至</div><div>${fmtDate(info.expires_at)}</div><div class="k">剩余份额</div><div>${E(info.remaining_files)} 个文件 / ${fmtBytes(info.remaining_bytes)}</div>${(info.allowed_extensions || []).length ? `<div class="k">允许类型</div><div>${E(info.allowed_extensions.join(', '))}</div>` : ''}<div class="k">单文件上限</div><div>${fmtBytes(info.max_file_bytes)}</div></div>${info.requires_password ? '<label for="fr-pw">访问密码</label><input id="fr-pw" type="password" autocomplete="off">' : ''}<label for="fr-files">选择文件</label><input id="fr-files" type="file" multiple><div class="form-actions"><button class="btn primary" onclick="pubFileRequestUpload('${E(slug)}',${!!info.requires_password})">上传</button></div><div id="fr-msg" class="sub"></div></div></div>`;
    } catch (e) { $('#app').innerHTML = `<div class="auth-wrap"><div class="auth-card"><h1>LINAS 文件收集</h1><p class="sub">${E(e.message)}</p></div></div>`; }
  };
  window.pubFileRequestUpload = async (slug, needPw) => {
    const fs = [...($('#fr-files')?.files || [])], msg = $('#fr-msg'); if (!fs.length) return toast('请选择文件', 'err');
    const pw = needPw ? ($('#fr-pw')?.value || '') : '';
    try {
      let ok = 0;
      for (const f of fs) { if (msg) msg.textContent = `正在上传 ${f.name}（${ok + 1}/${fs.length}）…`; const res = await fetch('/api/v1/public/file-requests/' + encodeURIComponent(slug) + '/files?name=' + encodeURIComponent(f.name), { method:'POST', credentials:'same-origin', headers: needPw ? { 'Content-Type':'application/octet-stream', 'x-request-password': pw } : { 'Content-Type':'application/octet-stream' }, body:f }); let d = {}; try { d = await res.json(); } catch (_) {} if (!res.ok) throw new Error(errText(d || { title:'上传失败' })); ok++; }
      if (msg) msg.textContent = `已上传 ${ok} 个文件`; toast('上传成功', 'ok');
    } catch (e) { if (msg) msg.textContent = e.message || '上传失败'; toast(e.message || '上传失败', 'err'); }
  };


  // ================= 文件管理补充操作：复制 / 解压 / 属性 / 容量 =================
  window.showCopyPath = () => { if (!FILE.ds) return toast('请先选择数据集','err'); modal('复制文件或目录', `<div class="form-row"><div><label for="cp-from">源路径（相对数据集根）</label><input id="cp-from" value="${E(FILE.path||'')}" placeholder="例如 photos/2026"></div><div><label for="cp-to">目标路径</label><input id="cp-to" placeholder="例如 photos/备份"></div></div><label class="acc-check"><input id="cp-over" type="checkbox"><span>目标已存在时覆盖</span></label><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ await api('/files/copy',{method:'POST',body:{dataset_id:FILE.ds,from:val('cp-from'),to:val('cp-to'),overwrite:chk('cp-over')}}); closeModal(); toast('复制完成','ok'); renderFileArea(); })">开始复制</button></div>`); };
  window.showExtractArchive = () => { if (!FILE.ds) return toast('请先选择数据集','err'); modal('解压归档', `<p class="sub">支持后端可识别的 zip/tar 等归档；解压后的路径不得越出数据集。</p><div><label for="ex-path">归档路径</label><input id="ex-path" value="${E(FILE.path||'')}" placeholder="例如 backups/data.zip"></div><div><label for="ex-dest">解压到（可空，默认同目录）</label><input id="ex-dest" placeholder="例如 backups/extracted"></div><label class="acc-check"><input id="ex-over" type="checkbox"><span>目标文件已存在时覆盖</span></label><div class="form-actions"><button class="btn primary" onclick="run(async()=>{ const d=val('ex-dest'); await api('/files/extract',{method:'POST',body:{dataset_id:FILE.ds,path:val('ex-path'),dest:d||null,overwrite:chk('ex-over')}}); closeModal(); toast('已开始解压','ok'); renderFileArea(); })">开始解压</button></div>`); };
  window.showPathStat = () => run(async()=>{ if(!FILE.ds) throw new Error('请先选择数据集'); const r=await api('/files/stat?dataset_id='+encodeURIComponent(FILE.ds)+'&path='+encodeURIComponent(FILE.path||'')); modal('路径属性 · /'+(FILE.path||''), `<div class="kv">${Object.entries(r).filter(([,v])=>typeof v!=='object').map(([k,v])=>`<div class="k">${E(k)}</div><div>${E(v==null?'—':v)}</div>`).join('')}</div>${PRE('完整属性',r)}`); });
  window.showStorageUsage = () => run(async()=>{ if(!FILE.ds) throw new Error('请先选择数据集'); const r=await api('/files/usage?dataset_id='+encodeURIComponent(FILE.ds)); modal('数据集容量统计', `<div class="kv">${Object.entries(r).filter(([,v])=>typeof v!=='object').map(([k,v])=>`<div class="k">${E(k)}</div><div>${E(v==null?'—':v)}</div>`).join('')}</div>${PRE('完整用量数据',r)}`); });

})();
