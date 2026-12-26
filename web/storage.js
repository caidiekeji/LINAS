/* ============================================================
   LINAS Storage Management — redesigned information architecture
   Pool / Dataset tree / Physical disk tables, health overview,
   drawer details, polling and accessible confirmations.
   ============================================================ */
(function(){
  'use strict';

  const ST = {
    overview:null, disks:[], healthMap:new Map(), scrub:{}, fs:null,
    poolByDevice:new Map(), loading:true, seq:0, timer:null,
    filterPool:'all', poolQ:'',
    dsQ:'', dsPool:'', dsEnc:'all',
    diskFilter:'all', diskQ:'',
    sortPool:{key:'name',dir:1}, sortDisk:{key:'device',dir:1}, sortDs:{key:'name',dir:1},
    expanded:new Set(), expandedInit:false,
    selected:{pool:new Set(),dataset:new Set(),disk:new Set()},
    checking:new Set(), snapshots:{}, snapLoading:new Set(),
    drawer:null
  };
  let _debounce=null;

  const ico = (name, cls='') => `<svg class="st-ico ${cls}" aria-hidden="true"><use href="/icons.svg#i-${name}"></use></svg>`;
  const num = n => Number.isFinite(Number(n)) ? Number(n) : 0;
  const pctOf = (used,total) => { const t=num(total); return t>0 ? Math.max(0, (num(used)/t)*100) : null; };
  const statusCls = pct => pct==null ? 'na' : pct>=90 ? 'err' : pct>=80 ? 'warn' : 'ok';

  function copyBtn(text,label){
    return `<button type="button" class="st-copy" aria-label="复制${esc(label)}" title="复制${esc(label)}" onclick="event.stopPropagation();stCopy(${js(text)},${js(label)})">${ico('copy')}</button>`;
  }
  function capBar(used,total,label='容量'){
    const t=num(total), u=num(used), pct=pctOf(u,t), cls=statusCls(pct);
    if(!t) return `<span class="st-cap-na">—</span>`;
    const shown=pct==null?0:Math.min(100,pct);
    return `<div class="st-cap ${cls}">
      <div class="st-cap-top"><span>${fmtBytes(u)} / ${fmtBytes(t)}</span><b>${pct.toFixed(1)}%</b></div>
      <div class="st-bar" role="progressbar" aria-label="${esc(label)}" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${Math.round(shown)}"><span style="--pct:${shown.toFixed(1)}%"></span></div>
    </div>`;
  }
  function smallBar(pct,label='进度'){
    const p=pct==null?null:Math.max(0,Math.min(100,pct));
    return `<div class="st-bar st-bar-sm ${statusCls(p)}" role="progressbar" aria-label="${esc(label)}" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${p==null?'0':Math.round(p)}"><span style="--pct:${p==null?0:p.toFixed(1)}%"></span></div>`;
  }
  function statusBadge(kind,text){
    return `<span class="st-status st-status-${esc(kind)}">${esc(text)}</span>`;
  }
  function poolStatus(p){
    const s=String(p.status||'unknown').toLowerCase();
    if(s==='online') return {kind:'ok',text:'在线'};
    if(s==='degraded') return {kind:'warn',text:'降级'};
    if(['faulted','unavail','removed'].includes(s)) return {kind:'err',text:'故障'};
    if(s==='offline') return {kind:'warn',text:'离线'};
    return {kind:'neutral',text:s.toUpperCase()};
  }
  function encInfo(d){
    if(!d.encrypted) return {kind:'neutral',label:'未加密',icon:'unlock'};
    return d.locked ? {kind:'warn',label:'已锁定',icon:'lock'} : {kind:'ok',label:'已解锁',icon:'unlock'};
  }
  function smartInfo(state){
    if(state==='passed') return {kind:'ok',label:'通过'};
    if(state==='failed') return {kind:'err',label:'故障'};
    if(state==='warning') return {kind:'warn',label:'警告'};
    return {kind:'warn',label:'未知'};
  }
  function scrubPct(scr){
    if(!scr) return null;
    const m=String(scr.scan||scr.status_text||'').match(/(\d+(?:\.\d+)?)\s*%/);
    return m ? Number(m[1]) : null;
  }
  function escRe(s){ return String(s).replace(/[.*+?^${}()|[\]\\]/g,'\\$&'); }
  function hl(text,q){
    const raw=String(text??'');
    if(!q || !q.trim()) return esc(raw);
    const re=new RegExp('('+escRe(q.trim())+')','ig');
    return raw.split(re).map((part,i)=>i%2?`<mark class="st-hl">${esc(part)}</mark>`:esc(part)).join('');
  }
  function sortArrow(table,key){
    const s=table==='pool'?ST.sortPool:table==='disk'?ST.sortDisk:ST.sortDs;
    return s.key===key ? `<span class="st-sort-mark" aria-hidden="true">${ico(s.dir>0?'arrow-up':'arrow-down')}</span>` : '';
  }
  function thSort(table,key,label,cls=''){
    return `<th class="${cls}" aria-sort="${((table==='pool'?ST.sortPool:table==='disk'?ST.sortDisk:ST.sortDs).key===key?'ascending':'none')}"><button type="button" class="st-sort" onclick="stSort(${js(table)},${js(key)})">${esc(label)}${sortArrow(table,key)}</button></th>`;
  }
  function selectedCount(type){ return ST.selected[type]?.size||0; }

  /* ---------- Data loading ---------- */
  async function fetchStorage(){
    const seq=++ST.seq;
    const [ov, disksRes, healthRes, fsRes] = await Promise.all([
      api('/storage/overview'),
      api('/storage/disks').catch(e=>({items:[],error:e.message})),
      api('/storage/disks/health').catch(()=>({items:[]})),
      api('/storage/filesystem-health').catch(e=>({latest:[],items:[],current_mount:null,error:e.message}))
    ]);
    if(seq!==ST.seq) return false;
    const pools=ov.pools||[];
    const scrub={};
    await Promise.all(pools.map(async p=>{
      try { scrub[p.id]=await api('/storage/pools/'+encodeURIComponent(p.id)+'/scrub'); }
      catch(e){ scrub[p.id]={error:e.message,running:false,scan:'状态读取失败'}; }
    }));
    if(seq!==ST.seq) return false;
    ST.overview=ov; ST.disks=disksRes.items||[]; ST.fs=fsRes; ST.scrub=scrub;
    ST.healthMap=new Map((healthRes.items||[]).map(h=>[h.device||('\/dev\/'+h.name),h]));
    ST.poolByDevice=new Map();
    for(const p of pools) for(const d of (p.devices||[])){
      const raw=String(d||''); const dev=raw.startsWith('/dev/')?raw:'/dev/'+raw;
      ST.poolByDevice.set(dev,{pool:p.name,id:p.id});
    }
    const ds=ov.datasets||[];
    if(!ST.expandedInit){
      const parents=new Set(ds.map(x=>x.zfs_name).filter(n=>n&&ds.some(d=>String(d.zfs_name||'').startsWith(n+'/'))));
      ST.expanded=new Set(parents); ST.expandedInit=true;
    }
    return true;
  }

  async function loadStorage(opts={}){
    if(!['storage','datasets','disks'].includes(CURRENT) && !opts.force) return;
    const first=!ST.overview;
    if(first && !opts.background){ ST.loading=true; renderStorage(); }
    try {
      const ok=await fetchStorage();
      if(!ok) return;
      ST.loading=false;
      renderStorage(opts);
      if(ST.drawer) renderDrawer();
      schedulePoll();
    } catch(e){
      ST.loading=false;
      const page=$('#storage-page');
      if(page) page.innerHTML=`<div class="st-glass st-error-state"><h3>存储状态读取失败</h3><p>${esc(e.message||'请稍后重试')}</p><button class="btn primary" onclick="stRefresh()">重新加载</button></div>`;
    }
  }
  window.loadStorage=loadStorage;
  window.stRefresh=()=>loadStorage({force:true});
  window.loadDisks=()=>loadStorage({force:true});

  function schedulePoll(){
    clearTimeout(ST.timer);
    const active=Object.values(ST.scrub).some(s=>s&&s.running);
    const delay=active?3000:30000;
    ST.timer=setTimeout(async()=>{
      if(typeof CURRENT==='undefined' || !['storage','datasets','disks'].includes(CURRENT)){ return; }
      if(document.hidden || document.querySelector('.modal-backdrop:not(.hidden)')){ schedulePoll(); return; }
      const activeEl=document.activeElement;
      const page=$('#storage-page');
      if(activeEl && activeEl!==document.body && page && page.contains(activeEl)){ schedulePoll(); return; }
      try { await loadStorage({background:true}); } catch(_){ schedulePoll(); }
    }, delay);
  }

  /* ---------- Health summary ---------- */
  function healthInfo(){
    const ov=ST.overview||{}; const pools=ov.pools||[]; const targets=[];
    if(!ov.zfs?.available && pools.length) targets.push({level:'critical',text:'ZFS 不可用',section:'pools',filter:'all'});
    let poolRisk=false, poolDegraded=false, capacityWarn=0, capacityCrit=0, smartWarn=0, smartCrit=0, scrubWarn=0;
    for(const p of pools){
      const s=String(p.status||'').toLowerCase();
      if(['faulted','unavail','removed'].includes(s)){ poolRisk=true; targets.push({level:'critical',text:`存储池 ${p.name} 故障`,section:'pools',filter:'degraded'}); }
      else if(s==='degraded'){ poolDegraded=true; }
      const pct=pctOf(p.alloc_bytes,p.size_bytes);
      if(pct!=null && pct>=90) capacityCrit++;
      else if(pct!=null && pct>=80) capacityWarn++;
      const scr=ST.scrub[p.id];
      if(scr?.errors && !/no known data errors|0 errors|无错误|no errors/i.test(scr.errors)) scrubWarn++;
    }
    for(const d of ST.disks){
      const dev=d.device||('/dev/'+d.name); const h=ST.healthMap.get(dev)||{}; const s=String(h.state||'unknown').toLowerCase();
      if(s==='failed') smartCrit++;
      else if(s==='unknown'||s==='warning') smartWarn++;
    }
    const fsItem=(ST.fs?.latest||[])[0]||{};
    const fsBad=fsItem.needs_fsck || (fsItem.state && !['clean','unknown'].includes(fsItem.state));
    if(fsBad) targets.push({level:fsItem.needs_fsck?'critical':'warning',text:'文件系统需要检查',section:'fs',filter:'all'});
    if(poolDegraded) targets.push({level:'warning',text:`${pools.filter(p=>String(p.status||'').toLowerCase()==='degraded').length} 个存储池降级`,section:'pools',filter:'degraded'});
    if(capacityCrit) targets.push({level:'critical',text:`${capacityCrit} 个存储池容量 ≥ 90%`,section:'pools',filter:'capacity'});
    else if(capacityWarn) targets.push({level:'warning',text:`${capacityWarn} 个存储池容量 ≥ 80%`,section:'pools',filter:'capacity'});
    if(smartCrit) targets.push({level:'critical',text:`${smartCrit} 块磁盘 SMART 故障`,section:'disks',filter:'smart'});
    if(smartWarn) targets.push({level:'warning',text:`${smartWarn} 块磁盘 SMART 未知/警告`,section:'disks',filter:'smart'});
    if(scrubWarn) targets.push({level:'warning',text:`${scrubWarn} 个存储池 Scrub 有错误`,section:'pools',filter:'scrub'});
    if(!pools.length && !targets.length) return {level:'empty',targets};
    const level=targets.some(t=>t.level==='critical')?'critical':targets.length?'warning':'healthy';
    return {level,targets};
  }

  function ringSvg(pct,label){
    const r=46, c=2*Math.PI*r, shown=pct==null?0:Math.min(100,pct), off=c*(1-shown/100);
    return `<div class="st-ring-wrap"><svg class="st-ring" viewBox="0 0 120 120" role="img" aria-label="${esc(label)}：${pct==null?'暂无数据':pct.toFixed(1)+'%'}">
      <circle class="st-ring-track" cx="60" cy="60" r="${r}"></circle>
      <circle class="st-ring-val ${statusCls(pct)}" cx="60" cy="60" r="${r}" stroke-dasharray="${c.toFixed(2)}" stroke-dashoffset="${off.toFixed(2)}"></circle>
    </svg><div class="st-ring-center"><b>${pct==null?'—':pct.toFixed(1)+'%'}</b><span>已用</span></div></div>`;
  }

  function renderHero(){
    const ov=ST.overview||{}, pools=ov.pools||[], datasets=ov.datasets||[], disks=ST.disks;
    const used=pools.reduce((a,p)=>a+num(p.alloc_bytes),0), total=pools.reduce((a,p)=>a+num(p.size_bytes),0);
    const pct=pctOf(used,total), h=healthInfo();
    const label=h.level==='critical'?'严重':h.level==='warning'?'注意':h.level==='empty'?'待初始化':'健康';
    const sub=h.level==='empty'?'尚未创建存储池，选择可用磁盘即可创建第一个存储池':(h.level==='healthy'?(pools.length?'所有存储池在线，容量与磁盘状态正常':'ZFS 已就绪，尚未创建存储池'):(h.level==='critical'?'存在需要立即处理的存储风险':'存在需要注意的存储项'));
    const reasons=h.level==='empty'
      ? `<div class="st-reasons"><span class="st-reason-ok">${ico('info')} 尚未创建存储池</span></div>`
      : h.targets.length
      ? `<div class="st-reasons">${h.targets.slice(0,4).map(t=>`<button type="button" class="st-reason ${t.level}" onclick="stJump(${js(t.section)},${js(t.filter)})">${ico(t.level==='critical'?'alert-circle':'alert-triangle')}<span>${esc(t.text)}</span></button>`).join('')}${h.targets.length>4?`<span class="st-reason-more">另有 ${h.targets.length-4} 项</span>`:''}</div>`
      : `<div class="st-reasons"><span class="st-reason-ok">${ico('shield')} 无活动风险</span></div>`;
    const online=pools.filter(p=>String(p.status||'').toLowerCase()==='online').length;
    const locked=datasets.filter(d=>d.encrypted&&d.locked).length;
    const enc=datasets.filter(d=>d.encrypted).length;
    const smartBad=disks.filter(d=>{const hh=ST.healthMap.get(d.device||('\/dev\/'+d.name))||{}; return ['unknown','warning','failed'].includes(String(hh.state||'unknown').toLowerCase());}).length;
    const active=Object.values(ST.scrub).filter(s=>s&&s.running).length;
    return `<div class="st-hero">
      <section class="st-glass st-health ${h.level==='empty'?'uninit':h.level}" aria-label="存储健康摘要">
        <div class="st-health-top">
          <span class="st-health-icon">${ico(h.level==='empty'?'hard-drive':h.level==='critical'?'alert-circle':h.level==='warning'?'alert-triangle':'shield')}</span>
          <div><div class="st-eyebrow">存储健康</div><h2>${label}</h2><p>${sub}</p></div>
        </div>
        ${reasons}
        <div class="st-health-meta"><span>${ico('database')} ZFS ${ov.zfs?.available?esc(ov.zfs.version||'可用'):(pools.length?'不可用':'尚未初始化')}</span><span>${ico('layers')} ${online}/${pools.length} 个池在线</span></div>
      </section>
      <section class="st-glass st-cap-card" aria-label="总容量">
        <div class="st-eyebrow">总容量</div>
        ${ringSvg(pct,'总容量使用率')}
        <div class="st-cap-meta"><span>${pools.length?`${fmtBytes(used)} / ${fmtBytes(total)}`:'尚未创建存储池'}</span>${pools.length?`<b>剩余 ${fmtBytes(Math.max(0,total-used))}</b>`:''}</div>
      </section>
      <section class="st-glass st-kpis" aria-label="存储关键数字">
        <button type="button" class="st-kpi" onclick="stJump('pools','all')"><span class="st-kpi-ico">${ico('database')}</span><span class="st-kpi-label">存储池</span><b>${pools.length}</b><small>${online} 在线${pools.length-online?` · ${pools.length-online} 异常`:' · 正常'}</small></button>
        <button type="button" class="st-kpi" onclick="stJump('datasets','all')"><span class="st-kpi-ico">${ico('layers')}</span><span class="st-kpi-label">数据集</span><b>${datasets.length}</b><small>${enc} 个加密${locked?` · ${locked} 个锁定`:''}</small></button>
        <button type="button" class="st-kpi" onclick="stJump('disks','all')"><span class="st-kpi-ico">${ico('hard-drive')}</span><span class="st-kpi-label">物理磁盘</span><b>${disks.length}</b><small>${smartBad?`${smartBad} 块需巡检`:'SMART 状态正常'}</small></button>
        <button type="button" class="st-kpi" onclick="stJump('pools','all')"><span class="st-kpi-ico">${ico('activity')}</span><span class="st-kpi-label">活动任务</span><b>${active}</b><small>${active?'Scrub / Resilver 运行中':'无后台任务'}</small></button>
      </section>
    </div>`;
  }

  function renderActivity(){
    const tasks=[];
    for(const p of (ST.overview?.pools||[])){
      const scr=ST.scrub[p.id]; if(!scr?.running) continue;
      const running=/resilver/i.test(String(scr.scan||''));
      tasks.push({name:p.name,label:running?'重建中':'Scrub 校验中',pct:scrubPct(scr),scan:scr.scan||''});
    }
    if(!tasks.length) return '';
    return `<section class="st-glass st-activity" role="status" aria-label="后台任务">
      <div class="st-activity-title">${ico('activity')} 后台任务 <span>${tasks.length}</span></div>
      <div class="st-activity-list">${tasks.map(t=>`<div class="st-task"><b>${esc(t.name)}</b><span>${esc(t.label)}</span><div class="st-task-bar">${t.pct==null?`<div class="st-bar st-bar-indeterminate ${t.label==='重建中'?'warn':'ok'}"><span></span></div>`:smallBar(t.pct,t.label)}<em>${t.pct==null?'运行中':t.pct.toFixed(1)+'%'}</em></div></div>`).join('')}</div>
    </section>`;
  }

  /* ---------- Pools ---------- */
  function poolDeviceSummary(p){
    let ok=0,bad=0,unknown=0;
    for(const raw of p.devices||[]){
      const dev=String(raw).startsWith('/dev/')?String(raw):'/dev/'+raw;
      const h=ST.healthMap.get(dev)||{}; const s=String(h.state||'unknown').toLowerCase();
      if(s==='passed') ok++; else if(s==='failed') bad++; else unknown++;
    }
    if(!p.devices?.length) return '<span class="st-muted">—</span>';
    const parts=[`${ok} 在线`]; if(bad) parts.push(`${bad} 故障`); if(unknown) parts.push(`${unknown} 未知`);
    return `<span class="${bad?'st-text-err':unknown?'st-text-warn':'st-text-ok'}">${esc(parts.join(' / '))}</span>`;
  }
  function poolRows(){
    const pools=[...(ST.overview?.pools||[])];
    const q=ST.poolQ.trim().toLowerCase();
    let list=pools.filter(p=>{
      const status=String(p.status||'').toLowerCase(); const pct=pctOf(p.alloc_bytes,p.size_bytes)??0;
      const scrErr=ST.scrub[p.id]?.errors && !/no known data errors|0 errors|无错误|no errors/i.test(ST.scrub[p.id].errors);
      if(ST.filterPool==='risk' && !(status!=='online'||pct>=80)) return false;
      if(ST.filterPool==='degraded' && !['degraded','faulted','unavail','removed','offline'].includes(status)) return false;
      if(ST.filterPool==='capacity' && pct<80) return false;
      if(ST.filterPool==='scrub' && !scrErr) return false;
      if(q && !`${p.name} ${p.status||''}`.toLowerCase().includes(q)) return false;
      return true;
    });
    const s=ST.sortPool;
    list.sort((a,b)=>{
      let va,vb;
      if(s.key==='capacity'){ va=pctOf(a.alloc_bytes,a.size_bytes)??-1; vb=pctOf(b.alloc_bytes,b.size_bytes)??-1; }
      else if(s.key==='status'){ va=String(a.status||''); vb=String(b.status||''); }
      else { va=String(a.name||''); vb=String(b.name||''); }
      return (typeof va==='number'?va-vb:String(va).localeCompare(String(vb)))*s.dir;
    });
    return list;
  }
  function renderPools(){
    const pools=poolRows(); const total=(ST.overview?.pools||[]).length;
    const riskCount=(ST.overview?.pools||[]).filter(p=>String(p.status||'').toLowerCase()!=='online'||((pctOf(p.alloc_bytes,p.size_bytes)??0)>=80)).length;
    const allSel=pools.length>0 && pools.every(p=>ST.selected.pool.has(p.id));
    const rows=pools.map(p=>{
      const pct=pctOf(p.alloc_bytes,p.size_bytes), cls=statusCls(pct), scr=ST.scrub[p.id]||{}, st=poolStatus(p);
      const pst=String(p.status||'').toLowerCase();
      const primary=scr.running
        ? `<button type="button" class="btn sm" onclick="event.stopPropagation();stPoolScrub(${js(p.id)},${js(p.name)},true)">停止 Scrub</button>`
        : (['degraded','faulted'].includes(pst)
          ? `<button type="button" class="btn sm" onclick="event.stopPropagation();showReplaceDisk(${js(p.id)})">替换磁盘</button>`
          : `<button type="button" class="btn sm" onclick="event.stopPropagation();stPoolScrub(${js(p.id)},${js(p.name)},false)" ${pst!=='online'?'disabled title="仅在线存储池可启动 Scrub"':''}>开始 Scrub</button>`);
      const task=scr.running
        ? `<div class="st-inline-task"><span class="st-spinner" aria-hidden="true"></span><div class="st-task-progress">${scrubPct(scr)==null?smallBar(null,'Scrub 进度'):smallBar(scrubPct(scr),'Scrub 进度')}<em>${scrubPct(scr)==null?(/resilver/i.test(String(scr.scan||''))?'重建中':'校验中'):scrubPct(scr).toFixed(1)+'%'}</em></div></div>`
        : `<span class="st-muted st-ellipsis" title="${esc(scr.scan||'')}">${esc(scr.scan||'未运行')}</span>`;
      const checked=ST.selected.pool.has(p.id)?'checked':'';
      return `<tr class="${ST.drawer?.type==='pool'&&ST.drawer.id===p.id?'st-row-selected':''}" onclick="stRowClick(event,'pool',${js(p.id)})">
        <td class="st-check" data-label="选择"><input type="checkbox" aria-label="选择存储池 ${esc(p.name)}" ${checked} onchange="stSelect('pool',${js(p.id)},this.checked)"></td>
        <td data-label="名称" class="st-title-cell"><div class="st-name-stack"><button type="button" class="st-name-link" onclick="event.stopPropagation();stOpenPool(${js(p.id)})">${hl(p.name,ST.poolQ)}</button><div class="st-path"><span class="st-mono">${esc(p.id||p.name)}</span>${copyBtn(p.name,'存储池名称')}</div></div></td>
        <td data-label="状态"><div class="st-status-line">${statusBadge(st.kind,st.text)}${pct!=null&&pct>=80?statusBadge(cls=== 'err'?'err':'warn',cls==='err'?'容量危险':'容量偏高'):''}</div></td>
        <td data-label="容量" class="st-cap-cell">${capBar(p.alloc_bytes,p.size_bytes,'存储池 '+p.name+' 容量')}</td>
        <td data-label="拓扑"><span class="st-muted">${esc(p.topology||(p.devices?.length?`${p.devices.length} 设备`:'—'))}</span></td>
        <td data-label="设备健康">${poolDeviceSummary(p)}</td>
        <td data-label="Scrub">${task}</td>
        <td data-label="操作" class="st-actions-cell"><div class="st-actions">${primary}
          <details class="st-more" onclick="event.stopPropagation()"><summary class="btn sm st-more-btn" aria-label="存储池 ${esc(p.name)} 更多操作">${ico('more-horizontal')}</summary><div class="st-menu" role="menu">
            <button type="button" role="menuitem" onclick="stOpenPool(${js(p.id)})">查看详情</button>
            <button type="button" role="menuitem" onclick="showExpandPool(${js(p.id)})">扩容</button>
            <button type="button" role="menuitem" onclick="showReplaceDisk(${js(p.id)})">替换磁盘</button>
            <button type="button" role="menuitem" onclick="showPoolCache(${js(p.id)})">SSD 缓存</button>
            ${pst==='offline'||pst==='exported'||pst==='unmounted'?`<button type="button" role="menuitem" onclick="importPool(${js(p.id)},${js(p.name)})">导入存储池</button>`:''}
            <div class="st-menu-sep" role="separator"></div>
            <button type="button" role="menuitem" class="danger" onclick="importPool(${js(p.id)},${js(p.name)})" ${pst==='online'?'hidden':''}>导入存储池</button>
            <button type="button" role="menuitem" class="danger" onclick="poolAction(${js(p.id)},'export')">导出存储池</button>
            <button type="button" role="menuitem" class="danger" onclick="deletePool(${js(p.id)},${js(p.name)})">销毁存储池</button>
          </div></details>
        </div></td>
      </tr>`;
    }).join('');
    return `<section class="st-glass st-section" id="st-pools">
      <div class="st-section-head"><div><div class="st-eyebrow">Pool</div><h2>${ico('database')} 存储池 <span class="st-count">${total}</span></h2><p>管理 ZFS 存储池健康、容量、拓扑与完整性校验。</p></div></div>
      <div class="st-toolbar">
        <div class="st-search"><label class="sr-only" for="st-pool-q">搜索存储池</label>${ico('search')}<input id="st-pool-q" type="search" placeholder="搜索存储池" autocomplete="off" value="${esc(ST.poolQ)}" oninput="stPoolQ(this.value)"></div>
        <div class="st-chips" role="group" aria-label="存储池过滤">
          <button type="button" class="st-chip ${ST.filterPool==='all'?'active':''}" onclick="stFilterPool('all')">全部 <b>${total}</b></button>
          <button type="button" class="st-chip ${ST.filterPool==='risk'?'active':''}" onclick="stFilterPool('risk')">需要关注 <b>${riskCount}</b></button>${ST.filterPool==='degraded'?`<button type="button" class="st-chip active" onclick="stFilterPool('all')" title="清除定位筛选">降级存储池 <b>${(ST.overview?.pools||[]).filter(p=>String(p.status||'').toLowerCase()==='degraded').length}</b> ×</button>`:''}${ST.filterPool==='capacity'?`<button type="button" class="st-chip active" onclick="stFilterPool('all')" title="清除定位筛选">容量告警 <b>${(ST.overview?.pools||[]).filter(p=>(pctOf(p.alloc_bytes,p.size_bytes)??0)>=80).length}</b> ×</button>`:''}${ST.filterPool==='scrub'?`<button type="button" class="st-chip active" onclick="stFilterPool('all')" title="清除定位筛选">Scrub 异常 <b>${(ST.overview?.pools||[]).filter(p=>ST.scrub[p.id]?.errors && !/no known data errors|0 errors|无错误|no errors/i.test(ST.scrub[p.id].errors)).length}</b> ×</button>`:''}
        </div>
      </div>
      ${selectedCount('pool')?`<div class="st-batch"><span>已选 ${selectedCount('pool')} 个存储池</span><button type="button" class="btn sm" onclick="stBatchScrub()">批量开始 Scrub</button><button type="button" class="btn sm" onclick="stClearSelection('pool')">清除选择</button></div>`:''}
      <div class="st-table-wrap"><table class="st-table st-card-table st-pool-table">
        <thead><tr>
          <th class="st-check"><input type="checkbox" aria-label="选择全部存储池" ${allSel?'checked':''} onchange="stSelectAll('pool',this.checked)"></th>
          ${thSort('pool','name','名称')}${thSort('pool','status','状态')}${thSort('pool','capacity','容量')}<th>拓扑</th><th>设备健康</th><th>Scrub</th><th>操作</th>
        </tr></thead>
        <tbody>${rows||`<tr class="st-empty-row"><td colspan="8"><div class="st-empty">${ico('database')}<b>${total?'没有匹配的存储池':'尚未创建存储池'}</b><span>${total?'调整搜索或过滤条件':'创建存储池后，可在此查看容量、健康与 Scrub 状态'}</span>${!total?'<button type="button" class="btn sm primary" onclick="showCreatePool()">创建存储池</button>':''}</div></td></tr>`}</tbody>
      </table></div>
    </section>`;
  }

  /* ---------- Dataset tree ---------- */
  function buildDatasetTree(datasets){
    const map=new Map();
    for(const d of datasets){ const key=d.zfs_name||`${d.pool}/${d.name}`; map.set(key,{...d,_key:key,_children:[]}); }
    const roots=[];
    for(const d of map.values()){
      const key=d._key;
      const idx=key.lastIndexOf('/');
      const parentKey=idx>0?key.slice(0,idx):null;
      if(parentKey && map.has(parentKey)) map.get(parentKey)._children.push(d);
      else roots.push(d);
    }
    const s=ST.sortDs;
    const cmp=(a,b)=>{
      let va,vb;
      if(s.key==='capacity'){ va=pctOf(a.used_bytes,a.quota_bytes)??Number.POSITIVE_INFINITY; vb=pctOf(b.used_bytes,b.quota_bytes)??Number.POSITIVE_INFINITY; }
      else { va=String(a.name||''); vb=String(b.name||''); }
      return (typeof va==='number'?va-vb:String(va).localeCompare(String(vb)))*s.dir;
    };
    const sortTree=list=>{ list.sort(cmp); for(const n of list) sortTree(n._children); };
    sortTree(roots);
    return {roots,map};
  }
  function datasetVisibleNodes(tree){
    const q=ST.dsQ.trim().toLowerCase(), pool=ST.dsPool, enc=ST.dsEnc;
    const filtering=!!(q||pool||enc!=='all');
    const match=d=>{
      if(pool && d.pool!==pool) return false;
      if(enc==='encrypted' && !d.encrypted) return false;
      if(enc==='locked' && !(d.encrypted&&d.locked)) return false;
      if(enc==='unlocked' && !(d.encrypted&&!d.locked)) return false;
      if(enc==='plain' && d.encrypted) return false;
      if(q){
        const hay=`${d.name||''} ${d.zfs_name||''} ${d.mount_path||''} ${d.pool||''}`.toLowerCase();
        return hay.includes(q);
      }
      return true;
    };
    const keep=new Set(), expand=new Set();
    const mark=(node)=>{
      if(match(node)){
        keep.add(node._key);
        let parent=node._parent;
        while(parent){ keep.add(parent._key); expand.add(parent._key); parent=parent._parent; }
      }
      for(const c of node._children){ c._parent=node; mark(c); }
    };
    for(const r of tree.roots){ r._parent=null; mark(r); }
    const out=[];
    const walk=(nodes,level)=>{
      for(const n of nodes){
        if(filtering && !keep.has(n._key)) continue;
        out.push({node:n,level});
        const open=filtering ? (expand.has(n._key)||n._children.some(c=>keep.has(c._key))) : ST.expanded.has(n._key);
        if(open) walk(n._children,level+1);
      }
    };
    walk(tree.roots,0);
    return out;
  }
  /* ---------- Physical disks ---------- */
  function diskRows(){
    const q=ST.diskQ.trim().toLowerCase();
    const list=ST.disks.filter(d=>{
      const dev=d.device||('\/dev\/'+d.name); const h=ST.healthMap.get(dev)||{}; const state=String(h.state||'unknown').toLowerCase();
      const mem=ST.poolByDevice.get(dev);
      if(q && !`${d.name} ${dev} ${d.model||''} ${d.serial||''} ${mem?.pool||''}`.toLowerCase().includes(q)) return false;
      if(ST.diskFilter==='member') return !!mem;
      if(ST.diskFilter==='unassigned') return !mem;
      if(ST.diskFilter==='smart') return ['unknown','warning','failed'].includes(state);
      return true;
    });
    const s=ST.sortDisk;
    list.sort((a,b)=>{
      let va,vb;
      if(s.key==='capacity'){ va=num(a.size_bytes||a.size); vb=num(b.size_bytes||b.size); }
      else if(s.key==='temp'){ va=num((ST.healthMap.get(a.device||('\/dev\/'+a.name))||{}).temperature_c); vb=num((ST.healthMap.get(b.device||('\/dev\/'+b.name))||{}).temperature_c); }
      else if(s.key==='smart'){ va=String((ST.healthMap.get(a.device||('\/dev\/'+a.name))||{}).state||'unknown'); vb=String((ST.healthMap.get(b.device||('\/dev\/'+b.name))||{}).state||'unknown'); }
      else { va=String(a.device||a.name||''); vb=String(b.device||b.name||''); }
      return (typeof va==='number'?va-vb:String(va).localeCompare(String(vb)))*s.dir;
    });
    return list;
  }
  function renderDisks(){
    const list=diskRows(); const total=ST.disks.length;
    const smartCount=ST.disks.filter(d=>{const h=ST.healthMap.get(d.device||('\/dev\/'+d.name))||{}; return ['unknown','warning','failed'].includes(String(h.state||'unknown').toLowerCase());}).length;
    const memberCount=ST.disks.filter(d=>ST.poolByDevice.has(d.device||('\/dev\/'+d.name))).length;
    const allSel=list.length>0&&list.every(d=>ST.selected.disk.has(d.name));
    const rows=list.map(d=>{
      const dev=d.device||('\/dev\/'+d.name); const h=ST.healthMap.get(dev)||{}; const state=String(h.state||'unknown').toLowerCase();
      const si=smartInfo(state); const mem=ST.poolByDevice.get(dev); const checking=ST.checking.has(dev);
      const temp=h.temperature_c;
      const tempCls=temp>=55?'err':temp>=45?'warn':'';
      const primary=checking
        ? `<button type="button" class="btn sm" disabled><span class="st-spinner" aria-hidden="true"></span> 巡检中…</button>`
        : (state==='unknown'
          ? `<button type="button" class="btn sm primary" onclick="event.stopPropagation();stCheckSmart(${js(d.name)})">去巡检</button>`
          : `<button type="button" class="btn sm" onclick="event.stopPropagation();stOpenDisk(${js(dev)})">详情</button>`);
      const checked=ST.selected.disk.has(d.name)?'checked':'';
      return `<tr class="${ST.drawer?.type==='disk'&&ST.drawer.id===dev?'st-row-selected':''}" onclick="stRowClick(event,'disk',${js(dev)})">
        <td class="st-check" data-label="选择"><input type="checkbox" aria-label="选择磁盘 ${esc(dev)}" ${checked} onchange="stSelect('disk',${js(d.name)},this.checked)"></td>
        <td data-label="槽位"><span class="st-mono">${esc(d.slot||'—')}</span></td>
        <td data-label="设备" class="st-title-cell"><div class="st-name-stack"><span class="st-mono st-device">${esc(dev)}</span>${copyBtn(dev,'设备名')}</div></td>
        <td data-label="型号/序列号"><div class="st-name-stack"><span>${esc(d.model||'—')}</span><div class="st-path"><span class="st-mono">${esc(d.serial||'序列号不可用')}</span>${d.serial?copyBtn(d.serial,'序列号'):''}</div></div></td>
        <td data-label="容量"><span class="st-mono">${fmtBytes(d.size_bytes||d.size)}</span></td>
        <td data-label="所属池">${mem?`<span class="st-pool-pill">${esc(mem.pool)}</span>`:'<span class="st-muted">未分配</span>'}</td>
        <td data-label="温度">${temp!=null?`<span class="${tempCls?`st-text-${tempCls}`:''}">${esc(temp)}°C</span>`:'<span class="st-muted">—</span>'}</td>
        <td data-label="SMART"><div class="st-smart-cell">${statusBadge(si.kind,si.label)}${state==='unknown'&&!checking?`<button type="button" class="st-inline-link" onclick="event.stopPropagation();stCheckSmart(${js(d.name)})">去巡检</button>`:''}<div class="st-path">${h.checked_at?esc(fmtDate(h.checked_at)):'尚未巡检'}</div></div></td>
        <td data-label="操作" class="st-actions-cell"><div class="st-actions">${primary}
          <details class="st-more" onclick="event.stopPropagation()"><summary class="btn sm st-more-btn" aria-label="磁盘 ${esc(dev)} 更多操作">${ico('more-horizontal')}</summary><div class="st-menu" role="menu">
            <button type="button" role="menuitem" onclick="stOpenDisk(${js(dev)})">SMART 详情</button>
            <button type="button" role="menuitem" onclick="stCheckSmart(${js(d.name)})">立即巡检</button>
            <button type="button" role="menuitem" onclick="showDiskPower(${js(d.name)})">休眠与 APM</button>
          </div></details>
        </div></td>
      </tr>`;
    }).join('');
    return `<section class="st-glass st-section" id="st-disks">
      <div class="st-section-head"><div><div class="st-eyebrow">Disk</div><h2>${ico('hard-drive')} 物理磁盘 <span class="st-count">${total}</span></h2><p>查看槽位、所属存储池、温度与 SMART 健康状态。</p></div></div>
      <div class="st-toolbar">
        <div class="st-search"><label class="sr-only" for="st-disk-q">搜索磁盘</label>${ico('search')}<input id="st-disk-q" type="search" placeholder="搜索设备、型号、序列号或存储池" autocomplete="off" value="${esc(ST.diskQ)}" oninput="stDiskQ(this.value)"></div>
        <div class="st-chips" role="group" aria-label="磁盘过滤">
          <button type="button" class="st-chip ${ST.diskFilter==='all'?'active':''}" onclick="stFilterDisk('all')">全部 <b>${total}</b></button>
          <button type="button" class="st-chip ${ST.diskFilter==='member'?'active':''}" onclick="stFilterDisk('member')">池成员 <b>${memberCount}</b></button>
          <button type="button" class="st-chip ${ST.diskFilter==='unassigned'?'active':''}" onclick="stFilterDisk('unassigned')">未分配 <b>${Math.max(0,total-memberCount)}</b></button>
          <button type="button" class="st-chip ${ST.diskFilter==='smart'?'active':''}" onclick="stFilterDisk('smart')">SMART 异常/未知 <b>${smartCount}</b></button>
        </div>
      </div>
      ${selectedCount('disk')?`<div class="st-batch"><span>已选 ${selectedCount('disk')} 块磁盘</span><button type="button" class="btn sm" onclick="stBatchSmart()">批量 SMART 巡检</button><button type="button" class="btn sm" onclick="stClearSelection('disk')">清除选择</button></div>`:''}
      <div class="st-table-wrap"><table class="st-table st-card-table st-disk-table">
        <thead><tr>
          <th class="st-check"><input type="checkbox" aria-label="选择全部可见磁盘" ${allSel?'checked':''} onchange="stSelectAll('disk',this.checked)"></th>
          ${thSort('disk','slot','槽位')}${thSort('disk','device','设备')}<th>型号 / 序列号</th>${thSort('disk','capacity','容量')}<th>所属池</th>${thSort('disk','temp','温度')}${thSort('disk','smart','SMART')}<th>操作</th>
        </tr></thead>
        <tbody>${rows||`<tr class="st-empty-row"><td colspan="9"><div class="st-empty">${ico('hard-drive')}<b>${total?'没有匹配的磁盘':'未检测到物理磁盘'}</b><span>${total?'调整搜索或过滤条件':'接入磁盘后可在此查看健康与巡检状态'}</span></div></td></tr>`}</tbody>
      </table></div>
    </section>`;
  }

  /* ---------- Filesystem health ---------- */
  function renderFs(){
    const fh=ST.fs||{}; const item=(fh.latest||[])[0]||{};
    const bad=item.needs_fsck || (item.state && !['clean','unknown'].includes(item.state));
    const state=item.state==='clean'?statusBadge('ok','clean'):item.state?statusBadge(item.needs_fsck?'err':'warn',(item.state||'unknown')+(item.needs_fsck?' · 需要 fsck':'')):statusBadge('warn','尚未检查');
    return `<section class="st-glass st-section st-fs" id="st-fs">
      <details ${bad?'open':''}>
        <summary class="st-fs-summary"><span class="st-fs-title">${ico('server')} 系统盘与文件系统健康</span><span class="st-fs-state">${state}</span><span class="st-fs-chevron">${ico('chevron-down')}</span></summary>
        <div class="st-fs-body">
          <p class="st-sub">系统盘 /system-data 使用 errors=remount-ro，并由 systemd-fsck 启动检查；检测到 dirty/error 会记录严重安全事件，需要在维护窗口卸载后离线 fsck。</p>
          <div class="st-kv-grid">
            <div><span>目标</span><b>${esc(item.target||'system-data')}</b></div>
            <div><span>设备</span><b class="st-mono">${esc(item.device||fh.current_mount?.device||'未检测')}</b></div>
            <div><span>说明</span><b>${esc(item.message||fh.error||'后台每 10 分钟巡检一次')}</b></div>
            <div><span>最近检查</span><b>${item.checked_at?esc(fmtDate(item.checked_at)):'—'}</b></div>
          </div>
          <div class="st-fs-actions"><button type="button" class="btn sm" onclick="checkFsHealth()">立即检测</button></div>
        </div>
      </details>
    </section>`;
  }

  /* 数据集与物理磁盘各自独立成页：不再与存储池塞在同一页 */
  function renderDatasetsHero(){
    const datasets=ST.overview?.datasets||[];
    const enc=datasets.filter(d=>d.encrypted).length, locked=datasets.filter(d=>d.encrypted&&d.locked).length;
    const mounted=datasets.filter(d=>d.available!==false).length;
    const snaps=datasets.reduce((a,d)=>a+num(d.snapshot_count),0);
    return `<div class="st-hero st-hero-page">
      <section class="st-glass st-health ${datasets.length?'healthy':'uninit'}" aria-label="数据集概览">
        <div class="st-health-top">
          <span class="st-health-icon">${ico('layers')}</span>
          <div><div class="st-eyebrow">数据集</div><h2>${datasets.length?`${mounted}/${datasets.length} 个可用`:'尚未创建数据集'}</h2><p>${datasets.length?'按父子层级管理配额、加密状态、服务占用与快照。':'先在“存储池”中创建存储池，再回来创建第一个数据集。'}</p></div>
        </div>
        <div class="st-health-meta"><span>${ico('lock')} ${enc} 个加密${locked?` · ${locked} 个锁定`:''}</span><span>${ico('history')} ${snaps} 个快照</span></div>
      </section>
      <section class="st-glass st-kpis" aria-label="数据集关键数字">
        <button type="button" class="st-kpi" onclick="stJump('datasets','all')"><span class="st-kpi-ico">${ico('layers')}</span><span class="st-kpi-label">数据集</span><b>${datasets.length}</b><small>${mounted} 个已挂载</small></button>
        <button type="button" class="st-kpi" onclick="stDatasetEnc('encrypted')"><span class="st-kpi-ico">${ico('lock')}</span><span class="st-kpi-label">已加密</span><b>${enc}</b><small>${locked?`${locked} 个已锁定`:'加密数据集'}</small></button>
        <button type="button" class="st-kpi" onclick="stDatasetEnc('locked')"><span class="st-kpi-ico">${ico('shield')}</span><span class="st-kpi-label">已锁定</span><b>${locked}</b><small>${locked?'需解锁后访问':'无锁定数据集'}</small></button>
        <button type="button" class="st-kpi" onclick="document.querySelector('.st-dataset-table')?.scrollIntoView({block:'start',behavior:'smooth'})"><span class="st-kpi-ico">${ico('history')}</span><span class="st-kpi-label">快照</span><b>${snaps}</b><small>${snaps?'已创建快照':'暂无快照'}</small></button>
      </section>
    </div>`;
  }
  function renderDisksHero(){
    const disks=ST.disks||[], total=disks.length;
    const member=disks.filter(d=>ST.poolByDevice.has(d.device||('/dev/'+d.name))).length;
    const smartBad=disks.filter(d=>{const h=ST.healthMap.get(d.device||('/dev/'+d.name))||{};return ['unknown','warning','failed'].includes(String(h.state||'unknown').toLowerCase());}).length;
    const smartOk=total-smartBad;
    return `<div class="st-hero st-hero-page">
      <section class="st-glass st-health ${smartBad?'warning':total?'healthy':'uninit'}" aria-label="物理磁盘概览">
        <div class="st-health-top">
          <span class="st-health-icon">${ico('hard-drive')}</span>
          <div><div class="st-eyebrow">物理磁盘</div><h2>${total?`${smartBad?'部分磁盘需巡检':'SMART 状态正常'}`:'未检测到物理磁盘'}</h2><p>${total?`共 ${total} 块磁盘，其中 ${member} 块已加入存储池，${Math.max(0,total-member)} 块未分配。`:'接入磁盘后可在此查看槽位、温度与 SMART 健康状态。'}</p></div>
        </div>
        <div class="st-health-meta"><span>${ico('shield')} ${smartOk} 块正常</span><span>${ico('alert-triangle')} ${smartBad} 块需巡检</span></div>
      </section>
      <section class="st-glass st-kpis" aria-label="物理磁盘关键数字">
        <button type="button" class="st-kpi" onclick="stFilterDisk('all')"><span class="st-kpi-ico">${ico('hard-drive')}</span><span class="st-kpi-label">物理磁盘</span><b>${total}</b><small>全部磁盘</small></button>
        <button type="button" class="st-kpi" onclick="stFilterDisk('member')"><span class="st-kpi-ico">${ico('database')}</span><span class="st-kpi-label">池成员</span><b>${member}</b><small>已加入存储池</small></button>
        <button type="button" class="st-kpi" onclick="stFilterDisk('unassigned')"><span class="st-kpi-ico">${ico('plus')}</span><span class="st-kpi-label">未分配</span><b>${Math.max(0,total-member)}</b><small>可创建存储池</small></button>
        <button type="button" class="st-kpi" onclick="stFilterDisk('smart')"><span class="st-kpi-ico">${ico('activity')}</span><span class="st-kpi-label">SMART 需巡检</span><b>${smartBad}</b><small>${smartBad?'未知 / 警告 / 故障':'全部状态正常'}</small></button>
      </section>
    </div>`;
  }
  function renderStorage(opts={}){
    const page=$('#storage-page'); if(!page) return;
    if(ST.loading && !ST.overview){ page.innerHTML='<div class="st-glass st-loading"><span class="st-spinner"></span>正在读取存储状态…</div>'; return; }
    if(!ST.overview) return;
    if(CURRENT==='datasets') page.innerHTML=renderDatasetsHero()+renderActivity()+buildDatasetsSection();
    else if(CURRENT==='disks') page.innerHTML=renderDisksHero()+renderActivity()+renderDisks()+renderFs();
    else page.innerHTML=renderHero()+renderActivity()+renderPools();
    const topBtn=$('#st-top-new-ds'); if(topBtn){ const hasPools=(ST.overview.pools||[]).length>0; topBtn.disabled=!hasPools; topBtn.title=hasPools?'':'请先创建存储池'; }
    if(opts.focus){ const el=$('#'+opts.focus); if(el){ el.focus(); try{ const len=el.value?.length||0; el.setSelectionRange?.(len,len); }catch(_){} } }
    if(ST.drawer) renderDrawer();
  }
  function buildDatasetsSection(){
    const tree=buildDatasetTree(ST.overview?.datasets||[]);
    const visible=datasetVisibleNodes(tree);
    const allSel=visible.length>0 && visible.every(({node})=>ST.selected.dataset.has(node.id));
    const q=ST.dsQ.trim(), filtering=!!(q||ST.dsPool||ST.dsEnc!=='all');
    const rows=visible.map(({node:d,level})=>{
      const key=d._key, hasChildren=d._children.length>0, expanded=hasChildren && (filtering||ST.expanded.has(key));
      const enc=encInfo(d), mounted=d.available!==false, readOnly=!!d.readonly;
      const services=(d.services||[]).map(s=>`<span class="st-service">${esc(String(s).toUpperCase())}</span>`).join('');
      const snapCount=num(d.snapshot_count);
      const snap=snapCount>0
        ? `<button type="button" class="st-link-btn" onclick="event.stopPropagation();showSnapshots(${js(d.id)},${js(d.zfs_name||d.name)})">${snapCount} 个快照</button><div class="st-path">${d.latest_snapshot_at?esc(fmtDate(d.latest_snapshot_at)):'—'}</div>`
        : `<button type="button" class="st-link-btn st-muted" onclick="event.stopPropagation();showSnapshots(${js(d.id)},${js(d.zfs_name||d.name)})">暂无快照</button>`;
      const quota=d.quota_bytes?capBar(d.used_bytes,d.quota_bytes,'数据集 '+d.name+' 配额'):`<div class="st-cap-na-line"><span>${mounted?fmtBytes(d.used_bytes||0):'—'}</span><small>配额不限</small></div>`;
      const primary=d.encrypted&&d.locked
        ? `<button type="button" class="btn sm primary" onclick="event.stopPropagation();unlockDataset(${js(d.id)})">解锁</button>`
        : (d.encrypted
          ? `<button type="button" class="btn sm" onclick="event.stopPropagation();showSnapshots(${js(d.id)},${js(d.zfs_name||d.name)})">快照</button><button type="button" class="btn sm" onclick="event.stopPropagation();lockDataset(${js(d.id)},${js(d.name)})">锁定</button>`
          : `<button type="button" class="btn sm" onclick="event.stopPropagation();showSnapshots(${js(d.id)},${js(d.zfs_name||d.name)})">快照</button>`);
      const checked=ST.selected.dataset.has(d.id)?'checked':'';
      return `<tr class="${ST.drawer?.type==='dataset'&&ST.drawer.id===d.id?'st-row-selected':''}" aria-level="${level+1}" aria-selected="${ST.drawer?.type==='dataset'&&ST.drawer.id===d.id}" onclick="stRowClick(event,'dataset',${js(d.id)})">
        <td class="st-check" data-label="选择"><input type="checkbox" aria-label="选择数据集 ${esc(d.zfs_name||d.name)}" ${checked} onchange="stSelect('dataset',${js(d.id)},this.checked)"></td>
        <td data-label="名称" class="st-tree-cell" style="--depth:${level}">
          <div class="st-tree-name">${hasChildren?`<button type="button" class="st-caret" aria-label="${expanded?'折叠':'展开'} ${esc(d.name)}" aria-expanded="${expanded}" onclick="event.stopPropagation();stToggleDataset(${js(key)})">${ico(expanded?'chevron-down':'chevron-right')}</button>`:'<span class="st-caret st-caret-empty"></span>'}
            <div class="st-name-stack"><button type="button" class="st-name-link" onclick="event.stopPropagation();stOpenDataset(${js(d.id)})">${hl((d.name||'').split('/').pop()||d.name,q)}</button><div class="st-path"><span class="st-mono">${esc(d.zfs_name||d.name)}</span>${copyBtn(d.zfs_name||d.name,'数据集路径')}</div></div>
          </div>
        </td>
        <td data-label="配额/已用" class="st-cap-cell">${quota}</td>
        <td data-label="加密"><span class="st-status st-status-${enc.kind}">${ico(enc.icon)}${enc.label}</span></td>
        <td data-label="服务占用">${services||'<span class="st-muted">—</span>'}</td>
        <td data-label="快照">${snap}</td>
        <td data-label="状态"><div class="st-status-line">${mounted?statusBadge('ok','可用'):statusBadge('warn','未挂载')}${readOnly?statusBadge('neutral','只读'):''}</div></td>
        <td data-label="操作" class="st-actions-cell"><div class="st-actions">${primary}
          <details class="st-more" onclick="event.stopPropagation()"><summary class="btn sm st-more-btn" aria-label="数据集 ${esc(d.name)} 更多操作">${ico('more-horizontal')}</summary><div class="st-menu" role="menu">
            <button type="button" role="menuitem" onclick="stOpenDataset(${js(d.id)})">查看详情</button>
            <button type="button" role="menuitem" onclick="stNewChildDataset(${js(d.id)})">创建子数据集</button>
            <button type="button" role="menuitem" onclick="showEditDataset(${js(d.id)})">编辑配额与属性</button>
            ${d.encrypted?`<button type="button" role="menuitem" onclick="recoveryKey(${js(d.id)},${js(d.zfs_name||d.name)})">导出恢复密钥</button>`:''}
            <div class="st-menu-sep" role="separator"></div>
            <button type="button" role="menuitem" class="danger" onclick="deleteDataset(${js(d.id)},${js(d.zfs_name||d.name)})">删除数据集</button>
          </div></details>
        </div></td>
      </tr>`;
    }).join('');
    const pools=[...new Set((ST.overview?.datasets||[]).map(d=>d.pool).filter(Boolean))].sort();
    const empty=`<tr class="st-empty-row"><td colspan="8"><div class="st-empty">${ico('layers')}<b>${filtering?'没有匹配的数据集':'暂无数据集'}</b><span>${filtering?'调整搜索、存储池或加密状态过滤':'创建数据集后，可在此查看配额、加密与快照'}</span>${!filtering?'<button type="button" class="btn sm primary" onclick="stNewDataset()">创建数据集</button>':''}</div></td></tr>`;
    return `<section class="st-glass st-section" id="st-datasets">
      <div class="st-section-head"><div><div class="st-eyebrow">Dataset</div><h2>${ico('layers')} 数据集 <span class="st-count">${(ST.overview?.datasets||[]).length}</span></h2><p>按父子层级浏览数据集，查看配额、加密状态、服务占用与快照。</p></div></div>
      <div class="st-toolbar">
        <div class="st-search"><label class="sr-only" for="st-ds-q">搜索数据集</label>${ico('search')}<input id="st-ds-q" type="search" placeholder="搜索名称或挂载路径" autocomplete="off" value="${esc(ST.dsQ)}" oninput="stDatasetQ(this.value)"></div>
        <label class="sr-only" for="st-ds-pool">按存储池筛选</label><select id="st-ds-pool" class="st-select" onchange="stDatasetPool(this.value)"><option value="">全部存储池</option>${pools.map(p=>`<option value="${esc(p)}" ${ST.dsPool===p?'selected':''}>${esc(p)}</option>`).join('')}</select>
        <label class="sr-only" for="st-ds-enc">按加密状态筛选</label><select id="st-ds-enc" class="st-select" onchange="stDatasetEnc(this.value)"><option value="all" ${ST.dsEnc==='all'?'selected':''}>全部加密状态</option><option value="encrypted" ${ST.dsEnc==='encrypted'?'selected':''}>已加密</option><option value="unlocked" ${ST.dsEnc==='unlocked'?'selected':''}>已解锁</option><option value="locked" ${ST.dsEnc==='locked'?'selected':''}>已锁定</option><option value="plain" ${ST.dsEnc==='plain'?'selected':''}>未加密</option></select>
        <button type="button" class="btn sm st-icon-btn" onclick="stSort('dataset','name')" title="在同级节点内按名称排序">${ico('list')} 排序 ${sortArrow('dataset','name')||`<span class="st-sort-mark" aria-hidden="true">${ico('sliders')}</span>`}</button>
      </div>
      ${selectedCount('dataset')?`<div class="st-batch"><span>已选 ${selectedCount('dataset')} 个数据集</span><button type="button" class="btn sm" onclick="stBatchSnapshot()">批量创建快照</button><button type="button" class="btn sm" onclick="stClearSelection('dataset')">清除选择</button></div>`:''}
      <div class="st-table-wrap"><table class="st-table st-card-table st-dataset-table" role="treegrid" aria-label="数据集树">
        <thead><tr>
          <th class="st-check"><input type="checkbox" aria-label="选择全部可见数据集" ${allSel?'checked':''} onchange="stSelectAll('dataset',this.checked)"></th>
          ${thSort('dataset','name','名称')}${thSort('dataset','capacity','配额 / 已用')}<th>加密</th><th>服务占用</th><th>快照</th><th>状态</th><th>操作</th>
        </tr></thead>
        <tbody>${rows||empty}</tbody>
      </table></div>
    </section>`;
  }

  /* ---------- Drawer ---------- */
  function renderDrawer(){
    const root=$('#st-drawer'), back=$('#st-drawer-backdrop'); if(!root) return;
    if(!ST.drawer){ root.classList.remove('open'); root.setAttribute('aria-hidden','true'); back?.classList.remove('show'); return; }
    const {type,id}=ST.drawer; let title='', eyebrow='', body='';
    if(type==='pool'){
      const p=(ST.overview?.pools||[]).find(x=>x.id===id)||ST.overview?.pools?.find(x=>x.name===id);
      if(!p){ ST.drawer=null; renderDrawer(); return; }
      const scr=ST.scrub[p.id]||{}, st=poolStatus(p), pct=pctOf(p.alloc_bytes,p.size_bytes);
      const ps=(ST.poolStatus||{})[p.id]||{}, fst=(p.fs_type||'zfs');
      eyebrow='存储池 · '+fst.toUpperCase(); title=p.name;
      body=`<div class="st-detail-top">${statusBadge(st.kind,st.text)}${pct!=null&&pct>=80?statusBadge(pct>=90?'err':'warn',pct>=90?'容量危险':'容量偏高'):''}</div>
        <div class="st-detail-card"><div class="st-detail-label">容量</div>${capBar(p.alloc_bytes,p.size_bytes,'存储池 '+p.name+' 容量')}</div>
        <div class="st-detail-grid">
          <div><span>存储池名</span><b class="st-mono">${esc(p.name)} ${copyBtn(p.name,'存储池名称')}</b></div>
          <div><span>拓扑</span><b>${esc(p.topology||(p.devices?.length?`${p.devices.length} 设备`:'—'))}</b></div>
          <div><span>设备健康</span><b>${poolDeviceSummary(p)}</b></div>
          <div><span>文件系统</span><b>${esc(fst.toUpperCase())}</b></div>
          <div><span>池状态</span><b>${statusBadge(st.kind,st.text)}</b></div>
        </div>
        ${ps.status_text?`<div class="st-detail-card"><div class="st-detail-label">${esc(fst.toUpperCase())} 池详情</div><pre class="st-pre" style="max-height:180px;overflow:auto">${esc(String(ps.status_text).slice(0,4000))}</pre>${ps.replace_status?`<div class="st-detail-kv"><span>替换/重建进度</span><b>${esc(ps.replace_status)}</b></div>`:''}${ps.error?`<div class="st-muted">${esc(ps.error)}</div>`:''}</div>`:(ps.error?`<div class="st-detail-card"><div class="st-muted">池状态读取失败：${esc(ps.error)}</div></div>`:'')}
        <div class="st-detail-card"><div class="st-detail-label">Scrub / Resilver</div>
          ${scr.running?`<div class="st-inline-task"><span class="st-spinner"></span><div class="st-task-progress">${scrubPct(scr)==null?smallBar(null,'Scrub 进度'):smallBar(scrubPct(scr),'Scrub 进度')}<em>${scrubPct(scr)==null?'运行中':scrubPct(scr).toFixed(1)+'%'}</em></div></div>`:`<div class="st-muted">${esc(scr.scan||'当前未运行')}</div>`}
          <div class="st-detail-kv"><span>错误</span><b>${esc(scr.errors||'无记录')}</b></div>
          ${scr.scan?`<details class="st-raw"><summary>查看原始状态</summary><pre class="st-pre">${esc(scr.scan)}</pre></details>`:''}
        </div>
        <div class="st-detail-actions">
          ${String(p.status||'').toLowerCase()!=='online'?`<button type="button" class="btn sm primary" onclick="importPool(${js(p.id)},${js(p.name)})">导入存储池</button>`:''}
          ${scr.running?`<button type="button" class="btn sm" onclick="stPoolScrub(${js(p.id)},${js(p.name)},true)">停止 Scrub</button>`:`<button type="button" class="btn sm" onclick="stPoolScrub(${js(p.id)},${js(p.name)},false)">开始 Scrub</button>`}
          <button type="button" class="btn sm" onclick="showExpandPool(${js(p.id)})">扩容</button>
          <button type="button" class="btn sm" onclick="showReplaceDisk(${js(p.id)})">替换磁盘</button>
          <button type="button" class="btn sm" onclick="showPoolCache(${js(p.id)})">SSD 缓存</button>
          <button type="button" class="btn sm" onclick="poolAction(${js(p.id)},'export')">导出</button>
          <button type="button" class="btn sm danger" onclick="deletePool(${js(p.id)},${js(p.name)})">销毁</button>
        </div>`;
    } else if(type==='dataset'){
      const d=(ST.overview?.datasets||[]).find(x=>x.id===id);
      if(!d){ ST.drawer=null; renderDrawer(); return; }
      const enc=encInfo(d), snaps=ST.snapshots[d.id]||[], snapLoading=ST.snapLoading.has(d.id);
      eyebrow='数据集'; title=d.name;
      body=`<div class="st-detail-top"><span class="st-status st-status-${enc.kind}">${ico(enc.icon)}${enc.label}</span>${d.available===false?statusBadge('warn','未挂载'):statusBadge('ok','可用')}${d.readonly?statusBadge('neutral','只读'):''}</div>
        <div class="st-detail-grid">
          <div><span>ZFS 名称</span><b class="st-mono">${esc(d.zfs_name||d.name)} ${copyBtn(d.zfs_name||d.name,'数据集路径')}</b></div>
          <div><span>挂载路径</span><b class="st-mono">${esc(d.mount_path||'—')} ${d.mount_path?copyBtn(d.mount_path,'挂载路径'):''}</b></div>
          <div><span>所属存储池</span><b>${esc(d.pool||'—')}</b></div>
          <div><span>压缩 / recordsize</span><b>${esc(d.compression||'—')} · ${esc(d.recordsize||'—')}</b></div>
        </div>
        <div class="st-detail-card"><div class="st-detail-label">容量与配额</div>
          <div class="st-detail-kv"><span>已用</span><b>${fmtBytes(d.used_bytes||0)}${d.available===false?'（未挂载）':''}</b></div>
          ${d.quota_bytes?capBar(d.used_bytes,d.quota_bytes,'数据集配额'):'<div class="st-muted">未设置配额</div>'}
          ${d.refquota_bytes?`<div class="st-detail-kv"><span>引用配额</span><b>${fmtBytes(d.used_bytes||0)} / ${fmtBytes(d.refquota_bytes)}</b></div>`:''}
          ${d.reservation_bytes?`<div class="st-detail-kv"><span>保障预留</span><b>${fmtBytes(d.reservation_bytes)}</b></div>`:''}
        </div>
        <div class="st-detail-card"><div class="st-detail-label">服务占用</div><div class="st-service-list">${(d.services||[]).length?d.services.map(s=>`<span class="st-service">${esc(String(s).toUpperCase())}</span>`).join(''):'<span class="st-muted">未被 SMB / NFS / WebDAV 等服务发布</span>'}</div></div>
        <div class="st-detail-card"><div class="st-detail-label">快照</div>
          <div class="st-detail-kv"><span>快照数量</span><b>${num(d.snapshot_count)} 个</b></div>
          <div class="st-detail-kv"><span>最近快照</span><b>${d.latest_snapshot_at?esc(fmtDate(d.latest_snapshot_at)):'—'}</b></div>
          ${snapLoading?`<div class="st-muted"><span class="st-spinner"></span> 读取快照…</div>`:snaps.slice(0,3).map(s=>`<div class="st-snap-row"><span class="st-mono">${esc(s.name)}</span><small>${s.created_at?esc(fmtDate(s.created_at)):''}</small></div>`).join('')}
          <div class="st-detail-actions"><button type="button" class="btn sm" onclick="showSnapshots(${js(d.id)},${js(d.zfs_name||d.name)})">管理快照</button></div>
        </div>
        <div class="st-detail-actions">
          ${d.encrypted&&d.locked?`<button type="button" class="btn sm primary" onclick="unlockDataset(${js(d.id)})">解锁</button>`:''}
          ${d.encrypted&&!d.locked?`<button type="button" class="btn sm" onclick="lockDataset(${js(d.id)},${js(d.name)})">锁定</button>`:''}
          <button type="button" class="btn sm" onclick="stNewChildDataset(${js(d.id)})">创建子数据集</button>
          <button type="button" class="btn sm" onclick="showEditDataset(${js(d.id)})">编辑</button>
          ${d.encrypted?`<button type="button" class="btn sm" onclick="recoveryKey(${js(d.id)},${js(d.zfs_name||d.name)})">恢复密钥</button>`:''}
          <button type="button" class="btn sm danger" onclick="deleteDataset(${js(d.id)},${js(d.zfs_name||d.name)})">删除</button>
        </div>`;
    } else if(type==='disk'){
      const dev=String(id); const d=ST.disks.find(x=>(x.device||('\/dev\/'+x.name))===dev)||ST.disks.find(x=>x.name===dev||x.device===dev);
      if(!d){ ST.drawer=null; renderDrawer(); return; }
      const device=d.device||('\/dev\/'+d.name), h=ST.healthMap.get(device)||{}, state=String(h.state||'unknown').toLowerCase(), si=smartInfo(state), mem=ST.poolByDevice.get(device), checking=ST.checking.has(device);
      eyebrow='物理磁盘'; title=device;
      const extra=[];
      if(h.power_on_hours!=null) extra.push(['通电时长',h.power_on_hours+' 小时']);
      if(h.reallocated_sectors!=null) extra.push(['重分配扇区',String(h.reallocated_sectors)]);
      if(h.pending_sectors!=null) extra.push(['待映射扇区',String(h.pending_sectors)]);
      if(h.media_errors!=null) extra.push(['不可校正错误',String(h.media_errors)]);
      if(h.percentage_used!=null) extra.push(['使用寿命',h.percentage_used+'%']);
      body=`<div class="st-detail-top">${statusBadge(si.kind,si.label)}${h.temperature_c!=null?`<span class="st-temp-chip">${esc(h.temperature_c)}°C</span>`:''}</div>
        <div class="st-detail-grid">
          <div><span>设备</span><b class="st-mono">${esc(device)} ${copyBtn(device,'设备名')}</b></div>
          <div><span>槽位</span><b class="st-mono">${esc(d.slot||'—')}</b></div>
          <div><span>型号</span><b>${esc(d.model||'—')}</b></div>
          <div><span>序列号</span><b class="st-mono">${esc(d.serial||'—')} ${d.serial?copyBtn(d.serial,'序列号'):''}</b></div>
          <div><span>容量</span><b>${fmtBytes(d.size_bytes||d.size)}</b></div>
          <div><span>所属存储池</span><b>${mem?`<span class="st-pool-pill">${esc(mem.pool)}</span>`:'未分配'}</b></div>
          <div><span>最近巡检</span><b>${h.checked_at?esc(fmtDate(h.checked_at)):'尚未巡检'}</b></div>
          ${extra.map(([k,v])=>`<div><span>${esc(k)}</span><b>${esc(v)}</b></div>`).join('')}
        </div>
        ${h.message?`<div class="st-detail-card"><div class="st-detail-label">健康说明</div><div class="st-muted">${esc(h.message)}</div></div>`:''}
        <div class="st-detail-actions">
          <button type="button" class="btn sm primary" onclick="stCheckSmart(${js(d.name)})" ${checking?'disabled':''}>${checking?'<span class="st-spinner"></span> 巡检中…':'立即巡检'}</button>
          <button type="button" class="btn sm" onclick="showDiskPower(${js(d.name)})">休眠与 APM</button>
          ${mem?`<button type="button" class="btn sm" onclick="stOpenPool(${js(mem.id)})">查看存储池</button>`:''}
        </div>`;
    }
    root.innerHTML=`<div class="st-drawer-head"><div><div class="st-eyebrow">${esc(eyebrow)}</div><h2>${esc(title)}</h2></div><button type="button" class="icon-btn" aria-label="关闭详情" onclick="stCloseDrawer()">${ico('close')}</button></div><div class="st-drawer-body">${body}</div>`;
    root.classList.add('open'); root.setAttribute('aria-hidden','false'); back?.classList.add('show');
  }
  window.stCloseDrawer=()=>{ ST.drawer=null; renderDrawer(); document.querySelectorAll('#storage-page .st-row-selected').forEach(el=>el.classList.remove('st-row-selected')); };
  window.stOpenPool=async id=>{ ST.drawer={type:'pool',id}; renderStorage(); renderDrawer(); if(window.innerWidth<900) $('#st-drawer')?.focus?.(); try{ ST.poolStatus=ST.poolStatus||{}; ST.poolStatus[id]=await api('/storage/pools/'+encodeURIComponent(id)); if(ST.drawer?.type==='pool'&&ST.drawer.id===id) renderDrawer(); }catch(e){ ST.poolStatus=ST.poolStatus||{}; ST.poolStatus[id]={error:e.message||String(e)}; if(ST.drawer?.type==='pool'&&ST.drawer.id===id) renderDrawer(); } };
  window.stOpenDataset=async id=>{ ST.drawer={type:'dataset',id}; renderStorage(); renderDrawer(); if(!ST.snapshots[id]&&!ST.snapLoading.has(id)){ ST.snapLoading.add(id); try{ const r=await api('/storage/datasets/'+encodeURIComponent(id)+'/snapshots'); ST.snapshots[id]=r.items||[]; }catch(_){ ST.snapshots[id]=[]; } finally{ ST.snapLoading.delete(id); } if(ST.drawer?.type==='dataset'&&ST.drawer.id===id) renderDrawer(); } };
  window.stOpenDisk=devOrName=>{ const dev=String(devOrName).startsWith('/dev/')?String(devOrName):((ST.disks.find(d=>d.name===devOrName)?.device)||('/dev/'+devOrName)); ST.drawer={type:'disk',id:dev}; renderStorage(); renderDrawer(); };
  window.stRowClick=(event,type,id)=>{ if(event.target.closest('button,a,input,summary,details,.st-menu')) return; if(type==='pool') stOpenPool(id); else if(type==='dataset') stOpenDataset(id); else stOpenDisk(id); };

  /* ---------- Filters / sorting / selection ---------- */
  window.stSort=(table,key)=>{ const target=table==='pool'?ST.sortPool:table==='disk'?ST.sortDisk:ST.sortDs; if(target.key===key) target.dir*=-1; else { target.key=key; target.dir=1; } renderStorage(); };
  window.stCopy=async(text,label)=>{ try{ await navigator.clipboard.writeText(String(text)); toast('已复制'+label,'ok'); }catch(e){ try{ const ta=document.createElement('textarea'); ta.value=String(text); ta.style.position='fixed'; ta.style.opacity='0'; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove(); toast('已复制'+label,'ok'); }catch(_){ toast('复制失败，请手动选择','err'); } } };
  window.stPoolQ=v=>{ ST.poolQ=v; clearTimeout(_debounce); _debounce=setTimeout(()=>renderStorage({focus:'st-pool-q'}),180); };
  window.stFilterPool=v=>{ ST.filterPool=v; renderStorage(); };
  window.stDatasetQ=v=>{ ST.dsQ=v; clearTimeout(_debounce); _debounce=setTimeout(()=>renderStorage({focus:'st-ds-q'}),180); };
  window.stDatasetPool=v=>{ ST.dsPool=v; renderStorage(); };
  window.stDatasetEnc=v=>{ ST.dsEnc=v; renderStorage(); };
  window.stDiskQ=v=>{ ST.diskQ=v; clearTimeout(_debounce); _debounce=setTimeout(()=>renderStorage({focus:'st-disk-q'}),180); };
  window.stFilterDisk=v=>{ ST.diskFilter=v; renderStorage(); };
  window.stToggleDataset=key=>{ if(ST.expanded.has(key)) ST.expanded.delete(key); else ST.expanded.add(key); renderStorage(); };
  window.stJump=(section,filter)=>{
    if(section==='pools'){ ST.filterPool=filter||'all'; if(CURRENT!=='storage'){ window.go('storage'); return; } }
    else if(section==='disks'){ ST.diskFilter=filter||'all'; if(CURRENT!=='disks'){ window.go('disks'); return; } }
    else if(section==='datasets'){ ST.dsEnc=filter==='locked'?'locked':'all'; ST.dsPool=''; ST.dsQ=''; if(CURRENT!=='datasets'){ window.go('datasets'); return; } }
    else if(section==='fs'){ if(CURRENT!=='disks'){ window.go('disks'); return; } }
    renderStorage();
  };
  function toggleSelect(type,id,on){ const set=ST.selected[type]; if(!set) return; if(on) set.add(id); else set.delete(id); }
  window.stSelect=(type,id,on)=>{ toggleSelect(type,id,on); renderStorage(); };
  window.stSelectAll=(type,on)=>{ const set=ST.selected[type]; set.clear(); if(on){ if(type==='pool') poolRows().forEach(p=>set.add(p.id)); else if(type==='dataset') datasetVisibleNodes(buildDatasetTree(ST.overview?.datasets||[])).forEach(({node})=>set.add(node.id)); else if(type==='disk') diskRows().forEach(d=>set.add(d.name)); } renderStorage(); };
  window.stClearSelection=type=>{ ST.selected[type].clear(); renderStorage(); };

  /* ---------- Actions ---------- */
  window.stNewDataset=()=>{ const pools=ST.overview?.pools||[]; if(!pools.length) return toast('请先创建存储池','err'); showCreateDataset('',''); };
  window.stNewChildDataset=id=>{ const d=(ST.overview?.datasets||[]).find(x=>x.id===id); if(!d) return; showCreateDataset(d.pool,d.name); };

  function stConfirm(opts){
    const requireText=opts.requireText||'';
    modal(opts.title,`<div class="st-confirm">${opts.body||''}</div>${requireText?`<label for="st-confirm-input">请输入 <b class="st-mono">${esc(requireText)}</b> 以确认</label><input id="st-confirm-input" autocomplete="off" spellcheck="false">`:''}<div class="form-actions"><button type="button" class="btn" onclick="closeModal()">取消</button><button type="button" class="btn ${opts.danger?'danger':'primary'}" id="st-confirm-btn" ${requireText?'disabled':''}>${esc(opts.confirmLabel||'确认')}</button></div>`);
    const run=async()=>{
      const btn=$('#st-confirm-btn'); if(!btn||btn.disabled) return;
      const old=btn.textContent; btn.disabled=true; btn.textContent='处理中…';
      try { await opts.onConfirm(); btn.disabled=false; btn.textContent=old; }
      catch(e){ btn.disabled=false; btn.textContent=old; showErr(e); }
    };
    window._stConfirmRun=run;
    const btn=$('#st-confirm-btn'); if(btn) btn.onclick=run;
    if(requireText){
      const inp=$('#st-confirm-input');
      inp.addEventListener('input',()=>{ btn.disabled=inp.value!==requireText; });
      setTimeout(()=>inp.focus(),30);
    }
  }

  window.stPoolScrub=(id,name,stop)=>{
    const msg=stop?`停止存储池 <b>${esc(name)}</b> 的 Scrub？已完成的校验进度会保留。`:`启动存储池 <b>${esc(name)}</b> 的 Scrub 完整性校验？可能持续较长时间并增加磁盘负载。`;
    stConfirm({title:stop?'停止 Scrub':'开始 Scrub',body:`<p class="st-sub">${msg}</p>`,confirmLabel:stop?'停止 Scrub':'开始 Scrub',onConfirm:async()=>{
      await api(`/storage/pools/${encodeURIComponent(id)}/scrub${stop?'/stop':''}`,{method:'POST'});
      closeModal(); toast(stop?'已发送停止命令':'Scrub 已启动','ok'); await loadStorage({force:true});
    }});
  };
  window.poolScrub=(id,name)=>stPoolScrub(id,name,false);
  window.poolStopScrub=(id,name)=>stPoolScrub(id,name,true);
  window.stCheckSmart=async(devOrName,quiet=false)=>{
    const d=ST.disks.find(x=>x.name===devOrName||x.device===devOrName||x.device==='/dev/'+devOrName);
    const name=d?.name||String(devOrName).replace(/^\/dev\//,''); const dev=d?.device||'/dev/'+name;
    if(ST.checking.has(dev)) return;
    ST.checking.add(dev); renderStorage(); if(ST.drawer?.type==='disk'&&ST.drawer.id===dev) renderDrawer();
    try{
      await api('/storage/disks/'+encodeURIComponent(name)+'/smart/check',{method:'POST'});
      if(!quiet) toast('SMART 巡检已完成','ok');
    }catch(e){ if(!quiet) showErr(e); else throw e; }
    finally{
      ST.checking.delete(dev);
      if(!quiet){ await loadStorage({force:true}); }
    }
  };
  window.checkSmart=window.stCheckSmart;
  window.stBatchScrub=async()=>{
    const ids=[...ST.selected.pool]; if(!ids.length) return;
    const candidates=(ST.overview?.pools||[]).filter(p=>ids.includes(p.id) && String(p.status||'').toLowerCase()==='online' && !ST.scrub[p.id]?.running);
    if(!candidates.length) return toast('所选存储池中没有可启动 Scrub 的在线池','err');
    stConfirm({title:'批量开始 Scrub',body:`<p class="st-sub">将为 ${candidates.length} 个在线存储池启动完整性校验。</p>`,confirmLabel:'开始 Scrub',onConfirm:async()=>{
      const results=await Promise.allSettled(candidates.map(p=>api('/storage/pools/'+encodeURIComponent(p.id)+'/scrub',{method:'POST'})));
      closeModal(); ST.selected.pool.clear(); const ok=results.filter(r=>r.status==='fulfilled').length;
      toast(`已启动 ${ok}/${candidates.length} 个存储池的 Scrub`,ok===candidates.length?'ok':'err'); await loadStorage({force:true});
    }});
  };
  window.stBatchSmart=async()=>{
    const names=[...ST.selected.disk]; if(!names.length) return;
    stConfirm({title:'批量 SMART 巡检',body:`<p class="st-sub">将对 ${names.length} 块磁盘执行 SMART 巡检，期间可能增加磁盘负载。</p>`,confirmLabel:'开始巡检',onConfirm:async()=>{
      closeModal(); const results=await Promise.allSettled(names.map(n=>stCheckSmart(n,true)));
      ST.selected.disk.clear(); const ok=results.filter(r=>r.status==='fulfilled').length;
      toast(`SMART 巡检完成 ${ok}/${names.length} 块`,ok===names.length?'ok':'err'); await loadStorage({force:true});
    }});
  };
  window.stBatchSnapshot=()=>{
    const ids=[...ST.selected.dataset]; if(!ids.length) return;
    modal('批量创建快照',`<div class="st-confirm"><p class="st-sub">将为 ${ids.length} 个数据集创建同名快照。名称前缀用于区分批次。</p></div><label for="st-bs-prefix">快照名称前缀</label><input id="st-bs-prefix" value="manual" autocomplete="off"><div class="form-actions"><button type="button" class="btn" onclick="closeModal()">取消</button><button type="button" class="btn primary" id="st-bs-run">创建快照</button></div>`);
    const run=async()=>{
      const btn=$('#st-bs-run'), prefix=(field('st-bs-prefix')||'manual').replace(/[^a-zA-Z0-9_-]/g,'')||'manual';
      btn.disabled=true; btn.textContent='处理中…';
      const stamp=new Date().toISOString().replace(/[-:T]/g,'').slice(0,14);
      const results=await Promise.allSettled(ids.map(id=>api('/storage/datasets/'+encodeURIComponent(id)+'/snapshots',{method:'POST',body:{name:`${prefix}-${stamp}`,immutable_days:0}})));
      closeModal(); ST.selected.dataset.clear(); const ok=results.filter(r=>r.status==='fulfilled').length;
      toast(`已创建 ${ok}/${ids.length} 个快照`,ok===ids.length?'ok':'err'); stRefresh();
    };
    $('#st-bs-run').onclick=run;
  };

  window.stVerifyDanger=(requireText, value)=>{ const btn=$('#st-confirm-btn'); if(btn) btn.disabled=!requireText||value===requireText; };

  window.importPool=(id,name)=>{
    stConfirm({title:'导入存储池',body:`<p class="st-sub">重新挂载并导入存储池 <b>${esc(name)}</b>（ZFS: zpool import；Btrfs: 重新扫描并挂载；ext4: mdadm --assemble --scan 后挂载）。不会格式化或删除数据。</p>`,confirmLabel:'确认导入',onConfirm:async()=>{
      await api('/storage/pools/'+encodeURIComponent(id)+'/import',{method:'POST',body:{}});
      closeModal(); toast('存储池已导入','ok'); await loadStorage({force:true});
    }});
  };
  window.poolAction=(id,act)=>{
    const p=(ST.overview?.pools||[]).find(x=>x.id===id); const name=p?.name||id;
    if(act==='export'){
      stConfirm({title:'导出存储池',body:`<p class="st-sub">将导出存储池 <b>${esc(name)}</b>，导出后该池在当前系统中不可用，数据不会被删除。</p>`,confirmLabel:'确认导出',danger:true,requireText:name,onConfirm:async()=>{
        await api('/storage/pools/'+encodeURIComponent(id)+'/export',{method:'POST',body:{confirm:name}});
        closeModal(); toast('存储池已导出','ok'); ST.drawer=null; await loadStorage({force:true});
      }});
      return;
    }
    stConfirm({title:'确认操作',body:`<p class="st-sub">确定对存储池 <b>${esc(name)}</b> 执行该操作？</p>`,confirmLabel:'确认',onConfirm:async()=>{
      await api(`/storage/pools/${encodeURIComponent(id)}/${encodeURIComponent(act)}`,{method:'POST',body:{}});
      closeModal(); toast('操作完成','ok'); await loadStorage({force:true});
    }});
  };
  window.deletePool=(id,name)=>{
    stConfirm({title:'销毁存储池',body:`<p class="st-sub">此操作不可恢复，将删除 <b>${esc(name)}</b> 中的全部数据集和快照。</p><p class="st-warning">请确认该存储池已不再需要，或已完成独立备份。</p>`,confirmLabel:'确认销毁',danger:true,requireText:name,onConfirm:async()=>{
      await api('/storage/pools/'+encodeURIComponent(id),{method:'DELETE',body:{confirm:name}});
      closeModal(); toast('存储池已销毁','ok'); ST.drawer=null; await loadStorage({force:true});
    }});
  };
  window.doDeletePool=(id)=>deletePool(id, (ST.overview?.pools||[]).find(p=>p.id===id)?.name||'');
  window.deleteDataset=(id,name)=>{
    stConfirm({title:'删除数据集',body:`<p class="st-sub">将递归删除数据集 <b>${esc(name)}</b> 及其所有子数据集、快照和文件。</p><p class="st-warning">此操作不可恢复。</p>`,confirmLabel:'确认删除',danger:true,requireText:name,onConfirm:async()=>{
      await api('/storage/datasets/'+encodeURIComponent(id),{method:'DELETE',body:{confirm:name}});
      closeModal(); toast('数据集已删除','ok'); ST.drawer=null; await loadStorage({force:true});
    }});
  };
  window.doDeleteDataset=id=>deleteDataset(id,(ST.overview?.datasets||[]).find(d=>d.id===id)?.zfs_name||'');
  window.lockDataset=(id,name)=>{
    stConfirm({title:'锁定数据集',body:`<p class="st-sub">锁定 <b>${esc(name)}</b> 后将卸载数据集并卸载加密密钥，需要恢复密码或密封密钥才能再次解锁。</p>`,confirmLabel:'锁定',onConfirm:async()=>{
      await api('/storage/datasets/'+encodeURIComponent(id)+'/lock',{method:'POST'});
      closeModal(); toast('数据集已锁定','ok'); await loadStorage({force:true});
    }});
  };
  window.unlockDataset=id=>{
    modal('解锁数据集',`<p class="st-sub">输入恢复密码；留空则使用已保存的密封密钥。</p><label for="st-unlock-pass">恢复密码</label><input id="st-unlock-pass" type="password" autocomplete="off"><div class="form-actions"><button type="button" class="btn" onclick="closeModal()">取消</button><button type="button" class="btn primary" id="st-unlock-run">解锁</button></div>`);
    const run=async()=>{ const btn=$('#st-unlock-run'); btn.disabled=true; btn.textContent='解锁中…'; try{ await api('/storage/datasets/'+encodeURIComponent(id)+'/unlock',{method:'POST',body:{passphrase:$('#st-unlock-pass').value||null}}); closeModal(); toast('数据集已解锁','ok'); await loadStorage({force:true}); }catch(e){ btn.disabled=false; btn.textContent='解锁'; showErr(e); } };
    $('#st-unlock-run').onclick=run;
    setTimeout(()=>$('#st-unlock-pass')?.focus(),30);
  };
  window.recoveryKey=(id,name)=>{
    stConfirm({title:'导出恢复密钥',body:`<p class="st-sub">恢复密钥可直接解锁 <b>${esc(name)}</b> 的全部数据，请妥善离线保存。</p>`,confirmLabel:'显示恢复密钥',danger:true,onConfirm:async()=>{
      const r=await api('/storage/datasets/'+encodeURIComponent(id)+'/recovery-key');
      closeModal(); modal('数据集恢复密钥',`<p class="st-sub">${esc(r.warning||'仅显示一次，请离线保存。')}</p><pre class="st-pre">${esc(r.recovery_key||'')}</pre><div class="form-actions"><button type="button" class="btn primary" onclick="closeModal()">完成</button></div>`);
    }});
  };
  window.checkFsHealth=async()=>{ try{ const r=await api('/storage/filesystem-health/check',{method:'POST',body:{}}); const x=(r.items||[])[0]||{}; toast(x.state==='clean'?'文件系统状态 clean':'检测完成：'+(x.state||'unknown'),x.needs_fsck?'err':'ok'); await loadStorage({force:true}); }catch(e){showErr(e)} };

  /* ---------- Legacy modal actions re-used by menus ---------- */
  window.updatePoolLayouts=()=>{
    const fs=field('cp-fs')||'zfs';
    const opts={zfs:[['single','Single（单盘）'],['mirror','Mirror（镜像，2 盘起）'],['raidz1','RAIDZ1（3 盘起）'],['raidz2','RAIDZ2（4 盘起）'],['raid10','RAID10（双盘镜像组）'],['raid50','RAID50（两组 RAIDZ1）'],['raid60','RAID60（两组 RAIDZ2）'],['stripe','Stripe（条带，无冗余）']],btrfs:[['single','Single（单盘）'],['mirror','RAID1（镜像，2 盘起）'],['stripe','RAID0（条带，2 盘起）'],['raid10','RAID10（4 盘偶数）']],ext4:[['single','Single（单盘 ext4）'],['mirror','mdadm RAID1（镜像，2 盘起）'],['stripe','mdadm RAID0（条带，2 盘起）'],['raid5','mdadm RAID5（3 盘起）'],['raid10','mdadm RAID10（4 盘偶数）']]}[fs]||[];
    const sel=$('#cp-layout'); if(sel) sel.innerHTML=opts.map(([v,l])=>`<option value="${v}">${l}</option>`).join('');
    const d=$('#cp-dedup-wrap'); if(d) d.classList.toggle('hidden',fs!=='zfs');
    const r=$('#cp-ssd-reserve-wrap'); if(r) r.classList.toggle('hidden',fs!=='zfs');
  };
  window.showCreatePool=async()=>{ try{ const disks=(await api('/storage/disks')).items||[]; modal('创建存储池',`<label for="cp-name">存储池名称（小写字母/数字/_/-）</label><input id="cp-name" placeholder="tank"><label for="cp-fs">文件系统</label><select id="cp-fs" onchange="updatePoolLayouts()"><option value="zfs">ZFS（快照/RAIDZ/去重/自愈）</option><option value="btrfs">Btrfs（子卷/Scrub/RAID1/10 自愈）</option><option value="ext4">ext4（+ mdadm 软 RAID）</option></select><label for="cp-layout">RAID/拓扑</label><select id="cp-layout"></select><label for="cp-disks">选择磁盘（按住 Ctrl 多选）</label><select id="cp-disks" class="st-multiselect" multiple size="6">${disks.map(d=>`<option value="${esc(d.name)}">/dev/${esc(d.name)} · ${esc(d.model||'')} · ${fmtBytes(d.size_bytes||d.size)}</option>`).join('')}</select><div class="form-row"><div id="cp-ssd-reserve-wrap"><label for="cp-ssd-reserve">SSD 预留空间 %（0–20，仅 ZFS）</label><input id="cp-ssd-reserve" type="number" min="0" max="20" value="0"></div><div><label for="cp-mixed">混盘/容量差确认</label><select id="cp-mixed"><option value="0">拒绝混合磁盘与容量差 &gt; 5%</option><option value="1">允许（创建前请确认风险）</option></select></div></div><div id="cp-dedup-wrap"><label class="st-check-line"><input type="checkbox" id="cp-dedup"> 启用 ZFS 在线去重（dedup=on，需要大量内存，建议 ≥32GB 内存再开启）</label></div><label for="cp-confirm">确认文本（输入 TRUE 表示确认将格式化所选磁盘）</label><input id="cp-confirm" placeholder="TRUE" autocomplete="off"><div class="form-actions"><button type="button" class="btn primary" onclick="doCreatePool()">创建</button></div>`); updatePoolLayouts(); }catch(e){showErr(e)} };
  window.doCreatePool=async()=>{ const sel=$('#cp-disks'); const disks=[...(sel?.selectedOptions||[])].map(o=>o.value); if(field('cp-confirm')!=='TRUE') return toast('确认文本不匹配（需 TRUE）','err'); if(!disks.length) return toast('请选择至少一块磁盘','err'); const body={name:field('cp-name'),fs_type:field('cp-fs')||'zfs',topology:field('cp-layout'),devices:disks,confirmed:true,allow_mixed:field('cp-mixed')==='1',ssd_reserve_percent:Number(field('cp-ssd-reserve')||0),dedup:checked('cp-dedup')}; try{ const r=await api('/storage/pools',{method:'POST',body}); closeModal(); toast(Array.isArray(r.warnings)&&r.warnings.length?'存储池已创建（存在容量/型号混用告警）':'存储池已创建','ok'); await loadStorage({force:true}); }catch(e){showErr(e)} };
  window.showExpandPool=async id=>{ try{ const o=await api('/storage/overview'); const pool=(o.pools||[]).find(p=>p.id===id); if(!pool) return toast('存储池不存在','err'); const used=new Set((o.pools||[]).flatMap(p=>(p.devices||[]))); const usedDev=new Set([...used].map(x=>String(x).startsWith('/dev/')?String(x):'/dev/'+x)); const disks=(o.disks||[]).filter(d=>!usedDev.has(d.device||('/dev/'+d.name))); if(!disks.length) return toast('没有未使用的可用磁盘','err'); const efs=pool.fs_type||'zfs';
    const isExt=efs==='ext4'; const isMd=(pool.topology||'').toLowerCase().includes('raid')||(pool.topology||'').toLowerCase().includes('mirror')||(pool.topology||'').toLowerCase().includes('md');
    const eDesc=efs==='zfs'?'通过新增 vdev 扩容（stripe/mirror/RAIDZ）':efs==='btrfs'?'逐盘 btrfs device add 后执行 balance 将新空间纳入数据/元数据分布（需选定 RAID 级别）':isMd?'为 mdadm RAID 阵列添加成员盘并在线扩容（mdadm --add → --grow → resize2fs）':'ext4 单盘无法在线扩容（无 md 阵列）；系统会拒绝并提示，请先组建 mdadm RAID 或迁移到 ZFS/Btrfs';
    modal('扩容存储池 · '+pool.name,`<p class="st-sub">${eDesc}。当前健康状态：${esc(pool.status||'unknown')}；仅在线存储池可扩容。</p><label for="ep-topology">新增拓扑 / RAID 级别</label><select id="ep-topology"><option value="stripe">Stripe / single（1 块起，无冗余）</option><option value="mirror">Mirror / RAID1（2 块起）</option><option value="raid1">RAID1（Btrfs，2 块起）</option><option value="raid10">RAID10（Btrfs，4 块起）</option><option value="raidz1">RAIDZ1（ZFS，3 块起）</option><option value="raidz2">RAIDZ2（ZFS，4 块起）</option></select><label for="ep-disks">新增磁盘（按住 Ctrl 多选）</label><select id="ep-disks" class="st-multiselect" multiple size="6">${disks.map(d=>`<option value="${esc(d.device||('/dev/'+d.name))}">${esc(d.device||('/dev/'+d.name))} · ${esc(d.model||'')} · ${fmtBytes(d.size_bytes||d.size)}</option>`).join('')}</select><label for="ep-confirm">确认文本（输入存储池名称 ${esc(pool.name)}）</label><input id="ep-confirm" autocomplete="off"><div class="form-actions"><button type="button" class="btn primary" onclick="doExpandPool(${js(pool.id)})">开始扩容</button></div>`); }catch(e){showErr(e)} };
  window.doExpandPool=async id=>{ const devices=[...($('#ep-disks')?.selectedOptions||[])].map(o=>o.value); try{ await api(`/storage/pools/${encodeURIComponent(id)}/expand`,{method:'POST',body:{topology:field('ep-topology'),devices,confirm:field('ep-confirm')}}); closeModal(); toast('存储池已完成扩容','ok'); await loadStorage({force:true}); }catch(e){showErr(e)} };
  window.showReplaceDisk=async id=>{ try{ const o=await api('/storage/overview'); const pool=(o.pools||[]).find(p=>p.id===id); if(!pool) return toast('存储池不存在','err'); const olds=pool.devices||[]; if(!olds.length) return toast('该存储池没有成员磁盘记录','err'); const usedDev=new Set((o.pools||[]).flatMap(p=>(p.devices||[])).map(x=>String(x).startsWith('/dev/')?String(x):'/dev/'+x)); const disks=(o.disks||[]).filter(d=>!usedDev.has(d.device||('/dev/'+d.name))); if(!disks.length) return toast('没有未使用的替换磁盘','err'); const rfs=pool.fs_type||'zfs'; const rMd=(pool.topology||'').toLowerCase().includes('raid')||(pool.topology||'').toLowerCase().includes('mirror');
    const rDesc=rfs==='zfs'?'将启动 ZFS 重建（zpool replace，resilvering），重建期间性能可能下降':rfs==='btrfs'?'将执行 btrfs replace start，状态会在存储池详情显示 replace_status 进度':rMd?'将通过 mdadm --replace 添加替换盘并开始重建':'ext4 单盘没有冗余成员可替换，系统会拒绝（请先使用 mdadm RAID 或改用 ZFS/Btrfs）';
    modal('替换磁盘 · '+pool.name,`<p class="st-sub">${rDesc}；请确认旧盘数据不再需要直接从设备读取。</p><label for="rp-old">旧磁盘</label><select id="rp-old">${olds.map(d=>`<option value="${esc(d)}">${esc(d)}</option>`).join('')}</select><label for="rp-new">新磁盘</label><select id="rp-new">${disks.map(d=>`<option value="${esc(d.device||('/dev/'+d.name))}">${esc(d.device||('/dev/'+d.name))} · ${esc(d.model||'')} · ${fmtBytes(d.size_bytes||d.size)}</option>`).join('')}</select><label for="rp-confirm">确认文本（输入存储池名称 ${esc(pool.name)}）</label><input id="rp-confirm" autocomplete="off"><div class="form-actions"><button type="button" class="btn danger" onclick="doReplaceDisk(${js(pool.id)})">开始替换</button></div>`); }catch(e){showErr(e)} };
  window.doReplaceDisk=async id=>{ try{ await api(`/storage/pools/${encodeURIComponent(id)}/replace`,{method:'POST',body:{old_device:field('rp-old'),new_device:field('rp-new'),confirm:field('rp-confirm')}}); closeModal(); toast('已开始替换磁盘，正在重建；请在存储池详情查看进度','ok'); await loadStorage({force:true}); }catch(e){showErr(e)} };
  window.showPoolCache=async id=>{ try{ const o=await api('/storage/overview'); const pool=(o.pools||[]).find(p=>p.id===id); if(!pool) return toast('存储池不存在','err'); if((pool.fs_type||'zfs')!=='zfs') return toast('多级 SSD 缓存（L2ARC/SLOG/Special）仅 ZFS 存储池支持','err'); const [c,dr]=await Promise.all([api('/storage/ssd-cache?pool='+encodeURIComponent(pool.name)),api('/storage/disks')]); const tiers=c.tiers||{cache:c.caches||[],logs:[],special:[]}; const usedDev=new Set((o.pools||[]).flatMap(p=>(p.devices||[])).map(x=>String(x).startsWith('/dev/')?String(x):'/dev/'+x)); (tiers.cache||[]).concat(tiers.logs||[],tiers.special||[]).forEach(x=>usedDev.add(String(x).startsWith('/dev/')?String(x):'/dev/'+x)); const disks=(dr.items||[]).filter(d=>!usedDev.has('/dev/'+d.name)); const meta=[['cache','L2ARC 读缓存（cache vdev）','提升随机读命中率，丢失不影响数据'],['logs','SLOG 写日志（log vdev）','加速同步写；镜像/单盘丢失可能影响未落盘事务'],['special','元数据专用盘（special vdev）','存放元数据/小文件；丢失会导致整池不可用，务必冗余']]; const rows=meta.map(([key,title,desc])=>{ const list=tiers[key]||[]; const body=list.length?list.map(x=>`<div class="list-item"><div class="name"><b>${esc(x)}</b><div class="sub">${esc(desc)}</div></div><button type="button" class="btn sm danger" onclick="removePoolCache(${js(pool.name)},${js(x.split('/').pop())})">移除</button></div>`).join(''):'<div class="empty">尚未配置 '+esc(title)+'</div>'; return `<h4>${esc(title)}</h4><p class="st-sub">${esc(desc)}</p>${body}`; }).join('');
    modal('多级 SSD 缓存 · '+pool.name,`${rows}<hr><label for="pc-tier">添加设备类型</label><select id="pc-tier"><option value="cache">L2ARC 读缓存（cache）</option><option value="log">SLOG 写日志（log）</option><option value="special">元数据专用盘（special）</option></select><label for="pc-disk">选择 SSD 盘</label><select id="pc-disk">${disks.map(d=>`<option value="${esc(d.name)}">/dev/${esc(d.name)} · ${esc(d.model||'')} · ${fmtBytes(d.size_bytes||d.size)}</option>`).join('')}</select><div class="form-actions"><button type="button" class="btn primary" onclick="addPoolCache(${js(pool.name)})">添加设备</button></div>`); }catch(e){showErr(e)} };
  window.removePoolCache=(pool,disk)=>stConfirm({title:'移除 SSD 缓存',body:`<p class="st-sub">移除缓存设备不会删除存储池数据。</p>`,confirmLabel:'移除',danger:true,onConfirm:async()=>{ await api(`/storage/ssd-cache/${encodeURIComponent(pool)}/${encodeURIComponent(disk)}`,{method:'DELETE'}); closeModal(); toast('SSD 缓存已移除','ok'); await loadStorage({force:true}); }});
  window.showDiskPower=async disk=>{ try{ const r=await api('/storage/disk-power'); const item=(r.items||[]).find(x=>x.disk===disk||x.device==='/dev/'+disk); if(!item) return toast('未找到磁盘','err'); modal('磁盘休眠与 APM · '+disk,`<p class="st-sub">${esc(item.model||'')} · ${item.rotational?'HDD':'SSD/NVMe'} · 当前电源状态：${esc(item.power_mode||'UNKNOWN')}${item.sleeping?'（已待机）':''}；自动休眠设为 0 表示不休眠，策略在开机/重新接入时自动恢复。</p><div class="form-row"><div><label for="dp-min">自动休眠（分钟）</label><input id="dp-min" type="number" min="0" max="1440" value="${Number(item.spindown_minutes||0)}"></div><div><label for="dp-apm">APM 级别（可选 1–255）</label><input id="dp-apm" type="number" min="1" max="255" value="${item.apm_level??''}"></div></div><div class="form-actions">${item.sleeping?`<button type="button" class="btn" onclick="wakeDisk(${js(disk)})">按需唤醒</button>`:`<button type="button" class="btn" onclick="sleepDisk(${js(disk)})">立即休眠</button>`}<button type="button" class="btn primary" onclick="saveDiskPower(${js(disk)})">保存设置</button></div>`); }catch(e){showErr(e)} };
  window.saveDiskPower=async disk=>{ const apm=field('dp-apm'); const body={spindown_minutes:Number(field('dp-min')||0)}; if(apm) body.apm_level=Number(apm); try{ await api('/storage/disk-power/'+encodeURIComponent(disk),{method:'PUT',body}); closeModal(); toast('磁盘电源策略已保存','ok'); await loadStorage({force:true}); }catch(e){showErr(e)} };
  window.sleepDisk=disk=>stConfirm({title:'立即休眠磁盘',body:`<p class="st-sub">立即使该磁盘进入待机？正在使用该磁盘的读写会中断。</p>`,confirmLabel:'立即休眠',danger:true,onConfirm:async()=>{ await api('/storage/disk-power/'+encodeURIComponent(disk)+'/sleep',{method:'POST',body:{}}); closeModal(); toast('已发送休眠指令','ok'); await loadStorage({force:true}); }});
  window.wakeDisk=async disk=>{ try{ const r=await api('/storage/disk-power/'+encodeURIComponent(disk)+'/wake',{method:'POST',body:{}}); closeModal(); toast('磁盘已唤醒（'+(r.power_mode||'ACTIVE')+'）','ok'); await loadStorage({force:true}); }catch(e){showErr(e)} };
  window.showPoolStatus=id=>stOpenPool(id);
  window.showScrubStatus=async(id,name)=>{ try{ const r=await api('/storage/pools/'+id+'/scrub'); modal('Scrub 状态 · '+name,`<p class="st-sub">池状态：<b>${esc(r.state||'未知')}</b> · ${r.running?tag('校验进行中','warn'):tag('当前未在 Scrub','ok')}</p><div class="kv"><div class="k">扫描</div><div>${esc(r.scan||'无记录')}</div><div class="k">错误</div><div>${esc(r.errors||'未知')}</div></div><pre class="st-pre">${esc(r.status_text||'')}</pre>`); }catch(e){showErr(e)} };
  window.showSmart=dev=>stOpenDisk(dev);

  window.showCreateDataset=(pool,parentName='')=>{
    const pools=ST.overview?.pools||[];
    const selectedObj=pools.find(p=>p.name===pool||p.id===pool)||pools[0];
    const selectedPool=selectedObj?.name||'';
    const fs=selectedObj?.fs_type||'zfs';
    const poolField=parentName?`<input type="hidden" id="cd-pool" value="${esc(selectedPool)}"><label>所属存储池</label><input value="${esc(selectedPool)}" disabled>`:`<label for="cd-pool">所属存储池</label><select id="cd-pool">${pools.map(p=>`<option value="${esc(p.name)}" ${p.name===selectedPool?'selected':''}>${esc(p.name)} · ${esc((p.fs_type||'zfs').toUpperCase())}</option>`).join('')}</select>`;
    const prefix=parentName?`<p class="st-sub">父数据集：<b class="st-mono">${esc(parentName)}</b></p><input type="hidden" id="cd-parent" value="${esc(parentName)}">`:'<input type="hidden" id="cd-parent" value="">';
    const zfsOnly=fs==='zfs';
    const compOpts=fs==='zfs'?['lz4','zstd','gzip','off']:fs==='btrfs'?['zstd','lzo','zlib','off']:['off'];
    const compDefault=fs==='zfs'?'lz4':fs==='btrfs'?'zstd':'off';
    modal('创建数据集',`${poolField}${prefix}<label for="cd-name">数据集名称${parentName?'（子路径）':''}</label><input id="cd-name" placeholder="documents" autocomplete="off"><div class="form-row"><div><label for="cd-quota">配额 ${fs==='ext4'?'（ext4 不支持）':'GB（0 不限）'}</label><input id="cd-quota" type="number" min="0" step="1" ${fs==='ext4'?'disabled':''}></div>${zfsOnly?`<div><label for="cd-reservation">保障预留 GB（0 不预留）</label><input id="cd-reservation" type="number" min="0" step="1"></div><div><label for="cd-refquota">引用配额 refquota GB（0 不限）</label><input id="cd-refquota" type="number" min="0" step="1"></div>`:''}<div><label for="cd-comp">压缩</label><select id="cd-comp">${compOpts.map(x=>`<option ${x===compDefault?'selected':''}>${x}</option>`).join('')}</select></div>${zfsOnly?'<div><label for="cd-rec">recordsize</label><select id="cd-rec"><option>128K</option><option>1M</option><option>64K</option></select></div>':''}</div>${zfsOnly?'<label class="st-check-line"><input type="checkbox" id="cd-enc"> 启用 ZFS 原生加密（AES-256-GCM）</label><div id="cd-pass-wrap" class="hidden"><label for="cd-pass">恢复密码（至少 8 位，务必离线保存）</label><input id="cd-pass" type="password" autocomplete="new-password"></div><label class="st-check-line"><input type="checkbox" id="cd-dedup"> 启用 ZFS 数据集去重（dedup=on）</label>':''}<label for="cd-comment">备注</label><input id="cd-comment"><div class="form-actions"><button type="button" class="btn primary" onclick="doCreateDataset()">创建</button></div>`);
    if($('#cd-enc')) $('#cd-enc').onchange=e=>$('#cd-pass-wrap').classList.toggle('hidden',!e.target.checked);
  };
  window.doCreateDataset=async()=>{
    const quotaGB=Number(field('cd-quota')||0), resGB=Number(field('cd-reservation')||0), refGB=Number(field('cd-refquota')||0);
    const poolName=field('cd-pool'); const poolObj=(ST.overview?.pools||[]).find(p=>p.name===poolName); const fs=poolObj?.fs_type||'zfs';
    const encrypted=checked('cd-enc'), parent=field('cd-parent'), child=field('cd-name').trim();
    const name=parent?`${parent}/${child}`:child;
    if(!child) return toast('填写数据集名称','err');
    if(encrypted && ($('#cd-pass')?.value||'').length<8) return toast('恢复密码至少 8 位','err');
    const body={pool:poolName,name,quota_bytes:quotaGB>0?quotaGB*1073741824:null,compression:field('cd-comp'),comment:field('cd-comment')};
    if(fs==='zfs'){ Object.assign(body,{reservation_bytes:resGB>0?resGB*1073741824:null,refquota_bytes:refGB>0?refGB*1073741824:null,recordsize:field('cd-rec'),encrypted,passphrase:encrypted?$('#cd-pass').value:null,dedup:checked('cd-dedup')}); }
    try{ await api('/storage/datasets',{method:'POST',body}); closeModal(); toast(encrypted?'加密数据集已创建 · 默认锁定':'数据集已创建','ok'); await loadStorage({force:true}); }catch(e){showErr(e)}
  };
  window.showEditDataset=d=>{ const id=typeof d==='string'?d:d?.id; const ds=(ST.overview?.datasets||[]).find(x=>x.id===id)||d; if(!ds) return; const fs=ds.fs_type||'zfs'; const zfsOnly=fs==='zfs'; const compOpts=fs==='zfs'?['lz4','zstd','gzip','off']:fs==='btrfs'?['zstd','lzo','zlib','off']:['off'];
    modal('编辑数据集 '+(ds.zfs_name||ds.name),`<div class="form-row"><div><label for="ed-quota">配额 GB（0 不限）${fs==='ext4'?' · ext4 不支持':''}</label><input id="ed-quota" type="number" min="0" ${fs==='ext4'?'disabled':''} value="${ds.quota_bytes?Math.round(ds.quota_bytes/1073741824):0}"></div>${zfsOnly?`<div><label for="ed-reservation">保障预留 GB（0 清除）</label><input id="ed-reservation" type="number" min="0" value="${ds.reservation_bytes?Math.round(ds.reservation_bytes/1073741824):0}"></div><div><label for="ed-refquota">引用配额 refquota GB（0 清除）</label><input id="ed-refquota" type="number" min="0" value="${ds.refquota_bytes?Math.round(ds.refquota_bytes/1073741824):0}"></div>`:''}<div><label for="ed-comp">压缩</label><select id="ed-comp">${compOpts.map(x=>`<option ${x===ds.compression?'selected':''}>${x}</option>`).join('')}</select></div><div><label for="ed-ro">只读</label><select id="ed-ro"><option value="0" ${!ds.readonly?'selected':''}>读写</option><option value="1" ${ds.readonly?'selected':''}>只读</option></select></div></div>${zfsOnly?`<label class="st-check-line"><input type="checkbox" id="ed-dedup" ${ds.dedup?'checked':''}> ZFS 在线去重（dedup=on）</label>`:''}<label for="ed-comment">备注</label><input id="ed-comment" value="${esc(ds.comment||'')}"><div class="form-actions"><button type="button" class="btn primary" onclick="doEditDataset(${js(id)})">保存</button></div>`); };
  window.doEditDataset=async id=>{ const ds=(ST.overview?.datasets||[]).find(x=>x.id===id); const fs=ds?.fs_type||'zfs'; const q=Number(field('ed-quota')||0), res=Number(field('ed-reservation')||0), ref=Number(field('ed-refquota')||0); const body={comment:field('ed-comment')};
    if(fs==='zfs'){ Object.assign(body,{quota_bytes:q>0?q*1073741824:0,reservation_bytes:res>=0?res*1073741824:0,refquota_bytes:ref>=0?ref*1073741824:0,compression:field('ed-comp'),readonly:field('ed-ro')==='1',dedup:checked('ed-dedup')}); }
    else if(fs==='btrfs'){ Object.assign(body,{quota_bytes:q>0?q*1073741824:0,compression:field('ed-comp'),readonly:field('ed-ro')==='1'}); }
    try{ await api('/storage/datasets/'+encodeURIComponent(id),{method:'PATCH',body}); closeModal(); toast('已保存','ok'); await loadStorage({force:true}); }catch(e){showErr(e)} };
  /* ---------- View entry ---------- */
  function storageShell(title, actions){
    ST.drawer=null;
    setView(header(title, actions)+`<div id="storage-page" class="st-page"><div class="st-glass st-loading"><span class="st-spinner"></span>正在读取存储状态…</div></div><div id="st-drawer-backdrop" class="st-backdrop" onclick="stCloseDrawer()"></div><aside id="st-drawer" class="st-drawer" aria-hidden="true" role="dialog" aria-label="存储详情"></aside>`,()=>loadStorage({force:true}));
  }
  const appMode=typeof APP_MODE!=='undefined' && APP_MODE;
  const refreshAction = appMode ? `<button type="button" class="btn sm" onclick="stRefresh()">${ico('refresh')} 刷新</button>` : '';
  VIEWS.storage=async()=>{ storageShell('存储池', refreshAction+`<button type="button" class="btn sm primary" onclick="showCreatePool()">${ico('plus')} 创建存储池</button>`); };
  VIEWS.datasets=async()=>{ storageShell('数据集', refreshAction+`<button type="button" class="btn sm primary" id="st-top-new-ds" onclick="stNewDataset()" disabled>${ico('folder-plus')} 创建数据集</button>`); };
  VIEWS.disks=async()=>{ storageShell('物理磁盘', refreshAction); };

  document.addEventListener('click',e=>{ if(!e.target.closest('.st-more')) document.querySelectorAll('.st-more[open]').forEach(d=>d.removeAttribute('open')); });
  document.addEventListener('keydown',e=>{ if(e.key==='Escape' && ST.drawer && !document.querySelector('.modal-backdrop:not(.hidden)')){ e.preventDefault(); stCloseDrawer(); } });
})();
