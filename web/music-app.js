/* LINAS 音乐：专注听音台 —— 自定义播放队列、歌单、收藏、续播进度与底部播放台。全部使用真实媒体接口。 */
(function(){
  const L = window.LMedia;
  if(!L){ return; }
  const {C, PROG, cache, get, streamOf, ico, fmt, arr, titleOf, pct, clamp, debounce, setProg, resumeOf, dateShort} = L;
  const isAudio = it => it && it.media_type==='audio';
  const MUSIC_KEY = 'linas.music.state.v1';
  const MU = { q:'', filter:'all', artist:'', view:'library', playlistId:null, playlist:null, playlistItems:[], tracks:[], total:0, playlists:[], recent:[], visible:[], queue:[], idx:-1, current:null, playing:false, shuffle:false, repeat:'off', volume:0.8, pendingSeek:0, lastSave:0, lastPersist:0, saved:null, restored:false, loaded:false, userPickedQueue:false };

  let audio = null;
  function readSaved(){ try{ return JSON.parse(localStorage.getItem(MUSIC_KEY)||'null'); }catch(_){ return null; } }
  function persist(){
    try{ const s={queue:MU.queue,idx:MU.idx,currentId:MU.current,shuffle:MU.shuffle,repeat:MU.repeat,volume:MU.volume,position:audio?Number(audio.currentTime)||0:0}; localStorage.setItem(MUSIC_KEY,JSON.stringify(s)); }catch(_){}
  }
  VIEWS.music = async () => {
    MU.view='library'; MU.playlistId=null; MU.playlist=null; MU.loaded=false; MU.restored=false; MU.saved=readSaved(); MU.q=''; MU.filter='all'; MU.artist='';
    setView(header('音乐','<button class="btn sm" onclick="muxShowCreatePlaylist()">'+ico('i-plus')+' 新建歌单</button><button class="btn sm" onclick="muxReload()">'+ico('i-refresh')+' 刷新</button>')+
      `<div class="music-shell"><div class="music-layout"><aside class="music-side card" id="mux-side"></aside><main class="music-main" id="mux-content"><div class="empty">正在加载音乐库…</div></main></div><div id="music-dock-host"></div></div>`, muxBoot);
  };
  async function muxBoot(){
    mountDock();
    await muxLoadAll();
    restoreSaved();
  }
  window.muxReload = () => muxLoadAll();

  function mountDock(){
    const host=document.getElementById('music-dock-host'); if(!host) return;
    if(document.getElementById('music-audio')){ audio=document.getElementById('music-audio'); return; }
    host.innerHTML=`<audio id="music-audio" preload="metadata"></audio>
      <div class="music-dock" id="music-dock" role="region" aria-label="音乐播放台">
        <div class="md-track">
          <div class="md-cover" id="md-cover">${ico('i-music')}</div>
          <div class="md-meta"><b id="md-title">选择一首音乐开始</b><span id="md-artist">本地音乐 · 歌单 · 续播</span></div>
          <button class="md-icon md-fav" id="md-fav" title="收藏当前曲目" onclick="muxFavCurrent()">${ico('i-star')}</button>
        </div>
        <div class="md-center">
          <div class="md-controls">
            <button class="md-icon" id="md-shuffle" title="随机播放" onclick="muxToggleShuffle()">${ico('i-shuffle')}</button>
            <button class="md-icon" title="上一首" onclick="muxPrev()">${ico('i-skip-back')}</button>
            <button class="md-play" id="md-play" title="播放 / 暂停" aria-label="播放或暂停" onclick="muxToggle()">${ico('i-play')}</button>
            <button class="md-icon" title="下一首" onclick="muxNext(false)">${ico('i-skip-forward')}</button>
            <button class="md-icon" id="md-repeat" title="循环模式：关闭" onclick="muxToggleRepeat()">${ico('i-repeat')}</button>
          </div>
          <div class="md-progress"><span id="mux-cur">0:00</span><input id="mux-seek" type="range" min="0" max="1000" value="0" step="1" aria-label="播放进度"><span id="mux-dur">0:00</span></div>
        </div>
        <div class="md-side">
          <button class="md-icon" id="md-vol-ico" title="静音 / 取消静音" onclick="muxToggleMute()">${ico('i-volume')}</button>
          <input id="mux-vol" class="md-vol" type="range" min="0" max="100" value="${Math.round((MU.volume||0.8)*100)}" aria-label="音量">
          <button class="md-icon" title="播放队列" onclick="muxOpenQueue()">${ico('i-list')}</button>
        </div>
      </div>`;
    audio=document.getElementById('music-audio');
    audio.volume=MU.volume;
    audio.addEventListener('play',()=>{ MU.playing=true; syncDock(); muxSyncRows(); });
    audio.addEventListener('pause',()=>{ MU.playing=false; syncDock(); muxSyncRows(); muxSaveProgress(true); persist(); });
    audio.addEventListener('loadedmetadata',()=>{
      if(!audio) return;
      if(MU.pendingSeek>1 && isFinite(audio.duration) && MU.pendingSeek < audio.duration-5){ try{ audio.currentTime=MU.pendingSeek; }catch(_){} }
      MU.pendingSeek=0;
      const dur=document.getElementById('mux-dur'); if(dur) dur.textContent=fmt(audio.duration);
      updateProgressUI();
    });
    audio.addEventListener('timeupdate',()=>{ updateProgressUI(); muxSaveProgress(false); });
    audio.addEventListener('ended',()=>{ muxSaveProgress(true); muxOnEnded(); });
    audio.addEventListener('error',()=>{ if(MU.current){ toast('无法播放当前音频格式，可下载原文件后本地播放','err'); MU.playing=false; syncDock(); } });
    audio.addEventListener('volumechange',()=>{ if(!audio) return; MU.volume=audio.muted?0:audio.volume; syncDock(); persist(); });
    const seek=document.getElementById('mux-seek'); if(seek) seek.addEventListener('input',()=>{ if(audio && isFinite(audio.duration)) audio.currentTime=audio.duration*Number(seek.value)/1000; });
    const vol=document.getElementById('mux-vol'); if(vol) vol.addEventListener('input',()=>{ if(audio){ audio.muted=false; audio.volume=clamp(Number(vol.value)/100,0,1); MU.volume=audio.volume; syncDock(); } });
    syncDock();
  }
  function setAudioVolume(v){ MU.volume=clamp(Number(v)||0,0,1); if(audio){ audio.muted=false; audio.volume=MU.volume; } syncDock(); }

  function syncDock(){
    const dock=document.getElementById('music-dock'); if(!dock) return;
    const it=MU.current?get(MU.current):null;
    const titleEl=document.getElementById('md-title'), artistEl=document.getElementById('md-artist'), playEl=document.getElementById('md-play');
    if(titleEl) titleEl.textContent=it?titleOf(it):'选择一首音乐开始';
    if(artistEl) artistEl.textContent=it?`${it.artist||'未知艺人'}${it.album?' · '+it.album:''}`:'本地音乐 · 歌单 · 续播';
    if(playEl) playEl.innerHTML=ico(MU.playing?'i-pause':'i-play');
    dock.classList.toggle('playing',!!MU.playing);
    dock.classList.toggle('has-track',!!it);
    const fav=document.getElementById('md-fav'); if(fav){ fav.classList.toggle('is-fav',!!(it&&it.favorite)); fav.disabled=!it; }
    const sh=document.getElementById('md-shuffle'); if(sh){ sh.classList.toggle('active',MU.shuffle); sh.title=MU.shuffle?'随机播放：开启':'随机播放：关闭'; }
    const rp=document.getElementById('md-repeat'); if(rp){ rp.classList.toggle('active',MU.repeat!=='off'); rp.classList.toggle('one',MU.repeat==='one'); rp.title=MU.repeat==='one'?'单曲循环':MU.repeat==='all'?'列表循环':'循环模式：关闭'; }
    const vi=document.getElementById('md-vol-ico'); if(vi){ const v=audio?audio.volume:MU.volume; vi.innerHTML=ico((audio&&audio.muted)||v<=0?'i-volume-x':v<0.5?'i-volume-1':'i-volume'); }
    const vol=document.getElementById('mux-vol'); if(vol) vol.value=String(Math.round((audio?audio.volume:MU.volume)*100));
    const f=document.getElementById('mux-fav-count'); if(f) f.textContent=`已选 ${MU.filter==='favorite'?'收藏':MU.filter==='tagged'?'有标签':'全部'}`;
  }
  function updateProgressUI(){
    if(!audio) return;
    const seek=document.getElementById('mux-seek'), cur=document.getElementById('mux-cur'), dur=document.getElementById('mux-dur');
    const d=Number(audio.duration)||0, t=Number(audio.currentTime)||0;
    if(seek && !seek.dataset.drag) seek.value=String(d>0?Math.round(t/d*1000):0);
    if(cur) cur.textContent=fmt(t); if(dur) dur.textContent=d>0?fmt(d):'0:00';
  }
  function muxSaveProgress(force=false){
    if(!MU.current||!audio||!audio.duration||!isFinite(audio.duration)) return;
    const now=Date.now(); if(!force && now-MU.lastSave<6000) return; MU.lastSave=now;
    const pos=Number(audio.currentTime)||0, dur=Number(audio.duration)||0;
    if(pos<0.2 && !force) return;
    PROG.set(MU.current,{position_seconds:pos,duration_seconds:dur,played:dur>0&&pos/dur>0.95,updated_at:new Date().toISOString()});
    if(now-MU.lastPersist>4000){ MU.lastPersist=now; persist(); }
    if(pos<1) return;
    api(`/media/photos/${encodeURIComponent(MU.current)}/progress`,{method:'PUT',body:{position_seconds:pos,duration_seconds:dur}}).catch(()=>{});
  }
  window.addEventListener('beforeunload',()=>{ muxSaveProgress(true); persist(); });

  /* 数据加载与渲染 */
  async function muxLoadAll(){
    try{
      const params=new URLSearchParams({media_type:'audio',page_size:'240'}); if(MU.q) params.set('q',MU.q);
      const [tracks,playlists,progress]=await Promise.all([api('/media/photos?'+params.toString()),api('/media/playlists'),api('/media/progress')]);
      MU.tracks=cache(tracks.items||[]); MU.total=tracks.total||MU.tracks.length;
      MU.playlists=playlists.items||[];
      setProg(progress.items||[]);
      MU.recent=(progress.items||[]).filter(p=>p.media_type==='audio' && !p.played && p.position_seconds>2);
      if(MU.view==='playlist' && MU.playlistId){ await muxFetchPlaylist(MU.playlistId,false); }
      MU.loaded=true;
      renderMusicSide(); renderMusicMain();
    }catch(e){
      const el=document.getElementById('mux-content'); if(el) el.innerHTML=`<div class="card empty-state"><b>音乐库加载失败</b><p class="sub">${esc(e.message)}</p><button class="btn" onclick="muxReload()">重试</button></div>`;
      const side=document.getElementById('mux-side'); if(side) side.innerHTML='';
    }
  }
  async function muxFetchTracksOnly(){
    const params=new URLSearchParams({media_type:'audio',page_size:'240'}); if(MU.q) params.set('q',MU.q);
    try{
      const tracks=await api('/media/photos?'+params.toString());
      MU.tracks=cache(tracks.items||[]); MU.total=tracks.total||MU.tracks.length;
      muxSyncRowsFilter();
      muxUpdateTracksUI();
      muxFillArtistSelect();
    }catch(e){ showErr(e); }
  }
  function visibleTracks(){
    let list=MU.tracks;
    if(MU.filter==='favorite') list=list.filter(t=>t.favorite);
    if(MU.artist) list=list.filter(t=>(t.artist||'')===MU.artist);
    return list;
  }
  window.muxUpdateVisible = () => { muxUpdateTracksUI(); };

  function renderMusicSide(){
    const side=document.getElementById('mux-side'); if(!side) return;
    const mineCount=(MU.playlists||[]).length;
    side.innerHTML=`<div class="side-title"><span>我的音乐</span><button class="md-icon" title="新建歌单" onclick="muxShowCreatePlaylist()">${ico('i-plus')}</button></div>
      <button class="side-item ${MU.view==='library'?'active':''}" onclick="muxViewLibrary()"><span class="side-item-ico">${ico('i-music')}</span><span><b>全部音乐</b><small>${MU.total||MU.tracks.length} 首曲目</small></span></button>
      <div class="side-sub"><span>歌单</span><small>${mineCount}</small></div>
      ${MU.playlists.length?MU.playlists.map(p=>`<div class="side-playlist"><button class="side-item ${MU.view==='playlist'&&MU.playlistId===p.id?'active':''}" onclick="muxOpenPlaylist(${js(p.id)})"><span class="side-item-ico">${ico('i-list')}</span><span><b>${esc(p.name)}</b><small>${p.track_count||0} 首${p.is_public?' · 公开':' · 私有'}</small></span></button>${p.mine?`<button class="md-icon side-del" title="删除歌单" onclick="muxDeletePlaylist(${js(p.id)},${js(p.name)})">${ico('i-close')}</button>`:''}</div>`).join(''):'<p class="sub side-empty">还没有歌单，点 + 新建一个吧。</p>'}
      <div class="side-tip"><span class="side-tip-ico">${ico('i-waveform')}</span><div><b>续播同步</b><small>切歌、离开再回来，都能从上次的位置继续听。</small></div></div>`;
  }
  function recentRailHtml(){
    const items=(MU.recent||[]).map(p=>C.get(p.photo_id)).filter(it=>it&&isAudio(it));
    if(!items.length) return '';
    const ids=items.map(x=>x.id);
    return `<section class="music-recent"><div class="section-head"><div><h3>继续听</h3><p class="sub">按上次播放位置继续，不打断思路。</p></div></div><div class="music-recent-rail">${items.slice(0,6).map((it,i)=>{ const p=PROG.get(it.id); const pctv=p?pct(p.position_seconds,p.duration_seconds):0; return `<button class="recent-card" onclick="muxPlayFromList(${js(it.id)},${js(ids)})"><span class="recent-cover">${ico('i-headphones')}</span><span class="recent-meta"><b>${esc(titleOf(it))}</b><small>${esc(it.artist||'未知艺人')}</small><span class="mini-bar"><i style="width:${pctv}%"></i></span></span><span class="recent-play">${ico('i-play')}</span></button>`; }).join('')}</div></section>`;
  }
  function renderMusicMain(){
    const root=document.getElementById('mux-content'); if(!root) return;
    if(MU.view==='playlist' && MU.playlistId){ renderPlaylistView(); return; }
    root.innerHTML=`<section class="music-hero2"><div class="music-hero-copy"><h2>把喜欢的歌，留在自己的空间里。</h2><p class="sub">本地音乐库与歌单，续播进度保存在 NAS 上，不依赖任何云歌单。</p></div><div class="music-hero-side"><div class="music-hero-stats"><div><b>${MU.total||MU.tracks.length}</b><span>首曲目</span></div><div><b>${MU.playlists.length}</b><span>个歌单</span></div><div><b>${MU.recent.length}</b><span>首继续听</span></div></div><div class="music-hero-actions"><button class="btn${MU.tracks.length?' primary':''}" onclick="muxPlayAll()" ${MU.tracks.length?'':'disabled'}>${ico('i-play')} 播放全部</button><button class="btn" onclick="muxShuffleAll()">${ico('i-shuffle')} 随机播放</button></div></div></section>
      <div id="mux-recent">${recentRailHtml()}</div>
      <div class="card music-toolbar" id="mux-toolbar">
        <div class="phx-search"><span>${ico('i-search')}</span><input id="mux-q" placeholder="搜索歌名、艺人或专辑…" value="${esc(MU.q)}"></div>
        <div class="chip-row" id="mux-chips"><button class="chip-btn ${MU.filter==='all'?'active':''}" data-f="all" onclick="muxSetFilter('all')">全部</button><button class="chip-btn ${MU.filter==='favorite'?'active':''}" data-f="favorite" onclick="muxSetFilter('favorite')">收藏</button></div>
        <select id="mux-artist" aria-label="按艺人筛选"></select>
        <span class="sub" id="mux-count"></span>
      </div>
      <div id="mux-track-area"><div class="empty">加载音乐中…</div></div>`;
    const qi=document.getElementById('mux-q');
    if(qi) qi.addEventListener('input',debounce(()=>{ MU.q=qi.value.trim(); muxFetchTracksOnly(); },300));
    muxFillArtistSelect();
    muxUpdateTracksUI();
  }
  function muxFillArtistSelect(){
    const sel=document.getElementById('mux-artist'); if(!sel) return;
    const artists=[...new Set((MU.tracks||[]).map(t=>t.artist).filter(Boolean))].sort((a,b)=>String(a).localeCompare(String(b),'zh'));
    if(MU.artist && !artists.includes(MU.artist)) MU.artist='';
    sel.innerHTML=`<option value="">全部艺人</option>${artists.map(a=>`<option value="${esc(a)}" ${MU.artist===a?'selected':''}>${esc(a)}</option>`).join('')}`;
    sel.value=MU.artist||'';
    sel.onchange=()=>{ MU.artist=sel.value; muxUpdateTracksUI(); };
  }
  function muxUpdateTracksUI(){
    const area=document.getElementById('mux-track-area'); if(!area) return;
    const list=visibleTracks(); MU.visible=list.map(x=>x.id);
    const cnt=document.getElementById('mux-count'); if(cnt) cnt.textContent=`${list.length} 首${MU.q?` · 搜索“${MU.q}”`:''}${MU.artist?' · '+MU.artist:''}`;
    if(!MU.tracks.length){
      area.innerHTML = MU.q ? `<div class="empty-state"><span class="empty-ico">${ico('i-search')}</span><b>没有匹配的音乐</b><p class="sub">换个关键词，或清除搜索。</p><button class="btn" onclick="muxClearSearch()">清除搜索</button></div>` : `<div class="empty-state"><span class="empty-ico">${ico('i-music')}</span><b>音乐库还是空的</b><p class="sub">在音乐应用自己的媒体库中添加包含音频的目录并扫描，曲目会自动出现在这里。</p><button class="btn primary" onclick="showAppLibraries()">添加媒体库</button></div>`;
      return;
    }
    if(!list.length){ area.innerHTML=`<div class="empty-state"><span class="empty-ico">${ico('i-music')}</span><b>没有符合条件的曲目</b><p class="sub">试试切换收藏筛选或选择全部艺人。</p><button class="btn" onclick="muxSetFilter('all');muxSetArtist('')">重置筛选</button></div>`; return; }
    area.innerHTML=renderTrackList(list);
    muxSyncRows();
  }
  function renderTrackList(list, opts={}){
    return `<div class="track-list">${list.map((t,i)=>`<div class="track-row ${MU.current===t.id?'active':''}" data-id="${esc(t.id)}" data-num="${String(i+1).padStart(2,'0')}">
      <button class="track-main" onclick="${opts.playlist?`muxPlayFromList(${js(t.id)},${js(list.map(x=>x.id))})`:`muxPlayFromList(${js(t.id)},${js(list.map(x=>x.id))})`}">
        <span class="track-index">${String(i+1).padStart(2,'0')}</span>
        <span class="track-cover">${ico('i-music')}</span>
        <span class="track-text"><b>${esc(titleOf(t))}</b><small>${esc(t.artist||'未知艺人')}${t.album?' · '+esc(t.album):''}</small></span>
      </button>
      <span class="track-dur">${t.duration_seconds?fmt(t.duration_seconds):'—'}</span>
      <button class="md-icon track-act fav-btn ${t.favorite?'is-fav':''}" title="${t.favorite?'取消收藏':'收藏'}" onclick="event.stopPropagation();lmediaFavorite(${js(t.id)})">${ico('i-star')}</button>
      ${opts.playlist?`<button class="md-icon track-act" title="从歌单移除" onclick="event.stopPropagation();muxRemovePlaylistTrack(${js(t.id)})">${ico('i-x-circle')}</button>`:`<button class="md-icon track-act" title="加入歌单" onclick="event.stopPropagation();muxAddToPlaylist(${js(t.id)})">${ico('i-plus')}</button>`}
      <button class="md-icon track-act track-play" title="播放" onclick="event.stopPropagation();muxPlayFromList(${js(t.id)},${js(list.map(x=>x.id))})">${ico('i-play')}</button>
    </div>`).join('')}</div>`;
  }
  function muxSyncRows(){
    document.querySelectorAll('.track-row').forEach(row=>{
      const active=row.dataset.id===MU.current;
      row.classList.toggle('active',active);
      const idxEl=row.querySelector('.track-index');
      if(idxEl){ idxEl.innerHTML=active ? (MU.playing?'<span class="eq"><i></i><i></i><i></i></span>':'<span class="eq-paused">Ⅱ</span>') : esc(row.dataset.num||''); }
    });
    syncDock();
  }
  function muxSyncRowsFilter(){ /* 仅确保搜索后筛选有效 */ }
  window.muxSetFilter = f => { MU.filter=f; document.querySelectorAll('#mux-chips .chip-btn').forEach(b=>b.classList.toggle('active',b.dataset.f===f)); muxUpdateTracksUI(); };
  window.muxSetArtist = a => { MU.artist=a||''; const sel=document.getElementById('mux-artist'); if(sel) sel.value=MU.artist; muxUpdateTracksUI(); };
  window.muxClearSearch = () => { MU.q=''; const qi=document.getElementById('mux-q'); if(qi) qi.value=''; muxFetchTracksOnly(); };
  window.muxViewLibrary = () => { MU.view='library'; MU.playlistId=null; MU.playlist=null; renderMusicSide(); renderMusicMain(); };

  /* 歌单 */
  window.muxOpenPlaylist = async id => {
    MU.view='playlist'; MU.playlistId=id; MU.playlist=(MU.playlists||[]).find(p=>p.id===id)||{id,name:'歌单'};
    renderMusicSide();
    await muxFetchPlaylist(id,true);
  };
  async function muxFetchPlaylist(id, renderNow=true){
    const root=document.getElementById('mux-content'); if(root && renderNow) root.innerHTML='<div class="empty">加载歌单曲目…</div>';
    try{
      const r=await api(`/media/playlists/${encodeURIComponent(id)}`);
      MU.playlistItems=cache(r.items||[]);
      if(renderNow) renderPlaylistView();
    }catch(e){ if(root) root.innerHTML=`<div class="card empty-state"><b>歌单加载失败</b><p class="sub">${esc(e.message)}</p><button class="btn" onclick="muxViewLibrary()">返回全部音乐</button></div>`; }
  }
  function renderPlaylistView(){
    const root=document.getElementById('mux-content'); if(!root) return;
    const p=MU.playlist||{id:MU.playlistId,name:'歌单'}; const items=MU.playlistItems||[];
    root.innerHTML=`<div class="card playlist-detail-head"><button class="btn sm" onclick="muxViewLibrary()">${ico('i-chevron-left')} 全部音乐</button><div class="playlist-title"><h2>${esc(p.name)}</h2><span class="sub">${p.is_public?'公开歌单':'私有歌单'} · ${items.length} 首曲目 · 只保存媒体引用，不复制文件</span></div><div class="row-actions">${items.length?`<button class="btn sm primary" onclick="muxPlayPlaylist()">${ico('i-play')} 播放歌单</button>`:''}<button class="btn sm" onclick="muxAddTracksToPlaylist()">${ico('i-plus')} 添加曲目</button>${p.mine?`<button class="btn sm danger" onclick="muxDeletePlaylist(${js(p.id)},${js(p.name)})">删除歌单</button>`:''}</div></div>
      <div id="mux-playlist-tracks">${items.length?renderTrackList(items,{playlist:true}):`<div class="empty-state"><span class="empty-ico">${ico('i-list')}</span><b>这本歌单还没有曲目</b><p class="sub">从音乐库挑选曲目加入，按你喜欢的顺序播放。</p><button class="btn primary" onclick="muxAddTracksToPlaylist()">添加曲目</button></div>`}</div>`;
    muxSyncRows();
  }
  window.muxPlayPlaylist = () => { const ids=(MU.playlistItems||[]).map(x=>x.id); if(!ids.length) return toast('歌单为空','info'); muxSetQueue(ids,0,{autoplay:true}); };
  window.muxShowCreatePlaylist = () => { modal('新建歌单', `<label>歌单名称</label><input id="mux-pl-name" maxlength="64" placeholder="例如：深夜写代码"><label class="check-line"><input type="checkbox" id="mux-pl-public"> 公开给音乐库里的其他用户</label><p class="sub">歌单只保存曲目引用，不会移动或复制音乐文件。</p><div class="form-actions"><button class="btn primary" onclick="muxCreatePlaylist()">创建歌单</button></div>`); setTimeout(()=>document.getElementById('mux-pl-name')?.focus(),30); };
  window.muxCreatePlaylist = async () => {
    const name=field('mux-pl-name'); const is_public=!!document.getElementById('mux-pl-public')?.checked;
    if(!name) return toast('请输入歌单名称','err');
    try{ const r=await api('/media/playlists',{method:'POST',body:{name,is_public}}); closeModal(); toast('歌单已创建','ok'); const pr=await api('/media/playlists'); MU.playlists=pr.items||[]; MU.view='playlist'; MU.playlistId=r.id; MU.playlist=(MU.playlists.find(p=>p.id===r.id)||{id:r.id,name,is_public,mine:true}); renderMusicSide(); MU.playlistItems=[]; renderPlaylistView(); }catch(e){ showErr(e); }
  };
  window.muxDeletePlaylist = async (id,name) => {
    if(!await uiConfirm(`删除歌单「${name}」？音乐原文件不会删除。`)) return;
    try{ await api('/media/playlists/'+encodeURIComponent(id),{method:'DELETE'}); toast('歌单已删除','ok'); const pr=await api('/media/playlists'); MU.playlists=pr.items||[]; MU.view='library'; MU.playlistId=null; MU.playlist=null; renderMusicSide(); renderMusicMain(); }catch(e){ showErr(e); }
  };
  window.muxAddToPlaylist = async trackId => {
    try{
      const pr=await api('/media/playlists'); MU.playlists=pr.items||[]; const mine=MU.playlists.filter(p=>p.mine);
      if(!mine.length){ toast('还没有自己的歌单，先新建一个','info'); window.muxShowCreatePlaylist(); return; }
      modal('加入歌单 · '+titleOf(get(trackId)), `<div class="pick-album-list">${mine.map(p=>`<button class="pick-album" onclick="muxAddToPlaylistPick(${js(trackId)},${js(p.id)},${js(p.name)})"><span><b>${esc(p.name)}</b><small>${p.track_count||0} 首 · ${p.is_public?'公开':'私有'}</small></span>${ico('i-plus')}</button>`).join('')}</div><p class="sub">歌单只保存引用，不会复制文件。</p>`);
    }catch(e){ showErr(e); }
  };
  window.muxAddToPlaylistPick = async (trackId, playlistId, name) => {
    try{ await api(`/media/playlists/${encodeURIComponent(playlistId)}/items`,{method:'POST',body:{photo_id:trackId}}); closeModal(); toast(`已加入「${name}」`,'ok'); const pr=await api('/media/playlists'); MU.playlists=pr.items||[]; renderMusicSide(); if(MU.view==='playlist'&&MU.playlistId===playlistId){ await muxFetchPlaylist(playlistId,false); renderPlaylistView(); } }catch(e){ showErr(e); }
  };
  window.muxAddTracksToPlaylist = () => {
    if(!MU.playlistId) return;
    const existing=new Set((MU.playlistItems||[]).map(x=>x.id));
    const list=MU.tracks.filter(t=>isAudio(t));
    if(!list.length){ toast('音乐库里还没有曲目','info'); return; }
    modal('添加曲目到歌单', `<p class="sub">从音乐库选择曲目加入当前歌单。</p><div class="pick-track-list">${list.map(t=>`<div class="pick-track"><span class="pick-track-meta"><b>${esc(titleOf(t))}</b><small>${esc(t.artist||'未知艺人')}${t.album?' · '+esc(t.album):''}</small></span><button class="btn sm ${existing.has(t.id)?'':''}" ${existing.has(t.id)?'disabled':''} onclick="muxAddTrackDirect(${js(t.id)},${js(MU.playlistId)},this)">${existing.has(t.id)?'已加入':'加入'}</button></div>`).join('')}</div>`);
  };
  window.muxAddTrackDirect = async (trackId, playlistId, btn) => {
    try{ if(btn){ btn.disabled=true; btn.textContent='添加中…'; } await api(`/media/playlists/${encodeURIComponent(playlistId)}/items`,{method:'POST',body:{photo_id:trackId}}); if(btn) btn.textContent='已加入'; const it=C.get(trackId); if(MU.playlistId===playlistId && it && !(MU.playlistItems||[]).some(x=>x.id===trackId)){ MU.playlistItems.push(it); renderPlaylistView(); } const pr=await api('/media/playlists'); MU.playlists=pr.items||[]; renderMusicSide(); }catch(e){ if(btn){ btn.disabled=false; btn.textContent='加入'; } showErr(e); }
  };
  window.muxRemovePlaylistTrack = async photoId => {
    if(!MU.playlistId) return;
    try{ await api(`/media/playlists/${encodeURIComponent(MU.playlistId)}/items/${encodeURIComponent(photoId)}`,{method:'DELETE'}); MU.playlistItems=(MU.playlistItems||[]).filter(x=>x.id!==photoId); renderPlaylistView(); const pr=await api('/media/playlists'); MU.playlists=pr.items||[]; renderMusicSide(); toast('已从歌单移除','ok'); }catch(e){ showErr(e); }
  };

  /* 播放队列与控制 */
  function shuffleIds(ids){ const a=ids.slice(); for(let i=a.length-1;i>0;i--){ const j=Math.floor(Math.random()*(i+1)); [a[i],a[j]]=[a[j],a[i]]; } return a; }
  function muxSetQueue(ids, idx=0, opts={}){
    if(!audio) mountDock();
    const q=(ids||[]).filter(id=>C.has(id)&&isAudio(C.get(id)));
    if(!q.length){ toast('没有可播放的曲目','info'); return; }
    MU.queue=q; MU.idx=clamp(Number(idx)||0,0,q.length-1); MU.userPickedQueue=true; persist();
    muxSetCurrent(q[MU.idx],{autoplay:opts.autoplay!==false});
  }
  function muxSetCurrent(id, opts={}){
    const it=C.get(id); if(!it || !audio){ toast('曲目尚未加载','err'); return; }
    MU.current=id;
    audio.src=streamOf(id);
    MU.pendingSeek=opts.resume===false?0:resumeOf(id);
    audio.load();
    if(opts.autoplay!==false){ audio.play().catch(err=>{ if(err && err.name!=='AbortError' && err.name!=='NotAllowedError') toast('播放失败：'+err.message,'err'); }); }
    syncDock(); muxSyncRows(); persist();
    const dock=document.getElementById('music-dock'); if(dock && dock.scrollIntoView && window.innerWidth<760){ /* 不强制滚动，避免打断浏览 */ }
  }
  window.muxPlayFromList = (id, ids) => { const list=(ids&&ids.length?ids:visibleTracks().map(x=>x.id)); const i=Math.max(0,list.indexOf(id)); muxSetQueue(list,i,{autoplay:true}); };
  window.muxPlayAll = () => { const ids=visibleTracks().map(x=>x.id); if(!ids.length){ if((MU.playlistItems||[]).length) return window.muxPlayPlaylist(); return toast('没有可播放的曲目','info'); } if(MU.shuffle){ const sh=shuffleIds(ids); MU.shuffle=false; muxSetQueue(sh,0,{autoplay:true}); MU.shuffle=true; syncDock(); } else muxSetQueue(ids,0,{autoplay:true}); };
  window.muxShuffleAll = () => { const ids=(MU.view==='playlist'? MU.playlistItems.map(x=>x.id) : visibleTracks().map(x=>x.id)); if(!ids.length) return toast('没有可播放的曲目','info'); MU.shuffle=true; syncDock(); muxSetQueue(shuffleIds(ids),0,{autoplay:true}); };
  window.muxToggle = () => {
    if(!MU.current || !audio){ const ids=MU.view==='playlist'?MU.playlistItems.map(x=>x.id):visibleTracks().map(x=>x.id); if(ids.length){ MU.shuffle?muxSetQueue(shuffleIds(ids),0,{autoplay:true}):muxSetQueue(ids,0,{autoplay:true}); } else toast('音乐库还是空的','info'); return; }
    if(audio.paused) audio.play().catch(e=>toast('播放失败：'+e.message,'err')); else audio.pause();
  };
  window.muxPrev = () => {
    if(!audio) return;
    if(audio.currentTime>3){ audio.currentTime=0; return; }
    if(!MU.queue.length) return;
    MU.idx=(MU.idx-1+MU.queue.length)%MU.queue.length; muxSetCurrent(MU.queue[MU.idx],{autoplay:true});
  };
  window.muxNext = auto => {
    if(!audio || !MU.queue.length) return;
    if(auto && MU.repeat==='one'){ audio.currentTime=0; audio.play().catch(()=>{}); return; }
    if(MU.shuffle && MU.queue.length>1){ let n=MU.idx; while(n===MU.idx) n=Math.floor(Math.random()*MU.queue.length); MU.idx=n; muxSetCurrent(MU.queue[MU.idx],{autoplay:true}); return; }
    if(MU.idx < MU.queue.length-1){ MU.idx++; muxSetCurrent(MU.queue[MU.idx],{autoplay:true}); return; }
    if(MU.repeat==='all'){ MU.idx=0; muxSetCurrent(MU.queue[0],{autoplay:true}); return; }
    if(auto){ MU.playing=false; audio.pause(); audio.currentTime=0; syncDock(); muxSyncRows(); toast('队列播放完毕','info'); }
    else { MU.idx=0; muxSetCurrent(MU.queue[0],{autoplay:true}); }
  };
  function muxOnEnded(){ MU.idx=MU.idx; window.muxNext(true); }
  window.muxToggleShuffle = () => { MU.shuffle=!MU.shuffle; syncDock(); persist(); toast(MU.shuffle?'随机播放已开启':'随机播放已关闭','info'); };
  window.muxToggleRepeat = () => { MU.repeat = MU.repeat==='off'?'all':MU.repeat==='all'?'one':'off'; syncDock(); persist(); toast(MU.repeat==='off'?'循环播放已关闭':MU.repeat==='all'?'列表循环':'单曲循环','info'); };
  window.muxToggleMute = () => { if(!audio) return; audio.muted=!audio.muted; syncDock(); };
  window.muxFavCurrent = async () => { if(!MU.current) return; await window.lmediaFavorite(MU.current); syncDock(); muxSyncRows(); muxUpdateTracksUI(); };
  function muxSyncFavoriteButtons(){ document.querySelectorAll('.track-row').forEach(row=>{ const it=C.get(row.dataset.id); const btn=row.querySelector('.fav-btn'); if(it&&btn){ btn.classList.toggle('is-fav',!!it.favorite); btn.title=it.favorite?'取消收藏':'收藏'; } }); }
  window.muxRefreshFavorite = id => { if(CURRENT!=='music') return; syncDock(); muxSyncFavoriteButtons(); if(MU.filter==='favorite' && MU.loaded) muxUpdateTracksUI(); };
  window.muxOpenQueue = () => {
    const q=MU.queue.length?MU.queue:(MU.view==='playlist'?MU.playlistItems.map(x=>x.id):visibleTracks().map(x=>x.id));
    if(!q.length) return toast('播放队列为空','info');
    modal('播放队列', `<div class="pick-track-list">${q.map((id,i)=>{ const t=get(id); return `<button class="pick-track ${MU.current===id?'active':''}" onclick="muxJumpQueue(${i})"><span class="pick-track-meta"><b>${i+1}. ${esc(titleOf(t))}</b><small>${esc(t.artist||'未知艺人')}${t.album?' · '+esc(t.album):''}</small></span>${MU.current===id?tag('正在播放','ok'):tag(t.duration_seconds?fmt(t.duration_seconds):'--','info')}</button>`; }).join('')}</div>`);
  };
  window.muxJumpQueue = i => { if(!MU.queue[i]) return; MU.idx=i; muxSetCurrent(MU.queue[i],{autoplay:true}); closeModal(); };

  function restoreSaved(){
    if(MU.restored) return; MU.restored=true;
    const s=MU.saved; if(!s) return;
    MU.shuffle=!!s.shuffle; MU.repeat=['off','all','one'].includes(s.repeat)?s.repeat:'off';
    if(typeof s.volume==='number') setAudioVolume(s.volume);
    const q=(s.queue||[]).filter(id=>C.has(id)&&isAudio(C.get(id)));
    if(!q.length){ if(s.currentId && C.has(s.currentId)){ MU.queue=[s.currentId]; MU.idx=0; MU.current=s.currentId; } else { syncDock(); return; } }
    else { MU.queue=q; MU.idx=clamp(Number(s.idx)||0,0,q.length-1); MU.current=q[MU.idx]; }
    if(audio && MU.current){ audio.src=streamOf(MU.current); MU.pendingSeek=Number(s.position)||resumeOf(MU.current)||0; audio.load(); }
    syncDock(); muxSyncRows();
  }
  window.muxRestoreState = restoreSaved;
  /* 暴露给音乐页内联事件 */
  if(!window.lmediaFavorite) window.lmediaFavorite = L.favorite;
  window.closeViewer = L.closeViewer;
  window.LMusic = { MU, get audio(){ return audio; }, muxSetQueue, muxSetCurrent, syncDock, muxUpdateTracksUI, muxFetchPlaylist };
})();