/* LINAS 影视 / 相册：独立放映厅与沉浸式照片体验。所有数据均来自现有真实媒体接口。 */
(function(){
  const C = new Map();
  const PROG = new Map();
  const ico = (n, cls='nav-ico') => `<svg class="${cls}" aria-hidden="true"><use href="/icons.svg#${n}"></use></svg>`;
  const streamOf = id => `/api/v1/media/photos/${encodeURIComponent(id)}/stream`;
  const transcodeOf = id => `/api/v1/media/photos/${encodeURIComponent(id)}/transcode`;
  const fmt = s => window.fmtDuration ? window.fmtDuration(s) : '';
  const fmtSize = b => (typeof fmtBytes==='function' ? fmtBytes(Number(b)||0) : '');
  const clamp = (v,a,b)=>Math.max(a,Math.min(b,v));
  const arr = v => { if(Array.isArray(v)) return v; if(typeof v==='string'){ try{ const x=JSON.parse(v); return Array.isArray(x)?x:[]; }catch(_){ return []; } } return []; };
  const dateObj = it => { const raw=it.taken_at||it.created_at||it.updated_at; if(!raw) return null; const d=new Date(raw); return isNaN(d.getTime())||d.getFullYear()<2000?null:d; };
  const dateShort = it => { const d=dateObj(it); return d ? d.toLocaleDateString('zh-CN',{year:'numeric',month:'2-digit',day:'2-digit'}) : '—'; };
  const dateLong = it => { const d=dateObj(it); return d ? d.toLocaleString('zh-CN',{year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit'}) : '—'; };
  const monthKey = it => { const d=dateObj(it); return d ? `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}` : 'unknown'; };
  const monthLabel = key => { if(key==='unknown') return '未知日期'; const [y,m]=key.split('-'); return `${y} 年 ${Number(m)} 月`; };
  const kindText = it => ({photo:'照片',video:'视频',audio:'音乐',episode:'剧集'}[it.media_type]||'媒体');
  const resText = it => it.width&&it.height ? `${it.width}×${it.height}` : '';
  const titleOf = it => (it.title||'').trim() || (it.filename||'').trim() || '未命名媒体';
  const pct = (pos,dur) => dur>0 ? clamp(Math.round(pos/dur*100),0,100) : 0;
  const debounce = (fn,ms=280)=>{ let t; return (...a)=>{ clearTimeout(t); t=setTimeout(()=>fn(...a),ms); }; };
  const cache = items => { for(const it of items||[]){ if(!it||!it.id) continue; const old=C.get(it.id)||{}; C.set(it.id,Object.assign({},old,it)); } return (items||[]).map(it=>C.get(it.id)); };
  const remCache = ids => { for(const id of ids||[]) C.delete(id); };
  const get = id => C.get(id)||{id};
  const setProg = items => { for(const p of items||[]){ if(!p||!p.photo_id) continue; PROG.set(p.photo_id,{position_seconds:Number(p.position_seconds)||0,duration_seconds:Number(p.duration_seconds)||0,played:!!p.played,updated_at:p.updated_at||''}); const old=C.get(p.photo_id)||{id:p.photo_id}; C.set(p.photo_id,Object.assign({},old,{id:p.photo_id,media_type:p.media_type||old.media_type,filename:p.filename||old.filename,title:p.title||old.title,mime:p.mime||old.mime,duration_seconds:p.duration_seconds||old.duration_seconds})); } };
  const progOf = id => PROG.get(id)||null;
  const resumeOf = id => { const p=PROG.get(id); return p && !p.played && p.position_seconds>3 ? p.position_seconds : 0; };
  const openApp = k => { if(typeof window.openSiblingApp==='function') window.openSiblingApp(k); else go(k); };

  async function lmediaFavorite(id, silent=false){
    const it=get(id);
    try{
      const r=await api(`/media/photos/${encodeURIComponent(id)}/favorite`,{method:'POST',body:{favorite:!it.favorite}});
      it.favorite=!!r.favorite;
      if(!silent) toast(it.favorite?'已收藏':'已取消收藏','ok');
      if(window.viewerIsOpen && window.viewerIsOpen()) renderViewer();
      if(typeof window.phxRefreshLight==='function') window.phxRefreshLight();
      if(typeof window.muxRefreshFavorite==='function') window.muxRefreshFavorite(id);
      return it.favorite;
    }catch(e){ showErr(e); return null; }
  }

  /* ---------- 沉浸式媒体查看器：照片灯箱 + 视频影院 ---------- */
  const V = {ids:[], idx:0, opts:{}, timer:null, key:null, info:true, speed:1, lastSave:0, saving:false, hls:null, hlsBase:0, useHls:false, hlsReady:false, mediaInfo:null, duration:0, quality:'auto', audioTrack:null, playlist:null, remoteSyncAt:0, subtitles:null, subRef:'', subCues:[], subDelay:0, subSize:22, subBottom:8, subOutline:true, burnSub:null, bitrate:0, reconnect:0, subTick:null};
  const deviceId = () => { try{ let d=localStorage.getItem('linas-device-id'); if(!d){ d='dev-'+Math.random().toString(36).slice(2,10)+Date.now().toString(36); localStorage.setItem('linas-device-id',d); } return d; }catch(_){ return 'web'; } };
  window.viewerIsOpen = () => !!document.getElementById('linas-viewer');
  function destroyHls(){
    if(V.hls){ try{ V.hls.destroy(); }catch(_){} V.hls=null; }
    V.useHls=false; V.hlsReady=false; V.bitrate=0;
    const bar=document.getElementById('viewer-hls-bar'); if(bar) bar.classList.add('hidden');
  }
  function closeViewer(){
    if(V.timer){ clearInterval(V.timer); V.timer=null; }
    if(V.key){ document.removeEventListener('keydown',V.key); V.key=null; }
    saveViewerProgress(true);
    stopSubTick(); destroyHls();
    const el=document.getElementById('linas-viewer'); if(el) el.remove();
    V.ids=[]; V.opts={}; V.mediaInfo=null; V.duration=0;
    document.body.classList.remove('viewer-open');
  }
  window.closeViewer = closeViewer;
  function viewerIsVideo(){ const it=get(V.ids[V.idx]); return it && it.media_type==='video'; }
  function playbackPos(v){
    if(!v) return 0;
    const local=Number(v.currentTime)||0;
    return V.useHls ? (Number(V.hlsBase)||0)+local : local;
  }
  function playbackDuration(it, v){
    const p=it?progOf(it.id):null;
    return Number(V.duration) || (V.useHls?0:Number(v?.duration)) || Number(p?.duration_seconds) || Number(it?.duration_seconds) || 0;
  }
  function saveViewerProgress(force=false){
    const v=document.getElementById('viewer-video'); if(!v) return;
    const id=V.ids[V.idx]; if(!id) return;
    if(V.useHls && !V.hlsReady) return;
    const dur=playbackDuration(get(id), v);
    if(!(dur>0) || !isFinite(dur)) return;
    const pos=playbackPos(v);
    const now=Date.now(); if(!force && now-V.lastSave<7000) return;
    V.lastSave=now;
    const played=pos/dur>0.95;
    PROG.set(id,{position_seconds:pos,duration_seconds:dur,played,updated_at:new Date().toISOString()});
    if(pos<1 && !force) return;
    api(`/media/photos/${encodeURIComponent(id)}/progress`,{method:'PUT',headers:{'X-Linas-Device':deviceId()},body:{position_seconds:pos,duration_seconds:dur}}).catch(()=>{});
  }
  function viewerProgressBar(){
    const v=document.getElementById('viewer-video'); if(!v) return;
    const it=get(V.ids[V.idx]); const id=it?.id;
    const cur=playbackPos(v), dur=playbackDuration(it,v);
    const bar=document.getElementById('viewer-prog'); if(bar) bar.style.width=pct(cur,dur)+'%';
    const lab=document.getElementById('viewer-time'); if(lab) lab.textContent=dur>0 ? `${fmt(cur)} / ${fmt(dur)}` : '';
    const bar2=document.getElementById('viewer-hls-time'); if(bar2) bar2.textContent=dur>0 ? `${fmt(cur)} / ${fmt(dur)}` : '';
    const range=document.getElementById('hls-seek'); if(range && document.activeElement!==range && dur>0) range.value=String(Math.round(clamp(cur/dur,0,1)*1000));
  }
  function codecOf(info){
    const c=info.video_codec||'';
    if(c==='h264') return 'avc1.42E01E';
    if(c==='hevc') return info.dolby_vision ? 'dvh1.05.06' : 'hvc1.1.6.L93.B0';
    if(c==='vp9') return 'vp09.00.10.08';
    if(c==='av1') return 'av01.0.08M.08';
    if(c==='vp8') return 'vp8';
    return '';
  }
  function canDirectPlay(info, v){
    if(!info) return true;
    const mime=String(info.mime||'').toLowerCase();
    if(mime.startsWith('image/') || mime.startsWith('audio/')) return true;
    if(info.bluray) return false;
    const codec=codecOf(info);
    const audioSafe=!['truehd','dts','hdc','dca','flac','opus'].includes(String(info.audio_codec||''));
    if(info.direct_play && audioSafe){
      if(['video/mp4','video/webm'].includes(mime)) {
        if(!codec) return true;
        if(mime==='video/mp4' && info.video_codec==='hevc' && info.dolby_vision) return !!(v.canPlayType('video/mp4; codecs="dvh1.05.06"') || v.canPlayType('video/mp4; codecs="dvh1.05.06.09"'));
        return !!v.canPlayType(`${mime}; codecs="${codec}"`);
      }
      return true;
    }
    // Safari/Edge 原生支持 HEVC/Dolby Vision MP4：保留原画质直达，避免不必要的 HDR 转码。
    if(String(info.container||'').includes('mp4') && info.video_codec==='hevc' && audioSafe && !info.bluray){
      const dv=info.dolby_vision ? 'dvh1.05.06' : 'hvc1.1.6.L93.B0';
      if(v.canPlayType(`video/mp4; codecs="${dv}"`) || v.canPlayType('video/mp4; codecs="hvc1.1.6.L93.B0"')) return true;
    }
    return false;
  }
  function mediaBadges(info){
    const chips=[];
    if(!info) return chips;
    if(info.bluray) chips.push('蓝光原盘');
    if(info.dolby_vision) chips.push('杜比视界'+(info.dv_profile&&info.dv_profile!=='unknown'?' P'+info.dv_profile:''));
    else if(info.dynamic_range==='hdr10') chips.push('HDR10');
    else if(info.dynamic_range==='hlg') chips.push('HLG');
    if(info.dolby_atmos) chips.push('杜比全景声');
    else if(info.dolby_audio) chips.push('杜比多声道');
    if(info.video_codec) chips.push(String(info.video_codec).toUpperCase());
    return chips;
  }
  function ensureProgressStream(){
    if(_progStream || !window.EventSource) return;
    try{
      _progStream=new EventSource('/api/v1/media/progress/stream');
      _progStream.addEventListener('progress', ev=>{
        let d; try{ d=JSON.parse(ev.data); }catch(_){ return; }
        if(!d || d.type!=='progress' || !d.photo_id) return;
        if(d.device_id && d.device_id===deviceId()) return;
        const p={position_seconds:Number(d.position_seconds)||0,duration_seconds:Number(d.duration_seconds)||0,played:!!d.played,updated_at:d.updated_at||new Date().toISOString()};
        PROG.set(d.photo_id,p);
        const it=C.get(d.photo_id);
        if(it && window.viewerIsOpen() && V.ids[V.idx]===d.photo_id && !p.played){
          const v=document.getElementById('viewer-video');
          if(v && V.hlsReady!==false && Math.abs(playbackPos(v)-p.position_seconds)>4 && Date.now()-V.lastSave>2500){
            V.remoteSyncAt=Date.now();
            seekTo(p.position_seconds,{remote:true});
            toast('已同步其他设备的播放进度','info');
          }
        }
      });
      _progStream.onerror=()=>{ try{ _progStream.close(); }catch(_){} _progStream=null; setTimeout(ensureProgressStream,5000); };
    }catch(_){ _progStream=null; }
  }
  let _progStream=null;
  function setVideoStatus(text, hidden=false){
    const status=document.getElementById('viewer-video-status'); if(!status) return;
    status.textContent=text||'';
    status.classList.toggle('hidden',!!hidden);
  }
  function parseVttCues(text){
    const cues=[]; const blocks=String(text||'').replace(/\r/g,'').split(/\n\n+/);
    const ts = v => { const m=String(v).trim().match(/(?:(\d+):)?(\d{1,2}):(\d{2})[.,](\d{1,3})/); if(!m) return NaN; return (Number(m[1]||0)*3600)+(Number(m[2])*60)+Number(m[3])+Number((m[4]+'00').slice(0,3))/1000; };
    for(const b of blocks){
      const lines=b.split('\n').filter(x=>x.trim()!==''); if(!lines.length) continue;
      const idx=lines.findIndex(l=>l.includes('-->')); if(idx<0) continue;
      const [a,bb]=lines[idx].split('-->'); const st=ts(a), en=ts(bb);
      if(!isFinite(st)||!isFinite(en)) continue;
      const raw=lines.slice(idx+1).join('\n').replace(/<[^>]+>/g,'');
      cues.push({start:st,end:en,text:esc(raw).replace(/\n/g,'<br>')});
    }
    cues.sort((a,b)=>a.start-b.start); return cues;
  }
  function subOverlay(){ const wrap=document.querySelector('.viewer-video-wrap'); if(!wrap) return null; let el=wrap.querySelector('.viewer-subtitle'); if(!el){ el=document.createElement('div'); el.className='viewer-subtitle'; el.setAttribute('aria-live','off'); wrap.appendChild(el); } return el; }
  function applySubtitleStyle(){ const el=subOverlay(); if(!el) return; el.style.fontSize=(V.subSize||22)+'px'; el.style.bottom=(V.subBottom||8)+'%'; el.style.textShadow=V.subOutline?'0 1px 3px #000,0 0 2px #000':'none'; }
  function updateSubtitle(){
    const el=subOverlay(); if(!el) return;
    const v=document.getElementById('viewer-video'); if(!v || !V.subCues.length || V.burnSub){ el.innerHTML=''; return; }
    const t=playbackPos(v)-Number(V.subDelay||0);
    const cue=V.subCues.find(c=>t>=c.start && t<=c.end);
    el.innerHTML=cue?cue.text:''; applySubtitleStyle();
  }
  function stopSubTick(){ if(V.subTick){ clearInterval(V.subTick); V.subTick=null; } }
  function startSubTick(){ stopSubTick(); V.subTick=setInterval(updateSubtitle,120); updateSubtitle(); }
  async function loadSubtitle(ref){
    V.subRef=ref||''; V.subCues=[];
    if(!ref){ updateSubtitle(); return; }
    try{
      const id=V.ids[V.idx];
      const res=await fetch(`/api/v1/media/photos/${encodeURIComponent(id)}/subtitles/${encodeURIComponent(ref)}/vtt`,{credentials:'same-origin'});
      if(!res.ok) throw new Error('字幕加载失败');
      V.subCues=parseVttCues(await res.text());
      updateSubtitle();
    }catch(e){ toast(e.message||'字幕加载失败','err'); V.subRef=''; V.subCues=[]; }
  }
  function updateHlsBar(){
    const bar=document.getElementById('viewer-hls-bar'); if(!bar) return;
    bar.classList.toggle('hidden',!V.useHls);
    if(!V.useHls) return;
    const info=V.mediaInfo||{};
    updateSubtitle();
    const qs=document.getElementById('hls-quality');
    if(qs){
      const list=[...new Set([...(info.qualities||[]).map(String),'auto'])];
      qs.innerHTML=list.map(q=>`<option value="${esc(q)}" ${String(V.quality)===q?'selected':''}>${q==='auto'?'自动':'最高 '+q+'P'}</option>`).join('');
    }
    const sub=document.getElementById('hls-sub');
    if(sub){
      const list=V.subtitles||[];
      const groups=[]; for(const x of list) groups.push(x);
      sub.innerHTML=`<option value="">字幕：关闭</option>`+groups.map(x=>`<option value="${esc(x.id)}" ${V.burnSub===x.id||V.subRef===x.id?'selected':''}>${esc((x.label||x.language||'字幕')+(x.bitmap||x.burn?'（烧录）':''))}</option>`).join('');
    }
    const as=document.getElementById('hls-audio');
    const tracks=info.audio_tracks||[];
    if(as){
      as.innerHTML=tracks.length?tracks.map((t,i)=>{
        const label=[t.language||'音轨'+(i+1),String(t.codec||'').toUpperCase(),(t.channels||'?')+'ch',t.atmos?'杜比全景声':'',t.title||''].filter(Boolean).join(' · ');
        const idx=t.index;
        return `<option value="${esc(String(idx))}" ${V.audioTrack===idx?'selected':''}>${esc(label)}</option>`;
      }).join(''):'<option value="">无音轨</option>';
    }
    const ps=document.getElementById('hls-playlist');
    const pls=info.bluray_playlists||[];
    if(ps){
      ps.innerHTML=pls.length?pls.map(p=>`<option value="${esc(String(p.id))}" ${String(V.playlist)===String(p.id)?'selected':''}>播放列表 ${esc(String(p.id))}${p.size_bytes?' · '+fmtSize(p.size_bytes):''}</option>`).join(''):'';
      ps.classList.toggle('hidden',!pls.length);
    }
    const play=document.getElementById('hls-play');
    if(play){ const v=document.getElementById('viewer-video'); play.innerHTML=ico(v&&!v.paused?'i-pause':'i-play'); }
    const vol=document.getElementById('hls-mute'), v=document.getElementById('viewer-video');
    if(vol && v){ vol.innerHTML=ico(v.muted||v.volume===0?'i-volume-x':(v.volume<0.5?'i-volume-1':'i-volume')); }
    const vr=document.getElementById('hls-vol'); if(vr && v) vr.value=v.muted?0:v.volume;
    const rate=document.getElementById('hls-bitrate');
    if(rate){ rate.textContent=V.bitrate>0 ? (V.bitrate>=1000000?(V.bitrate/1000000).toFixed(1)+' Mbps':Math.round(V.bitrate/1000)+' kbps') : ''; rate.classList.toggle('net-weak',!!(V.bitrate>0 && V.bitrate<1500000)); }
    const lower=document.getElementById('hls-lower');
    if(lower){ const canLower=(info.qualities||[]).some(q=>Number(q)<Number(V.quality==='auto'?1080:V.quality)); lower.classList.toggle('hidden',!canLower); }
    const next=document.getElementById('hls-next'); if(next) next.classList.toggle('hidden',!hasNextVideo());
    const subSet=document.getElementById('hls-sub-settings'); if(subSet) subSet.classList.toggle('hidden',!(V.subRef||V.burnSub));
  }
  function hasNextVideo(){
    for(let i=V.idx+1;i<V.ids.length;i++){ if((get(V.ids[i])||{}).media_type==='video') return true; }
    return false;
  }
  async function loadSubtitlesFor(it){
    V.subtitles=[]; V.subRef=''; V.subCues=[]; V.burnSub=null; V.subDelay=0;
    try{
      const r=await api(`/media/photos/${encodeURIComponent(it.id)}/subtitles`);
      const items=[...(r.embedded||[]),...(r.sidecar||[]),...(r.uploaded||[])];
      V.subtitles=items;
      const def=items.find(x=>x.default && !x.bitmap && !x.burn) || null;
      if(def) await loadSubtitle(def.id);
    }catch(_){ V.subtitles=[]; }
    startSubTick();
  }
  async function startHls(it, startPos, opts={}){
    const v=document.getElementById('viewer-video'); if(!v) return;
    const info=V.mediaInfo||{};
    destroyHls();
    V.useHls=true; V.hlsBase=Math.max(0,Number(startPos)||0); V.hlsReady=false;
    v.controls=false; v.pause();
    const params=new URLSearchParams();
    params.set('t',V.hlsBase.toFixed(3));
    if(V.quality && V.quality!=='auto') params.set('q',String(V.quality));
    if(V.audioTrack!==null && V.audioTrack!==undefined) params.set('audio',String(V.audioTrack));
    if(V.playlist!==null && V.playlist!==undefined) params.set('pl',String(V.playlist));
    if(V.burnSub) params.set('sub',String(V.burnSub));
    const url=`/api/v1/media/photos/${encodeURIComponent(it.id)}/hls/playlist.m3u8?${params.toString()}`;
    setVideoStatus(V.hlsBase>1?`正在从 ${fmt(V.hlsBase)} 实时转码播放…`:'正在准备实时转码播放…');
    updateHlsBar();
    const onReady=()=>{
      V.hlsReady=true; V.reconnect=0; setVideoStatus('',true);
      if(opts.autoplay!==false){ v.play().catch(()=>{}); }
      updateHlsBar(); viewerProgressBar(); updateSubtitle();
    };
    if(window.Hls && window.Hls.isSupported()){
      const hls=new window.Hls({maxBufferLength:30, backBufferLength:30, lowLatencyMode:false});
      V.hls=hls;
      hls.on(window.Hls.Events.MANIFEST_PARSED, onReady);
      hls.on(window.Hls.Events.LEVEL_SWITCHED, ()=>{
        const lv=hls.levels && hls.levels[hls.currentLevel]; V.bitrate=Number(lv?.bitrate)||0; updateHlsBar();
      });
      hls.on(window.Hls.Events.ERROR, (_ev,data)=>{
        if(!data || !data.fatal) return;
        if(data.type===window.Hls.ErrorTypes.NETWORK_ERROR){
          const pos=playbackPos(v); V.reconnect=(V.reconnect||0)+1;
          if(V.reconnect<=3){
            const delay=Math.min(8000,1000*Math.pow(2,V.reconnect-1));
            setVideoStatus(`网络中断，${Math.round(delay/1000)} 秒后重连（第 ${V.reconnect}/3 次）…`);
            destroyHls(); setTimeout(()=>{ if(V.ids[V.idx]===it.id) startHls(it,pos,{autoplay:true}); },delay); return;
          }
          setVideoStatus('网络中断，重连失败。已保留本地续播进度，请检查网络后重试或下载原文件');
          return;
        }
        setVideoStatus('实时转码播放失败：'+(data.details||'未知错误'));
        destroyHls();
      });
      hls.loadSource(url); hls.attachMedia(v);
    } else if(v.canPlayType('application/vnd.apple.mpegurl')){
      v.src=url; v.addEventListener('loadedmetadata', onReady, {once:true});
      v.addEventListener('error', ()=>{ setVideoStatus('实时转码播放失败，请下载原文件播放'); destroyHls(); }, {once:true});
    } else {
      setVideoStatus('当前浏览器不支持 HLS 实时播放，请下载原文件或使用 Safari/Chrome/Edge');
    }
  }
  window.seekTo = (seconds, opts={}) => {
    const it=get(V.ids[V.idx]); const v=document.getElementById('viewer-video'); if(!it || !v) return;
    const dur=playbackDuration(it,v); const target=clamp(Number(seconds)||0,0,dur>0?dur:Number(seconds)||0);
    if(V.useHls){ startHls(it,target,{autoplay:true}); }
    else { try{ v.currentTime=target; }catch(_){} }
  };
  window.viewerTogglePlay = () => { const v=document.getElementById('viewer-video'); if(!v) return; if(v.paused) v.play().catch(()=>{}); else v.pause(); updateHlsBar(); };
  window.viewerSeekPreview = val => {
    const it=get(V.ids[V.idx]); const v=document.getElementById('viewer-video'); const dur=playbackDuration(it,v);
    const pos=dur*Number(val)/1000; const lab=document.getElementById('viewer-hls-time'); if(lab && dur>0) lab.textContent=`${fmt(pos)} / ${fmt(dur)}`;
  };
  window.viewerSeekCommit = val => { const it=get(V.ids[V.idx]); const v=document.getElementById('viewer-video'); const dur=playbackDuration(it,v); if(dur>0) seekTo(dur*Number(val)/1000); };
  window.viewerSetQuality = q => { V.quality=q||'auto'; const it=get(V.ids[V.idx]); const v=document.getElementById('viewer-video'); if(V.useHls && v) startHls(it,playbackPos(v),{autoplay:!v.paused}); };
  window.viewerSetAudio = idx => { V.audioTrack=idx===''?null:Number(idx); const it=get(V.ids[V.idx]); const v=document.getElementById('viewer-video'); if(V.useHls && v) startHls(it,playbackPos(v),{autoplay:!v.paused}); };
  window.viewerSetPlaylist = id => { V.playlist=id; const it=get(V.ids[V.idx]); if(V.useHls) startHls(it,0,{autoplay:true}); };
  window.viewerSeekRelative = delta => { const v=document.getElementById('viewer-video'); if(!v) return; seekTo(playbackPos(v)+Number(delta||0)); };
  window.viewerToggleMute = () => { const v=document.getElementById('viewer-video'); if(!v) return; v.muted=!v.muted; updateHlsBar(); };
  window.viewerVolume = val => { const v=document.getElementById('viewer-video'); if(!v) return; v.volume=clamp(Number(val)||0,0,1); if(v.volume>0) v.muted=false; updateHlsBar(); };
  window.viewerLowerQuality = () => {
    const info=V.mediaInfo||{}; const list=(info.qualities||[]).map(Number).sort((a,b)=>b-a);
    const cur=Number(V.quality==='auto'?list[0]:V.quality); const next=list.find(q=>q<cur);
    if(next){ V.quality=String(next); const v=document.getElementById('viewer-video'); const it=get(V.ids[V.idx]); if(V.useHls && v) startHls(it,playbackPos(v),{autoplay:!v.paused}); toast('已切换到 '+next+'P','info'); }
  };
  window.viewerNextVideo = () => {
    for(let i=V.idx+1;i<V.ids.length;i++){ if((get(V.ids[i])||{}).media_type==='video'){ V.idx=i; renderViewer(); return; } }
  };
  window.viewerSetSubtitle = val => {
    const it=get(V.ids[V.idx]); const v=document.getElementById('viewer-video'); if(!it || !v) return;
    const item=(V.subtitles||[]).find(x=>x.id===val);
    const pos=playbackPos(v), wasBurn=!!V.burnSub, playing=!v.paused;
    if(!item){ V.burnSub=null; V.subRef=''; V.subCues=[]; updateSubtitle(); if(V.useHls && wasBurn) startHls(it,pos,{autoplay:playing}); updateHlsBar(); return; }
    if(item.bitmap){ V.burnSub=val; V.subRef=''; V.subCues=[]; updateSubtitle(); if(V.useHls) startHls(it,pos,{autoplay:playing}); updateHlsBar(); return; }
    V.burnSub=null; loadSubtitle(val).then(()=>{ if(V.useHls && wasBurn) startHls(it,pos,{autoplay:playing}); updateHlsBar(); });
  };
  window.viewerSubSetting = (key,val) => {
    if(key==='delay') V.subDelay=clamp(Number(val)||0,-10,10);
    else if(key==='size') V.subSize=clamp(Number(val)||22,14,48);
    else if(key==='bottom') V.subBottom=clamp(Number(val)||8,0,40);
    else if(key==='outline') V.subOutline=!!val;
    applySubtitleStyle(); updateSubtitle();
    const d=document.getElementById('sub-delay-val'); if(d && key==='delay') d.textContent=(V.subDelay>0?'+':'')+Number(V.subDelay).toFixed(1)+' 秒';
  };
  window.viewerSubSettings = () => {
    modal('字幕设置与本地字幕',`<div class="sub-settings-grid">
      <label>字号 <input type="range" min="14" max="48" value="${V.subSize}" oninput="viewerSubSetting('size',this.value)"></label>
      <label>底部偏移 <input type="range" min="0" max="40" value="${V.subBottom}" oninput="viewerSubSetting('bottom',this.value)"></label>
      <label>延迟 <input type="range" min="-10" max="10" step="0.1" value="${V.subDelay}" oninput="viewerSubSetting('delay',this.value)"> <span id="sub-delay-val">${V.subDelay>0?'+':''}${Number(V.subDelay).toFixed(1)} 秒</span></label>
      <label class="st-check-line"><input type="checkbox" ${V.subOutline?'checked':''} onchange="viewerSubSetting('outline',this.checked)"> 字幕描边</label>
    </div><h3 style="margin-top:16px">上传本地字幕</h3><p class="sub">支持 SRT、ASS、SSA、VTT，大小不超过 5 MiB；上传后仅你可见。</p>
    <div class="form-row"><div><label>字幕文件</label><input type="file" id="sub-upload-file" accept=".srt,.ass,.ssa,.vtt"></div><div><label>语言</label><input id="sub-upload-lang" value="zh"></div><div><label>名称</label><input id="sub-upload-label" placeholder="例如 中文字幕"></div></div>
    <div class="form-actions"><button class="btn primary" onclick="viewerUploadSubtitle()">${ico('i-upload')} 上传并应用</button><button class="btn" onclick="closeModal()">关闭</button></div>`);
  };
  window.viewerUploadSubtitle = async () => {
    try{
      const f=document.getElementById('sub-upload-file')?.files?.[0]; if(!f) return toast('请选择字幕文件','err');
      if(f.size>5*1024*1024) return toast('字幕文件超过 5 MiB','err');
      const ext=(f.name.split('.').pop()||'').toLowerCase(); if(!['srt','ass','ssa','vtt'].includes(ext)) return toast('字幕格式不支持','err');
      const content=await f.text();
      const it=get(V.ids[V.idx]);
      const r=await api(`/media/photos/${encodeURIComponent(it.id)}/subtitles`,{method:'POST',body:{language:document.getElementById('sub-upload-lang').value.trim()||'zh',label:document.getElementById('sub-upload-label').value.trim()||f.name,format:ext,content}});
      await loadSubtitlesFor(it); await loadSubtitle(r.id); closeModal(); updateHlsBar(); toast('字幕已上传并应用','ok');
    }catch(e){ showErr(e); }
  };
  function bindVideoGestures(){
    const wrap=document.querySelector('.viewer-video-wrap'); const v=document.getElementById('viewer-video'); if(!wrap||!v) return;
    let touch=null;
    wrap.addEventListener('touchstart', e=>{ if(e.touches.length!==1) return; const t=e.touches[0]; touch={x:t.clientX,y:t.clientY,at:Date.now(),vol:v.volume}; }, {passive:true});
    wrap.addEventListener('touchend', e=>{
      if(!touch) return; const t=e.changedTouches[0]; const dx=t.clientX-touch.x, dy=t.clientY-touch.y, dt=Date.now()-touch.at;
      if(Math.abs(dx)>45 && Math.abs(dx)>Math.abs(dy)*1.3){ viewerSeekRelative(dx>0?10:-10); toast(dx>0?'快进 10 秒':'后退 10 秒','info'); }
      else if(Math.abs(dy)>50 && Math.abs(dy)>Math.abs(dx)*1.3){ const nv=clamp(touch.vol+(dy<0?0.12:-0.12),0,1); viewerVolume(nv); toast('音量 '+Math.round(nv*100)+'%','info'); }
      else if(dt<260 && Math.abs(dx)<12 && Math.abs(dy)<12 && !(e.target.closest && e.target.closest('input,select,button,a'))){ v.paused?v.play().catch(()=>{}):v.pause(); }
      touch=null;
    }, {passive:true});
  }
  window.viewerFullscreen = () => { const el=document.querySelector('.viewer-video-wrap'); if(!el) return; if(document.fullscreenElement) document.exitFullscreen?.(); else el.requestFullscreen?.().catch(()=>{}); };
  async function prepareViewerVideo(it){
    const id=it.id; const status=document.getElementById('viewer-video-status'); const v=document.getElementById('viewer-video');
    if(!v) return;
    destroyHls(); V.mediaInfo=null; V.useHls=false; V.hlsBase=0; V.hlsReady=false; V.quality='auto'; V.audioTrack=null; V.playlist=null;
    ensureProgressStream();
    let info=null;
    try{ const [ti,pg]=await Promise.all([api(`/media/photos/${encodeURIComponent(id)}/transcode-info`),api('/media/progress').catch(()=>({items:[]}))]); info=ti; setProg(pg.items||[]); }catch(_){}
    if(V.ids[V.idx]!==id || !document.getElementById('viewer-video')) return;
    V.mediaInfo=info || {};
    await loadSubtitlesFor(it);
    if(V.ids[V.idx]!==id || !document.getElementById('viewer-video')) return;
    const prog=progOf(id);
    V.duration=Number(info?.duration_seconds)||Number(it.duration_seconds)||Number(prog?.duration_seconds)||0;
    const tracks=info?.audio_tracks||[];
    if(tracks.length){ const def=tracks.find(t=>t.default)||tracks[0]; V.audioTrack=def.index; }
    const pls=info?.bluray_playlists||[];
    if(pls.length){ const main=[...pls].sort((a,b)=>(Number(b.size_bytes)||0)-(Number(a.size_bytes)||0))[0]; V.playlist=main.id; }
    const badges=mediaBadges(info);
    if(status) status.title=badges.join(' · ');
    // 刷新信息面板以显示编码/杜比/Dolby Vision 信息
    const panel=document.getElementById('viewer-info'); if(panel && get(V.ids[V.idx])?.id===id) panel.innerHTML=viewerInfoHtml(get(id));
    const saved=resumeOf(id);
    const direct=info && canDirectPlay(info, v);
    if(direct || !info){
      V.useHls=false; v.controls=true;
      v.src=streamOf(id);
      v.playbackRate=Number(V.speed)||1;
      if(status) status.textContent='正在加载视频…';
      v.addEventListener('loadedmetadata',()=>{
        V.duration=Number(v.duration)||V.duration;
        const rs=resumeOf(id);
        if(rs>2 && rs < v.duration-5){ try{ v.currentTime=rs; }catch(_){} if(status) status.textContent=`已从 ${fmt(rs)} 继续播放${badges.length?' · '+badges.join(' · '):''}`; }
        else if(status) status.textContent=badges.join(' · ');
        setTimeout(()=>{ if(V.ids[V.idx]===id && status && status.textContent.indexOf('无法')<0) status.classList.add('hidden'); },1700);
        viewerProgressBar(); v.play().catch(()=>{});
      }, {once:true});
      v.addEventListener('timeupdate',()=>{ viewerProgressBar(); saveViewerProgress(false); });
      v.addEventListener('pause',()=>saveViewerProgress(true));
      v.addEventListener('ended',()=>{ saveViewerProgress(true); const bar=document.getElementById('viewer-prog'); if(bar) bar.style.width='100%'; });
      v.addEventListener('error',()=>{ if(!status) return; status.classList.remove('hidden'); status.innerHTML=`<div class="vstatus-box"><b>视频加载失败</b><span>文件可能已移动，或当前格式无法在浏览器播放。可下载原文件后本地播放。</span><a class="btn primary" href="${streamOf(id)}" download>${ico('i-download')} 下载原文件</a></div>`; }, {once:true});
      updateHlsBar();
    } else if(info.hls_available){
      v.controls=false;
      v.addEventListener('timeupdate',()=>{ viewerProgressBar(); saveViewerProgress(false); });
      v.addEventListener('pause',()=>saveViewerProgress(true));
      v.addEventListener('ended',()=>{ saveViewerProgress(true); });
      v.addEventListener('play',()=>updateHlsBar());
      v.addEventListener('pause',()=>updateHlsBar());
      await startHls(it, saved, {autoplay:true});
      bindVideoGestures();
    } else {
      if(status){ status.classList.remove('hidden'); status.innerHTML=`<div class="vstatus-box"><b>浏览器无法直接播放 ${esc(it.mime||'该格式')}</b><span>当前未安装或无法调用 ffmpeg 转码。原文件完好，可下载后使用本地播放器观看。</span><a class="btn primary" href="${streamOf(id)}" download>${ico('i-download')} 下载原文件</a></div>`; }
    }
  }
  function viewerInfoHtml(it){
    const isVid=it.media_type==='video'; const tags=arr(it.ai_tags), people=arr(it.people);
    const rows=[];
    if(it.filename) rows.push(['文件名',it.filename]);
    if(isVid){ if(it.taken_at) rows.push(['拍摄时间',dateLong(it)]); else if(it.created_at) rows.push(['入库时间',dateLong(it)]); }
    else if(it.taken_at||it.created_at) rows.push(['拍摄/入库',dateLong(it)]);
    if(it.width||it.height) rows.push(['分辨率',`${it.width||'?'} × ${it.height||'?'}`]);
    if(it.duration_seconds) rows.push(['时长',fmt(it.duration_seconds)]);
    if(it.size_bytes) rows.push(['大小',fmtSize(it.size_bytes)]);
    if(it.mime) rows.push(['格式',it.mime]);
    if(it.camera) rows.push(['相机',it.camera]);
    const mi=V.mediaInfo && V.mediaInfo.id===it.id ? V.mediaInfo : null;
    if(mi){
      if(mi.container) rows.push(['容器',mi.container]);
      if(mi.video_codec) rows.push(['视频编码',`${String(mi.video_codec).toUpperCase()}${mi.dynamic_range&&mi.dynamic_range!=='sdr'?' · '+({dolby_vision:'杜比视界',hdr10:'HDR10',hlg:'HLG'}[mi.dynamic_range]||mi.dynamic_range):''}`]);
      if(mi.audio_codec) rows.push(['音频编码',`${String(mi.audio_codec).toUpperCase()}${mi.dolby_atmos?' · 杜比全景声':mi.dolby_audio?' · 杜比多声道':''}`]);
      if((mi.audio_tracks||[]).length) rows.push(['音轨',`${mi.audio_tracks.length} 条`]);
    }
    const meta=[it.artist,it.album].filter(Boolean).map(esc).join(' / ');
    const photoSections=isVid ? '' : `<div class="vinfo-section"><span class="vinfo-label">AI 标签</span><div class="chips-wrap">${tags.length?tags.map(t=>`<span class="mini-chip">${esc(t)}</span>`).join(''):'<span class="sub">暂无标签，点击下方「编辑信息」添加</span>'}</div></div>
      <div class="vinfo-section"><span class="vinfo-label">人物</span><div class="chips-wrap">${people.length?people.map(p=>`<span class="mini-chip accent">${esc(p)}</span>`).join(''):'<span class="sub">尚未关联人物</span>'}</div></div>`;
    return `<div class="vinfo-head"><span class="eyebrow">${kindText(it)}${meta?' · '+meta:''}</span><h3>${esc(titleOf(it))}</h3></div>
      ${photoSections}
      <dl class="vinfo-kv">${rows.map(([k,v])=>`<div><dt>${k}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl>
      ${isVid?'':`<button class="btn sm" onclick="viewerEditInfo()">${ico('i-edit')} 编辑信息</button>`}`;
  }
  function renderViewer(){
    if(!V.ids.length) return;
    V.idx = (V.idx+V.ids.length)%V.ids.length;
    const it=get(V.ids[V.idx]); const isVid=it.media_type==='video';
    document.getElementById('viewer-slideshow-btn')?.classList.toggle('hidden',isVid);
    const title=document.getElementById('viewer-title'), sub=document.getElementById('viewer-sub');
    if(title) title.textContent=titleOf(it);
    if(sub) sub.textContent=`${V.idx+1} / ${V.ids.length} · ${kindText(it)}${it.width&&it.height?' · '+it.width+'×'+it.height:''}${!isVid&&it.taken_at?' · '+dateShort(it):''}`;
    const stage=document.getElementById('viewer-stage');
    if(stage){
      const nav = V.ids.length>1 ? `<button class="viewer-nav prev" aria-label="上一项" onclick="viewerGo(-1)">${ico('i-chevron-left')}</button><button class="viewer-nav next" aria-label="下一项" onclick="viewerGo(1)">${ico('i-chevron-right')}</button>` : '';
      if(isVid){
        stage.innerHTML=`<div class="viewer-video-wrap"><div class="viewer-video-status" id="viewer-video-status">正在准备播放…</div><video id="viewer-video" class="viewer-video" controls playsinline preload="metadata"></video><div class="viewer-hls-bar hidden" id="viewer-hls-bar"><input type="range" id="hls-seek" min="0" max="1000" value="0" aria-label="播放进度" oninput="viewerSeekPreview(this.value)" onchange="viewerSeekCommit(this.value)"><span class="viewer-time" id="viewer-hls-time"></span><span class="viewer-bitrate" id="hls-bitrate"></span><div class="hls-btns"><button class="vbtn icon" id="hls-back10" aria-label="后退 10 秒" onclick="viewerSeekRelative(-10)">${ico('i-skip-back')}<span class="vbtn-tag">10</span></button><button class="vbtn icon" id="hls-play" aria-label="播放/暂停" onclick="viewerTogglePlay()">${ico('i-play')}</button><button class="vbtn icon" id="hls-fwd10" aria-label="前进 10 秒" onclick="viewerSeekRelative(10)">${ico('i-skip-forward')}<span class="vbtn-tag">10</span></button><button class="vbtn icon" id="hls-mute" aria-label="静音" onclick="viewerToggleMute()">${ico('i-volume')}</button><input type="range" id="hls-vol" class="hls-vol" min="0" max="1" step="0.05" value="1" aria-label="音量" oninput="viewerVolume(this.value)"><select id="hls-sub" aria-label="字幕" onchange="viewerSetSubtitle(this.value)"><option value="">字幕：关闭</option></select><button class="vbtn icon" id="hls-sub-settings" aria-label="字幕设置与上传" onclick="viewerSubSettings()">${ico('i-message-square')}</button><select id="hls-quality" aria-label="清晰度" onchange="viewerSetQuality(this.value)"></select><button class="vbtn" id="hls-lower" onclick="viewerLowerQuality()">降码率</button><select id="hls-audio" aria-label="音轨" onchange="viewerSetAudio(this.value)"></select><select id="hls-playlist" class="hidden" aria-label="蓝光播放列表" onchange="viewerSetPlaylist(this.value)"></select><button class="vbtn icon hidden" id="hls-next" aria-label="下一集" onclick="viewerNextVideo()">${ico('i-skip-forward')}</button><button class="vbtn icon" aria-label="全屏" onclick="viewerFullscreen()">${ico('i-maximize')}</button></div></div></div>${nav}`;
        prepareViewerVideo(it);
      } else {
        stage.innerHTML=`<img class="viewer-img" id="viewer-img" src="${streamOf(it.id)}" alt="${esc(titleOf(it))}" onclick="this.classList.toggle('zoomed')">${nav}`;
      }
    }
    const info=document.getElementById('viewer-info'); if(info) info.innerHTML=viewerInfoHtml(it);
    const bar=document.getElementById('viewer-bar');
    if(bar){
      bar.innerHTML = `<button class="vbtn" ${V.ids.length<2?'disabled':''} onclick="viewerGo(-1)">${ico('i-chevron-left')} 上一项</button>
        <div class="viewer-bar-mid">
          <button class="vbtn ${it.favorite?'is-fav':''}" onclick="lmediaFavorite(${js(it.id)},true).then(()=>renderViewer())">${ico(it.favorite?'i-star':'i-star')} ${it.favorite?'已收藏':'收藏'}</button>
          ${isVid?'':`<button class="vbtn" onclick="viewerAddToAlbum()">${ico('i-folder-plus')} 加入相册</button>`}
          <button class="vbtn" onclick="viewerShare()">${ico('i-share')} 分享链接</button>
          <a class="vbtn" href="${streamOf(it.id)}" download>${ico('i-download')} 下载</a>
          ${isVid?`<span class="viewer-time" id="viewer-time"></span><div class="viewer-progress"><i id="viewer-prog"></i></div>`:''}
        </div>
        <button class="vbtn" ${V.ids.length<2?'disabled':''} onclick="viewerGo(1)">下一项 ${ico('i-chevron-right')}</button>`;
      if(isVid) setTimeout(viewerProgressBar,0);
    }
    document.getElementById('viewer-slideshow-btn')?.classList.toggle('active',!!V.timer);
    const root=document.getElementById('linas-viewer'); if(root) root.classList.toggle('info-closed',!V.info);
  }
  function openViewer(ids, index=0, opts={}){
    ids=(ids||[]).filter(id=>C.has(id));
    if(!ids.length){ toast('媒体尚未加载','err'); return; }
    if(document.getElementById('linas-viewer')) closeViewer();
    V.ids=ids; V.idx=clamp(Number(index)||0,0,ids.length-1); V.opts=opts||{}; V.info=window.innerWidth>760; V.lastSave=0;
    const bd=document.createElement('div'); bd.className='viewer-backdrop'; bd.id='linas-viewer';
    bd.innerHTML=`<div class="viewer-shell">
      <header class="viewer-top">
        <div class="viewer-heading"><b id="viewer-title"></b><span id="viewer-sub"></span></div>
        <div class="viewer-actions">
          <button class="vbtn" onclick="viewerToggleInfo()">${ico('i-info')} 信息</button>
          <button class="vbtn" id="viewer-slideshow-btn" onclick="viewerToggleSlideshow()">${ico('i-play')} 幻灯片</button>
          <button class="vbtn icon" aria-label="关闭查看器" onclick="closeViewer()">${ico('i-close')}</button>
        </div>
      </header>
      <div class="viewer-body">
        <div class="viewer-stage" id="viewer-stage"></div>
        <aside class="viewer-info" id="viewer-info"></aside>
      </div>
      <footer class="viewer-bar" id="viewer-bar"></footer>
    </div>`;
    document.body.appendChild(bd); document.body.classList.add('viewer-open');
    bd.addEventListener('click', e=>{ if(e.target===bd) closeViewer(); });
    V.key = e=>{
      if(['INPUT','TEXTAREA','SELECT'].includes((e.target.tagName||'').toUpperCase())) return;
      if(e.key==='Escape'){ closeViewer(); }
      else if(e.key==='ArrowLeft' && !viewerIsVideo()){ e.preventDefault(); viewerGo(-1); }
      else if(e.key==='ArrowRight' && !viewerIsVideo()){ e.preventDefault(); viewerGo(1); }
      else if((e.key==='i'||e.key==='I') && !e.ctrlKey && !e.metaKey){ viewerToggleInfo(); }
    };
    document.addEventListener('keydown',V.key);
    renderViewer();
  }
  window.openViewer = openViewer;
  window.viewerGo = delta => { if(V.ids.length<2) return; saveViewerProgress(true); V.idx=(V.idx+delta+V.ids.length)%V.ids.length; renderViewer(); };
  window.viewerToggleInfo = () => { V.info=!V.info; document.getElementById('linas-viewer')?.classList.toggle('info-closed',!V.info); };
  window.viewerToggleSlideshow = () => {
    if(viewerIsVideo()){ toast('幻灯片仅适用于照片','info'); return; }
    if(V.timer){ clearInterval(V.timer); V.timer=null; }
    else { if(V.ids.length<2){ toast('至少需要两张照片','info'); return; } V.timer=setInterval(()=>{ if(V.ids.length>1) window.viewerGo(1); },3500); toast('已开始幻灯片播放，每 3.5 秒切换','ok'); }
    document.getElementById('viewer-slideshow-btn')?.classList.toggle('active',!!V.timer);
  };
  window.viewerEditInfo = () => {
    const it=get(V.ids[V.idx]); if(!it.id) return;
    const taken=it.taken_at ? String(it.taken_at).slice(0,16) : '';
    modal('编辑媒体信息', `<label>AI / 主题标签（英文逗号分隔）</label><input id="ve-tags" value="${esc(arr(it.ai_tags).join(', '))}" placeholder="例如：海边, 日落"><label>人物（英文逗号分隔）</label><input id="ve-people" value="${esc(arr(it.people).join(', '))}" placeholder="例如：妈妈, 小明"><label>拍摄时间</label><input id="ve-taken" type="datetime-local" value="${esc(taken)}"><p class="sub">标签与人物会参与搜索；视频与音乐不运行视觉推理。修改不会移动原文件。</p><div class="form-actions"><button class="btn primary" onclick="viewerSaveInfo()">保存</button></div>`);
  };
  window.viewerSaveInfo = async () => {
    const id=V.ids[V.idx]; if(!id) return;
    const tags=field('ve-tags') ? field('ve-tags').split(',').map(s=>s.trim()).filter(Boolean) : [];
    const people=field('ve-people') ? field('ve-people').split(',').map(s=>s.trim()).filter(Boolean) : [];
    const takenRaw=field('ve-taken'); const body={ai_tags:tags,people};
    if(takenRaw){ const d=new Date(takenRaw); if(!isNaN(d.getTime())) body.taken_at=d.toISOString(); }
    try{ await api(`/media/photos/${encodeURIComponent(id)}`,{method:'PATCH',body}); const it=get(id); it.ai_tags=tags; it.people=people; if(body.taken_at) it.taken_at=body.taken_at; closeModal(); renderViewer(); if(typeof window.phxRefreshLight==='function') window.phxRefreshLight(); toast('媒体信息已保存','ok'); }catch(e){ showErr(e); }
  };
  window.viewerShare = () => {
    const id=V.ids[V.idx]; if(!id) return;
    modal('创建分享链接', `<p class="sub">仅分享当前单个文件，可设置密码、有效期和下载次数。</p><label>访问密码（可选，至少 6 位）</label><input id="vs-pass" type="password" autocomplete="new-password" placeholder="留空表示无需密码"><div class="form-row"><div><label>过期时间（可选）</label><input id="vs-exp" type="datetime-local"></div><div><label>最大下载次数（可选）</label><input id="vs-max" type="number" min="1" step="1" placeholder="不限"></div></div><div class="form-actions"><button class="btn primary" onclick="viewerCreateShare()">生成链接</button></div><div id="vs-result"></div>`);
  };
  window.viewerCreateShare = async () => {
    const id=V.ids[V.idx]; if(!id) return;
    const pass=field('vs-pass'), expRaw=field('vs-exp'), maxRaw=field('vs-max');
    const body={password:pass,expires_at:null,max_downloads:null};
    if(pass && pass.length<6) return toast('分享密码至少 6 位','err');
    if(expRaw){ const d=new Date(expRaw); if(!isNaN(d.getTime())) body.expires_at=d.toISOString(); }
    if(maxRaw){ const n=Number(maxRaw); if(!Number.isFinite(n)||n<1) return toast('最大下载次数需大于 0','err'); body.max_downloads=Math.floor(n); }
    try{ const r=await api(`/media/photos/${encodeURIComponent(id)}/share`,{method:'POST',body}); const url=location.origin+(r.url||`/s/${r.token}`); const box=document.getElementById('vs-result'); if(box) box.innerHTML=`<div class="share-result"><span class="sub">分享链接已生成</span><code>${esc(url)}</code><button class="btn sm primary" onclick="navigator.clipboard&&navigator.clipboard.writeText(${js(url)}).then(()=>toast('已复制','ok'))">复制链接</button></div>`; toast('分享链接已创建','ok'); }catch(e){ showErr(e); }
  };
  window.viewerAddToAlbum = async () => {
    const id=V.ids[V.idx]; if(!id) return;
    try{
      const r=await api('/media/albums');
      const albums=r.items||[];
      if(!albums.length){ toast('还没有相册，请先新建相册','info'); window.showCreateAlbum&&window.showCreateAlbum(); return; }
      modal('加入相册', `<div class="pick-album-list">${albums.map(a=>`<button class="pick-album" onclick="viewerPickAlbum(${js(id)},${js(a.id)},${js(a.name)})"><span><b>${esc(a.name)}</b><small>${a.item_count||0} 项${a.description?' · '+esc(a.description):''}</small></span>${ico('i-chevron-right')}</button>`).join('')}</div><p class="sub">相册只保存引用，不会移动原文件。</p>`);
    }catch(e){ showErr(e); }
  };
  window.viewerPickAlbum = async (photoId, albumId, name) => {
    try{ await api(`/media/albums/${encodeURIComponent(albumId)}/items`,{method:'POST',body:{photo_id:photoId}}); closeModal(); toast(`已加入「${name}」`,'ok'); if(CURRENT==='photos'&&PH.albumId===albumId){ await phxLoadAlbum(); } else if(CURRENT==='photos'&&PH.tab==='albums'){ await phxLoadAlbums(); } else if(typeof window.phxRefreshLight==='function') window.phxRefreshLight(); }catch(e){ showErr(e); }
  };

  /* ---------- 影视：独立放映厅（片库 / 继续观看 / 片源与设备） ---------- */
  const MM = { tab:'cinema', q:'', lib:'', videos:[], videoTotal:0, cont:[], libs:[], dlna:null };
  const mmSwitch = tab => { MM.tab=tab; closeViewer(); const tabs=document.querySelectorAll('#mmx-tabs .seg-btn'); tabs.forEach(b=>b.classList.toggle('active',b.dataset.tab===tab)); mmxLoad(); };
  window.mmxSwitch = mmSwitch;
  window.mmxRefresh = () => { if(MM.tab==='libraries') return mmxLoadLibraries(); return mmxLoadCinema(); };
  window.mmxReload = () => mmxLoad();

  function mmxTabsHtml(){
    const tabs=[['cinema','片库','i-film'],['libraries','片源与设备','i-server']];
    return tabs.map(([k,l,ic])=>`<button class="seg-btn ${MM.tab===k?'active':''}" data-tab="${k}" onclick="mmxSwitch('${k}')">${ico(ic)}${l}</button>`).join('');
  }
  function mmxEmpty(title, desc, action='') { return `<div class="empty-state cinema-empty-state"><span class="empty-ico">${ico('i-film')}</span><b>${esc(title)}</b><p class="sub">${esc(desc)}</p>${action}</div>`; }
  VIEWS.videos = async () => {
    MM.tab='cinema'; MM.q=''; MM.lib='';
    setView(header('影视','<button class="btn sm" onclick="addMediaLib()">'+ico('i-plus')+' 添加媒体库</button><button class="btn sm" onclick="mmxSwitch(\'libraries\')">'+ico('i-server')+'片源与设备</button><button class="btn sm" onclick="mmxRefresh()">'+ico('i-refresh')+' 刷新</button>') +
      `<div class="media-shell cinema-shell"><div class="seg-tabs" id="mmx-tabs" role="tablist">${mmxTabsHtml()}</div><div id="mmx-root"><div class="empty">正在准备放映厅…</div></div></div>`, mmxLoad);
  };
  async function mmxLoad(){
    const root=document.getElementById('mmx-root'); if(!root) return;
    document.querySelectorAll('#mmx-tabs .seg-btn').forEach(b=>b.classList.toggle('active',b.dataset.tab===MM.tab));
    if(MM.tab==='libraries') return mmxLoadLibraries();
    return mmxLoadCinema();
  }
  async function mmxFetchVideoData(){
    const params=new URLSearchParams({media_type:'video',page_size:'120'}); if(MM.q) params.set('q',MM.q); if(MM.lib) params.set('library_id',MM.lib);
    const res=await api('/media/photos?'+params.toString());
    MM.videos=cache(res.items||[]); MM.videoTotal=Number(res.total)||MM.videos.length;
  }
  function mmxCountText(){ return `${MM.videoTotal} 部影片${MM.q?` · 搜索“${MM.q}”`:''}${MM.lib?' · 已按片源库筛选':''}`; }
  function mmxVideoAreaHtml(){
    if(!MM.videos.length){
      if(MM.q||MM.lib) return mmxEmpty('没有找到匹配的影片','换一个片名关键词，或切换片源库后再试。','<button class="btn" onclick="mmxClearVideoFilter()">清除筛选</button>');
      return mmxEmpty('片库还是空的','把电影或视频放进媒体库目录并扫描，或现在添加一个片源库。','<div class="cinema-empty-actions"><button class="btn primary" onclick="mmxSwitch(\'libraries\')">添加媒体库</button></div>');
    }
    const ids=MM.videos.map(v=>v.id);
    const note=MM.videoTotal>MM.videos.length ? `<p class="sub list-note">当前显示最近 ${MM.videos.length} 部，共 ${MM.videoTotal} 部；使用搜索或片源库筛选可快速定位。</p>` : '';
    return `<section class="mmx-section cinema-shelf"><div class="section-head"><div><h3>全部影片</h3><p class="sub">点击影片进入影院模式，自动续播并同步进度。</p></div></div><div class="video-grid">${MM.videos.map((v,i)=>videoCardHtml(v,ids,i)).join('')}</div>${note}</section>`;
  }
  async function mmxLoadCinema(){
    const root=document.getElementById('mmx-root'); if(!root) return;
    try{
      const [libs,prog]=await Promise.all([api('/media/libraries'),api('/media/progress?continue=1')]);
      MM.libs=libs.items||[]; setProg(prog.items||[]);
      MM.cont=(prog.items||[]).filter(p=>p.media_type==='video' && p.position_seconds>0 && !p.played);
      await mmxFetchVideoData();
      const featured=MM.cont.length ? (C.get(MM.cont[0].photo_id)||{id:MM.cont[0].photo_id,media_type:'video',title:MM.cont[0].title||MM.cont[0].filename}) : MM.videos[0];
      let heroOpen=''; if(featured){ const ids=MM.cont.length?MM.cont.map(x=>x.photo_id):MM.videos.map(v=>v.id); const idx=Math.max(0,ids.indexOf(featured.id)); heroOpen=`openViewer(${js(ids)},${idx},{context:'video'})`; }
      const fp=featured?progOf(featured.id):null;
      const fmeta=featured ? [fp&&fp.position_seconds>2&&!fp.played?`上次看到 ${fmt(fp.position_seconds)}`:'',featured.duration_seconds?fmt(featured.duration_seconds):'',resText(featured)].filter(Boolean).join(' · ') : '';
      const heroScreen=featured ? `<div class="cinema-screen"><video class="cinema-screen-video" src="${streamOf(featured.id)}#t=0.1" preload="metadata" muted playsinline tabindex="-1" onerror="this.remove()"></video><span class="cinema-screen-fallback">${ico('i-film')}</span><span class="cinema-screen-shade"></span><div class="cinema-screen-info"><b>${esc(titleOf(featured))}</b><small>${esc(fmeta||'本地片源')}</small></div><button class="cinema-play-btn" aria-label="播放 ${esc(titleOf(featured))}" onclick="${heroOpen}">${ico('i-play')}</button></div>` : `<div class="cinema-screen cinema-screen-empty"><span>${ico('i-film')}</span><b>放映厅等待第一部影片</b><small>添加媒体库并扫描后，视频会出现在这里。</small></div>`;
      const contHtml=MM.cont.length ? `<section class="mmx-section cinema-continue" id="mmx-cont-section"><div class="section-head"><div><h3>继续观看</h3><p class="sub">上次离开的地方，一键接着看。</p></div></div><div class="mmx-rail">${MM.cont.map(p=>{ const it=C.get(p.photo_id)||{id:p.photo_id,media_type:'video',title:p.title||p.filename}; const cids=MM.cont.map(x=>x.photo_id); return videoCardHtml(it,cids,cids.indexOf(it.id),{compact:true}); }).join('')}</div></section>` : '';
      root.innerHTML=`
        <section class="cinema-hero">
          <div class="cinema-hero-copy">
            <h2>把喜欢的影片，<br>留在自己的放映厅。</h2>
            <p class="sub">本地片源、原画播放与自动转码，观看进度保存在 NAS，换一块屏幕也能接着看。</p>
            <div class="cinema-stats">
              <div><b>${MM.videoTotal}</b><span>部影片</span></div>
              <div><b>${MM.cont.length}</b><span>待续播</span></div>
              <div><b>${MM.libs.length}</b><span>个片源库</span></div>
            </div>
            <div class="cinema-hero-actions">${featured?`<button class="btn primary" onclick="${heroOpen}">${ico('i-play')} ${MM.cont.length?'继续观看':'播放最新影片'}</button>`:''}<button class="btn" onclick="mmxSwitch('libraries')">${ico('i-folder')} 片源与设备</button></div>
          </div>
          ${heroScreen}
        </section>
        ${contHtml}
        <div class="mmx-video-toolbar cinema-toolbar card">
          <div class="phx-search"><span>${ico('i-search')}</span><input id="mmx-video-q" aria-label="搜索影片" placeholder="搜索影片名称、标签或人物…" value="${esc(MM.q)}"></div>
          <select id="mmx-video-lib" aria-label="按片源库筛选"><option value="">全部片源库</option>${MM.libs.map(l=>`<option value="${esc(l.id)}" ${MM.lib===l.id?'selected':''}>${esc(l.name)}</option>`).join('')}</select>
          <span class="sub" id="mmx-video-count">${esc(mmxCountText())}</span>
        </div>
        <div id="mmx-video-area">${mmxVideoAreaHtml()}</div>`;
      const qi=document.getElementById('mmx-video-q');
      if(qi) qi.addEventListener('input',debounce(()=>{ MM.q=qi.value.trim(); mmxFetchVideosOnly(); },320));
      const sel=document.getElementById('mmx-video-lib');
      if(sel) sel.addEventListener('change',()=>{ MM.lib=sel.value; mmxFetchVideosOnly(); });
      const cs=document.getElementById('mmx-cont-section'); if(cs) cs.classList.toggle('hidden',!!(MM.q||MM.lib));
    }catch(e){ root.innerHTML=`<div class="card empty-state"><b>影视加载失败</b><p class="sub">${esc(e.message)}</p><button class="btn" onclick="mmxLoad()">重试</button></div>`; }
  }
  async function mmxFetchVideosOnly(){
    const area=document.getElementById('mmx-video-area'); if(!area) return;
    try{
      await mmxFetchVideoData();
      const cnt=document.getElementById('mmx-video-count'); if(cnt) cnt.textContent=mmxCountText();
      const cs=document.getElementById('mmx-cont-section'); if(cs) cs.classList.toggle('hidden',!!(MM.q||MM.lib));
      area.innerHTML=mmxVideoAreaHtml();
    }catch(e){ area.innerHTML=`<div class="empty-state"><b>影片加载失败</b><p class="sub">${esc(e.message)}</p><button class="btn" onclick="mmxFetchVideosOnly()">重试</button></div>`; }
  }
  window.mmxClearVideoFilter = () => { MM.q=''; MM.lib=''; const qi=document.getElementById('mmx-video-q'); if(qi) qi.value=''; const sel=document.getElementById('mmx-video-lib'); if(sel) sel.value=''; mmxFetchVideosOnly(); };
  function videoCardHtml(it, ids, idx, opts={}){
    const p=progOf(it.id); const watched=p&&p.position_seconds>2&&!p.played ? pct(p.position_seconds,p.duration_seconds) : 0;
    const dur=it.duration_seconds?fmt(it.duration_seconds):'';
    const res=resText(it); const date=dateObj(it)?dateShort(it):''; const metaText = p&&p.position_seconds>2 ? `上次看到 ${fmt(p.position_seconds)}${p.duration_seconds?' / '+fmt(p.duration_seconds):''}` : [res,date].filter(Boolean).join(' · ');
    return `<article class="video-card ${opts.compact?'compact':''}">
      <button class="video-card-btn" onclick="openViewer(${js(ids)},${idx},{context:'video'})">
        <span class="video-poster"><span class="video-poster-fallback">${ico('i-film')}</span><video class="video-thumb" src="${streamOf(it.id)}#t=0.1" preload="metadata" muted playsinline tabindex="-1" onerror="this.remove()"></video><span class="video-play">${ico('i-play')}</span>
          <span class="video-badges">${dur?`<span>${dur}</span>`:''}${watched?`<span class="resume-tag">看到 ${watched}%</span>`:''}</span>
          ${watched?`<span class="video-watchbar"><i style="width:${watched}%"></i></span>`:''}
        </span>
        <span class="video-meta"><b>${esc(titleOf(it))}</b><small>${metaText||'—'}</small></span>
      </button>
    </article>`;
  }
  let mmxLibPoll=null, mmxLibSig='';
  function mmxScanBadge(scan){
    if(!scan) return '';
    const running=scan.state==='queued'||scan.state==='running';
    const txt=scan.state==='queued'?'扫描排队中':scan.state==='running'?'正在扫描…':scan.state==='completed'?`上次扫描索引 ${Number((scan.result||{}).indexed ?? (scan.result||{}).files_indexed ?? 0)} 个`:scan.state==='failed'?'上次扫描失败':'';
    if(!txt) return '';
    return running?`<span class="tag warn">${esc(txt)}</span>`:tag(txt, scan.state==='completed'?'ok':'err');
  }
  function mmxPollLibraries(libs){
    const running=(libs||[]).some(l=>l.scan&&(l.scan.state==='queued'||l.scan.state==='running'));
    if(running){ if(!mmxLibPoll){
      mmxLibPoll=setInterval(async()=>{ if(CURRENT!=='videos'||MM.tab!=='libraries'||!document.getElementById('mmx-root')){ clearInterval(mmxLibPoll); mmxLibPoll=null; return; } try{ const libs2=await api('/media/libraries'); const items=libs2.items||[]; const sig=items.map(l=>`${l.id}:${l.scan?l.scan.state:''}:${l.photo_count||0}`).join('|'); if(sig!==mmxLibSig){ mmxLoadLibraries(); } else { mmxPollLibraries(items); } }catch(_){} },2000);
    } } else if(mmxLibPoll){ clearInterval(mmxLibPoll); mmxLibPoll=null; }
  }
  async function mmxLoadLibraries(){
    const root=document.getElementById('mmx-root'); if(!root) return;
    try{
      const [libs,dlna]=await Promise.all([api('/media/libraries'),api('/media/dlna')]);
      MM.libs=libs.items||[]; MM.dlna=dlna;
      mmxLibSig=MM.libs.map(l=>`${l.id}:${l.scan?l.scan.state:''}:${l.photo_count||0}`).join('|');
      mmxPollLibraries(MM.libs);
      const libCards=MM.libs.length ? MM.libs.map(l=>`<article class="lib-card card"><div class="lib-card-head"><span class="mmx-mini-ico">${ico('i-folder')}</span><div><b>${esc(l.name)}</b><span class="sub">${esc(l.dataset_name||l.dataset_id||'数据集')} · ${esc(l.subpath||'/')}</span></div>${l.enabled?tag('已启用','ok'):tag('已停用','warn')}</div><div class="lib-card-foot"><span>${l.photo_count||0} 个媒体文件 ${mmxScanBadge(l.scan)}</span><div class="row-actions"><button class="btn sm" onclick="scanMediaLib(${js(l.id)})">${ico('i-scan')} 扫描</button><button class="btn sm danger" onclick="delMediaLib(${js(l.id)})">删除</button></div></div></article>`).join('') : `<div class="empty-state"><span class="empty-ico">${ico('i-folder-plus')}</span><b>还没有媒体库</b><p class="sub">选择 ZFS 数据集中的目录，扫描后只索引视频文件。</p><button class="btn primary" onclick="addMediaLib()">新建媒体库</button></div>`;
      const d=dlna.config||{}; const state=dlna.service_state||'unknown';
      root.innerHTML=`
        <div class="section-head"><div><h3>片源库</h3><p class="sub">媒体库只属于影视应用，只索引视频文件；不会移动原文件。</p></div><button class="btn sm primary" onclick="addMediaLib()">${ico('i-plus')} 新建媒体库</button></div>
        <div class="mmx-libraries">${libCards}</div>
        <section class="mmx-section"><div class="section-head"><div><h3>DLNA 服务</h3><p class="sub">让电视、音箱和播放器在同一局域网发现 LINAS。</p></div><button class="btn sm" onclick="editDlna()">${ico('i-settings')}配置 DLNA</button></div>
          <div class="card dlna-card"><div class="dlna-state">${d.enabled?tag('已启用','ok'):tag('未启用','warn')} ${stateTag(state)}<b>端口 ${d.port||8200}</b></div><div class="dlna-meta"><div><span>媒体库</span><b>${(d.library_ids||[]).length} 个</b></div><div><span>用户组</span><b>${(d.user_groups||[]).length} 个</b></div><div><span>访问范围</span><b>${(d.user_groups||[]).join(', ')||'未配置'}</b></div><div><span>客户端</span><b>${(d.allowed_clients||[]).length?(d.allowed_clients||[]).join(', '):'默认局域网'}</b></div></div></div></section>`;
    }catch(e){ root.innerHTML=`<div class="card empty-state"><b>加载失败</b><p class="sub">${esc(e.message)}</p><button class="btn" onclick="mmxLoad()">重试</button></div>`; }
  }
  window.mmxRerender=()=>{ if(CURRENT==='videos'){ if(MM.tab==='libraries') return mmxLoadLibraries(); return mmxLoadCinema(); } if(CURRENT==='photos' && typeof window.phxReload==='function') return window.phxReload(); if(CURRENT==='music' && typeof window.muxReload==='function') return window.muxReload(); };

  /* 媒体库 / DLNA / 索引/ 扫描 操作 */
  window.addMediaLib = async () => {
    try{
      const ds=await api('/files/datasets'); const items=ds.items||[];
      if(!items.length){ toast('尚未创建 ZFS 数据集，请先到存储管理创建','err'); return; }
      modal('新建媒体库', `<label>媒体库名称</label><input id="ml-name" maxlength="80" placeholder="例如：家庭影音"><label>数据集</label><select id="ml-ds">${items.map(d=>`<option value="${esc(d.id)}">${esc(d.name)}</option>`).join('')}</select><label>子路径（可选）</label><input id="ml-sub" placeholder="例如：media 或 photos/2026"><p class="sub">创建后在片源与设备中扫描一次，才能看到目录中的视频。</p><div class="form-actions"><button class="btn primary" onclick="mmCreateLib()">创建媒体库</button></div>`);
    }catch(e){ showErr(e); }
  };
  window.mmCreateLib = async () => {
    const name=field('ml-name'), dataset_id=field('ml-ds'), subpath=field('ml-sub');
    if(!name) return toast('请输入媒体库名称','err');
    try{ await api('/media/libraries',{method:'POST',body:{name,dataset_id,subpath}}); closeModal(); toast('媒体库已创建','ok'); mmxRerender(); }catch(e){ showErr(e); }
  };
  window.scanMediaLib = async id => {
    try{ toast('已加入扫描队列，后台正在索引…','info'); await api(`/media/libraries/${encodeURIComponent(id)}/scan`,{method:'POST'}); mmxRerender(); }catch(e){ showErr(e); }
  };
  window.delMediaLib = async id => {
    if(!await uiConfirm('删除该媒体库及其索引？原文件仍保留在数据集目录中。')) return;
    try{ await api(`/media/libraries/${encodeURIComponent(id)}`,{method:'DELETE'}); toast('媒体库已删除','ok'); mmxRerender(); }catch(e){ showErr(e); }
  };
  window.aiIndexMedia = async () => {
    if(!await uiConfirm('重新运行本地视觉索引？照片将更新 AI 标签与人物聚类，原文件不会改变。')) return;
    toast('正在建立本地视觉索引，请稍候…','info');
    try{ await api('/media/photos/ai-index',{method:'POST'}); toast('本地视觉索引已完成','ok'); if(typeof window.phxRefreshLight==='function') window.phxRefreshLight(); }catch(e){ showErr(e); }
  };
  window.editDlna = async () => {
    try{
      const [r,libs,groups]=await Promise.all([api('/media/dlna'),api('/media/libraries'),api('/groups')]);
      const c=r.config||{}; const gl=groups.items||[];
      modal('配置 DLNA', `<label class="check-line"><input type="checkbox" id="dl-enabled" ${c.enabled?'checked':''}> 启用 DLNA 服务</label><label>端口</label><input id="dl-port" type="number" min="1" max="65535" value="${esc(c.port||8200)}"><span class="vinfo-label">可访问的媒体库</span><div class="check-grid" id="dl-libs">${(libs.items||[]).map(l=>`<label class="check-line"><input type="checkbox" value="${esc(l.id)}" ${(c.library_ids||[]).includes(l.id)?'checked':''}> ${esc(l.name)}</label>`).join('')||'<span class="sub">暂无媒体库</span>'}</div><span class="vinfo-label">允许访问的用户组</span><div class="check-grid" id="dl-groups">${gl.map(g=>`<label class="check-line"><input type="checkbox" value="${esc(g.id)}" ${(c.user_groups||[]).includes(g.id)||(c.user_groups||[]).includes(g.name)?'checked':''}> ${esc(g.name)}</label>`).join('')||'<span class="sub">暂无用户组</span>'}</div><label>允许访问的客户端 IP / CIDR（每行一个；留空默认仅局域网私网段）</label><textarea id="dl-clients" rows="3" placeholder="192.168.1.0/24">${esc((c.allowed_clients||[]).join('\n'))}</textarea><p class="sub">启用前至少选择一个媒体库和一个用户组；外部客户端由防火墙按白名单过滤。</p><div class="form-actions"><button class="btn primary" onclick="mmSaveDlna()">保存配置</button></div>`);
    }catch(e){ showErr(e); }
  };
  window.mmSaveDlna = async () => {
    const enabled=!!document.getElementById('dl-enabled')?.checked;
    const port=Number(field('dl-port')||8200);
    const library_ids=[...document.querySelectorAll('#dl-libs input:checked')].map(x=>x.value);
    const user_groups=[...document.querySelectorAll('#dl-groups input:checked')].map(x=>x.value);
    const allowed_clients=(field('dl-clients')||'').split(/\n|,/).map(x=>x.trim()).filter(Boolean);
    if(enabled && (!library_ids.length || !user_groups.length)) return toast('启用 DLNA 前请选择媒体库和用户组','err');
    try{ await api('/media/dlna',{method:'PUT',body:{enabled,port,library_ids,user_groups,allowed_clients}}); closeModal(); toast('DLNA 配置已保存','ok'); mmxRerender(); }catch(e){ showErr(e); }
  };

  /* ---------- 相册：时光轴 / 相册 / 人物 / 收藏 ---------- */
  const PH={tab:'timeline', q:'', filter:'all', items:[], total:0, albums:[], album:null, albumId:null, albumItems:[], people:[], loadedAlbums:false, loadedPeople:false};
  const PH_FILTERS=[['all','全部'],['favorite','收藏'],['landscape','横图'],['portrait','竖图'],['tagged','有标签']];
  VIEWS.photos = async () => {
    setView(header('相册','<button class="btn sm" onclick="showCreateAlbum()">'+ico('i-folder-plus')+' 新建相册</button><button class="btn sm" onclick="showMediaDuplicates()">'+ico('i-copy')+'重复项</button><button class="btn sm" onclick="phxReload()">'+ico('i-refresh')+' 刷新</button>')+
      `<div class="media-shell"><div class="seg-tabs" id="phx-tabs" role="tablist">${phxTabsHtml()}</div><div id="phx-body"><div class="empty">正在整理你的时光…</div></div></div>`, phxLoad);
  };
  function phxTabsHtml(){
    const tabs=[['timeline','时光轴','i-clock'],['albums','相册','i-folder-open'],['people','人物','i-users'],['favorites','收藏','i-heart']];
    const active = PH.tab==='album' ? 'albums' : PH.tab;
    return tabs.map(([k,l,ic])=>`<button class="seg-btn ${active===k?'active':''}" data-tab="${k}" onclick="phxSwitch('${k}')">${ico(ic)}${l}</button>`).join('');
  }
  window.phxSwitch = tab => { PH.tab=tab; if(tab!=='album'){ PH.album=null; PH.albumId=null; } const tabs=document.querySelectorAll('#phx-tabs .seg-btn'); const active=PH.tab==='album'?'albums':PH.tab; tabs.forEach(b=>b.classList.toggle('active',b.dataset.tab===active)); phxLoad(); };
  window.phxReload = () => { if(PH.tab==='album'&&PH.albumId) return phxLoadAlbum(); return phxLoad(); };
  async function phxLoad(){
    const body=document.getElementById('phx-body'); if(!body) return;
    if(PH.tab==='albums') return phxLoadAlbums();
    if(PH.tab==='album') return phxLoadAlbum();
    if(PH.tab==='people') return phxLoadPeople();
    if(PH.tab==='favorites') return phxLoadFavorites();
    return phxLoadTimeline();
  }
  function emptyBlock(icon,title,desc,action=''){ return `<div class="empty-state"><span class="empty-ico">${ico(icon)}</span><b>${esc(title)}</b><p class="sub">${esc(desc)}</p>${action}</div>`; }

  /* 时光轴 */
  async function phxLoadTimeline(){
    const body=document.getElementById('phx-body'); if(!body) return;
    if(!document.getElementById('ph-toolbar')){
      body.innerHTML=`<div class="card phx-toolbar" id="ph-toolbar">
          <div class="phx-search"><span>${ico('i-search')}</span><input id="ph-q" placeholder="搜索文件名、人物、标签或相机…" value="${esc(PH.q)}"></div>
          <div class="chip-row" id="ph-chips">${PH_FILTERS.map(([k,l])=>`<button class="chip-btn ${PH.filter===k?'active':''}" data-f="${k}" onclick="phxFilter('${k}')">${l}</button>`).join('')}</div>
          <span class="sub" id="ph-count"></span>
        </div><div id="ph-timeline"><div class="empty">加载照片中…</div></div>`;
      const qi=document.getElementById('ph-q');
      if(qi) qi.addEventListener('input',debounce(()=>{ PH.q=qi.value.trim(); PH.items=[]; phxFetchTimeline(true); },300));
      const qclear=document.getElementById('ph-q-clear'); if(qclear) qclear.addEventListener('click',()=>{ PH.q=''; if(qi) qi.value=''; PH.items=[]; phxFetchTimeline(true); });
    }
    await phxFetchTimeline(true);
  }
  window.phxFilter = f => { PH.filter=f; document.querySelectorAll('#ph-chips .chip-btn').forEach(b=>b.classList.toggle('active',b.dataset.f===f)); PH.items=[]; phxFetchTimeline(true); };
  window.phxClearSearch = () => { PH.q=''; PH.items=[]; const qi=document.getElementById('ph-q'); if(qi) qi.value=''; phxFetchTimeline(true); };
  async function phxFetchTimeline(reset=true){
    const tl=document.getElementById('ph-timeline'); if(!tl) return;
    const params=new URLSearchParams({media_type:'photo',page_size:'120'});
    if(reset) params.set('offset','0'); else params.set('offset',String(PH.items.length));
    if(PH.q) params.set('q',PH.q);
    if(PH.filter==='favorite') params.set('favorite','1');
    if(!reset) tl.classList.add('is-loading');
    try{
      const r=await api('/media/photos?'+params.toString());
      const items=cache(r.items||[]);
      if(reset) PH.items=items; else { const seen=new Set(PH.items.map(x=>x.id)); PH.items=PH.items.concat(items.filter(x=>!seen.has(x.id))); }
      PH.total=r.total||PH.items.length;
      renderTimeline();
    }catch(e){ tl.innerHTML=`<div class="empty-state"><b>照片加载失败</b><p class="sub">${esc(e.message)}</p><button class="btn" onclick="phxFetchTimeline(true)">重试</button></div>`; }
  }
  function filteredPhotos(){
    let list=PH.items;
    if(PH.filter==='landscape') list=list.filter(x=>(x.width||0)>(x.height||0));
    if(PH.filter==='portrait') list=list.filter(x=>(x.height||0)>(x.width||0));
    if(PH.filter==='tagged') list=list.filter(x=>arr(x.ai_tags).length>0 || arr(x.people).length>0);
    return list;
  }
  function tileHtml(it, ids, idx, opts={}){
    const fav=it.favorite?'on':'';
    return `<article class="tl-tile ${opts.small?'small':''}">
      <button class="tl-tile-btn" onclick="openViewer(${js(ids)},${idx},{context:'photo'})"><img loading="lazy" src="${streamOf(it.id)}" alt="${esc(titleOf(it))}"><span class="tl-overlay"><span>${esc(dateShort(it))}</span>${arr(it.ai_tags).length||arr(it.people).length?`<small>${esc(arr(it.people).concat(arr(it.ai_tags)).slice(0,2).join(' · '))}</small>`:''}</span></button>
      <button class="tile-fav ${fav}" title="${it.favorite?'取消收藏':'收藏'}" aria-label="收藏" onclick="event.stopPropagation();lmediaFavorite(${js(it.id)})">${ico('i-star')}</button>
      ${opts.removeable?`<button class="tile-remove" title="从相册移除" onclick="event.stopPropagation();phxRemoveAlbumItem(${js(it.id)})">${ico('i-close')}</button>`:''}
      ${it.media_type==='video'?`<span class="tile-kind">${ico('i-video')} 视频</span>`:''}
    </article>`;
  }
  function gridHtml(items, opts={}){
    const ids=items.map(x=>x.id);
    return `<div class="tl-grid">${items.map((it,i)=>tileHtml(it,ids,i,opts)).join('')}</div>`;
  }
  function renderTimeline(){
    const tl=document.getElementById('ph-timeline'); if(!tl) return;
    const count=document.getElementById('ph-count');
    const list=filteredPhotos();
    const qchip=document.getElementById('ph-q-chip');
    if(count) count.textContent = `${list.length} 张${PH.filter!=='all'?' · '+ (PH_FILTERS.find(x=>x[0]===PH.filter)||['',''])[1]:''}${PH.q?` · 搜索“${PH.q}”`:''}${PH.total>PH.items.length?` · 已加载 ${PH.items.length}/${PH.total}`:''}`;
    let chip=document.getElementById('ph-active-q');
    if(PH.q && !chip){ const tb=document.getElementById('ph-toolbar'); chip=document.createElement('div'); chip.id='ph-active-q'; chip.className='search-chip'; chip.innerHTML=`<span>搜索：${esc(PH.q)}</span><button class="chip-btn" onclick="phxClearSearch()">清除 ×</button>`; tb.appendChild(chip); }
    else if(PH.q && chip){ chip.innerHTML=`<span>搜索：${esc(PH.q)}</span><button class="chip-btn" onclick="phxClearSearch()">清除 ×</button>`; }
    else if(!PH.q && chip){ chip.remove(); }
    if(!list.length){
      tl.innerHTML = PH.q ? emptyBlock('i-search','没有找到匹配的照片','换个关键词，或清除搜索与筛选。','<button class="btn" onclick="phxClearSearch()">清除搜索</button>') : emptyBlock('i-image','还没有照片','把照片放进相册应用的媒体库目录并扫描，它们会按拍摄时间汇入时光轴。','<button class="btn primary" onclick="showAppLibraries()">添加媒体库</button>');
      return;
    }
    const groups=new Map();
    for(const it of list){ const k=monthKey(it); if(!groups.has(k)) groups.set(k,[]); groups.get(k).push(it); }
    const ids=list.map(x=>x.id);
    const idxMap=new Map(ids.map((id,i)=>[id,i]));
    let html='';
    for(const [k,its] of groups){
      html+=`<section class="tl-month"><div class="tl-month-head"><h3>${monthLabel(k)}</h3><span class="sub">${its.length} 张</span></div><div class="tl-grid">${its.map(it=>tileHtml(it,ids,idxMap.get(it.id))).join('')}</div></section>`;
    }
    if(PH.items.length<PH.total) html+=`<div class="load-more-wrap"><button class="btn" id="ph-more-btn" onclick="phxLoadMore()">加载更多照片</button><span class="sub">已加载 ${PH.items.length} / ${PH.total}</span></div>`;
    tl.innerHTML=html;
  }
  window.phxLoadMore = async () => { const btn=document.getElementById('ph-more-btn'); if(btn){ btn.disabled=true; btn.textContent='加载中…'; } await phxFetchTimeline(false); };
  window.phxRefreshLight = () => {
    if(CURRENT==='photos'){
      if(PH.tab==='timeline'){ renderTimeline(); }
      else if(PH.tab==='favorites'){ phxLoadFavorites(); }
      else if(PH.tab==='album'){ phxRenderAlbum(); }
      else if(PH.tab==='people'){ phxLoadPeople(); }
    }
    if(CURRENT==='videos' && MM.tab==='cinema' && document.getElementById('mmx-video-area')) mmxFetchVideosOnly();
  };

  /* 相册 */
  async function phxLoadAlbums(){
    const body=document.getElementById('phx-body'); if(!body) return;
    try{
      const r=await api('/media/albums'); PH.albums=r.items||[]; PH.loadedAlbums=true;
      if(!PH.albums.length){ body.innerHTML=emptyBlock('i-folder-plus','还没有相册','把同一个主题的照片收进相册，例如一次旅行或一场生日。','<button class="btn primary" onclick="showCreateAlbum()">新建第一个相册</button>'); return; }
      body.innerHTML=`<div class="section-head"><div><h3>我的相册</h3><p class="sub">相册只保存引用，不会移动或复制原文件。</p></div><span class="sub">${PH.albums.length} 个相册</span></div><div class="album-grid2">${PH.albums.map(a=>`<article class="album-card2 card"><button class="album-cover2" onclick="phxOpenAlbum(${js(a.id)})">${a.cover_photo_id?`<img loading="lazy" src="${streamOf(a.cover_photo_id)}" alt="${esc(a.name)}" onerror="this.remove()">`:''}<span class="album-cover-empty">${ico('i-image')}</span><span class="album-count">${a.item_count||0} 项</span></button><div class="album-info2"><b>${esc(a.name)}</b><span class="sub">${a.mine?'我的相册':'共享相册'}${a.description?' · '+esc(a.description):''}</span><div class="row-actions"><button class="btn sm primary" onclick="phxOpenAlbum(${js(a.id)})">浏览</button>${(a.mine||a.owner_id==='')?`<button class="btn sm" onclick="phxShareAlbum(${js(a.id)})">共享</button><button class="btn sm danger" onclick="phxDeleteAlbum(${js(a.id)},${js(a.name)})">删除</button>`:''}</div></div></article>`).join('')}</div>`;
    }catch(e){ body.innerHTML=emptyBlock('i-image','相册加载失败',e.message,'<button class="btn" onclick="phxLoadAlbums()">重试</button>'); }
  }
  window.phxOpenAlbum = async id => {
    let a=PH.albums.find(x=>x.id===id); if(!a){ try{ const r=await api('/media/albums'); PH.albums=r.items||[]; a=PH.albums.find(x=>x.id===id); }catch(_){} }
    PH.album=a||{id,name:'相册'}; PH.albumId=id; PH.tab='album'; document.querySelectorAll('#phx-tabs .seg-btn').forEach(b=>b.classList.toggle('active',b.dataset.tab==='albums')); await phxLoadAlbum();
  };
  async function phxLoadAlbum(){
    const body=document.getElementById('phx-body'); if(!body) return;
    if(!PH.albumId) return phxLoadAlbums();
    body.innerHTML='<div class="empty">加载相册中…</div>';
    try{
      const [r,al]=await Promise.all([api('/media/photos?album_id='+encodeURIComponent(PH.albumId)+'&page_size=200'),api('/media/albums')]);
      PH.albums=al.items||[]; const found=PH.albums.find(x=>x.id===PH.albumId); if(found) PH.album=found;
      PH.albumItems=cache(r.items||[]); phxRenderAlbum();
    }catch(e){ body.innerHTML=emptyBlock('i-folder','相册加载失败',e.message,'<button class="btn" onclick="phxBackAlbums()">返回相册</button>'); }
  }
  function phxRenderAlbum(){
    const body=document.getElementById('phx-body'); if(!body||!PH.album) return;
    const a=PH.album, items=PH.albumItems||[], writable=!!(a.mine||a.owner_id==='');
    const ids=items.map(x=>x.id);
    body.innerHTML=`<div class="card album-detail-head"><button class="btn sm" onclick="phxBackAlbums()">${ico('i-chevron-left')} 全部相册</button><div class="album-detail-title"><h3>${esc(a.name)}</h3><span class="sub">${items.length} 项${a.description?' · '+esc(a.description):''} · 只保存引用</span></div><div class="row-actions">${items.length?`<button class="btn sm" onclick="openViewer(${js(ids)},0,{context:'photo'})">${ico('i-play')} 幻灯片</button>`:''}${writable?`<button class="btn sm primary" onclick="phxAddPhotosToAlbum()">${ico('i-plus')} 添加照片</button><button class="btn sm" onclick="phxShareAlbum(${js(a.id)})">共享</button>`:''}</div></div>
      ${items.length?`<div class="tl-grid">${items.map((it,i)=>tileHtml(it,ids,i,{removeable:writable})).join('')}</div>`:emptyBlock('i-image','这本相册还是空的','从媒体库选择照片加入相册，原文件位置不会改变。',writable?`<button class="btn primary" onclick="phxAddPhotosToAlbum()">添加照片</button>`:'')}`;
  }
  window.phxBackAlbums = () => { PH.tab='albums'; PH.album=null; PH.albumId=null; document.querySelectorAll('#phx-tabs .seg-btn').forEach(b=>b.classList.toggle('active',b.dataset.tab==='albums')); phxLoad(); };
  window.showCreateAlbum = () => { modal('新建相册', `<label>相册名称</label><input id="phx-album-name" maxlength="80" placeholder="例如：2026 家庭旅行"><label>描述（可选）</label><input id="phx-album-desc" maxlength="200" placeholder="给这本相册留一句话"><p class="sub">相册只保存媒体引用，不会移动原文件。</p><div class="form-actions"><button class="btn primary" onclick="phxCreateAlbum()">创建相册</button></div>`); setTimeout(()=>document.getElementById('phx-album-name')?.focus(),30); };
  window.phxCreateAlbum = async () => {
    const name=field('phx-album-name'), description=field('phx-album-desc');
    if(!name) return toast('请输入相册名称','err');
    try{ const r=await api('/media/albums',{method:'POST',body:{name,description}}); closeModal(); toast('相册已创建','ok'); PH.tab='albums'; PH.albumId=r.id; PH.album={id:r.id,name,description,item_count:0,mine:true}; document.querySelectorAll('#phx-tabs .seg-btn').forEach(b=>b.classList.toggle('active',b.dataset.tab==='albums')); await phxLoadAlbums(); await phxOpenAlbum(r.id); }catch(e){ showErr(e); }
  };
  window.phxDeleteAlbum = async (id,name) => {
    if(!await uiConfirm(`删除相册「${name}」？照片与视频原文件不会删除。`)) return;
    try{ await api('/media/albums/'+encodeURIComponent(id),{method:'DELETE'}); toast('相册已删除','ok'); PH.album=null; PH.albumId=null; PH.tab='albums'; phxLoadAlbums(); }catch(e){ showErr(e); }
  };
  window.phxRemoveAlbumItem = async photoId => {
    const id=PH.albumId; if(!id) return;
    try{ await api(`/media/albums/${encodeURIComponent(id)}/items/${encodeURIComponent(photoId)}`,{method:'DELETE'}); PH.albumItems=PH.albumItems.filter(x=>x.id!==photoId); if(PH.album) PH.album.item_count=Math.max(0,(PH.album.item_count||1)-1); phxRenderAlbum(); toast('已从相册移除','ok'); }catch(e){ showErr(e); }
  };
  let PICK_SET=new Set();
  window.phxAddPhotosToAlbum = async () => {
    PICK_SET=new Set();
    modal('添加照片到相册', `<div class="pick-toolbar"><input id="pick-q" placeholder="搜索照片…"><button class="btn sm" onclick="phxPickSearch()">搜索</button><span class="sub" id="pick-count">已选 0 张</span></div><div class="pick-grid" id="pick-grid"><div class="empty">加载中…</div></div><div class="form-actions"><button class="btn primary" onclick="phxPickConfirm()">添加所选</button></div>`);
    await phxPickFetch('');
  };
  async function phxPickFetch(q){
    const grid=document.getElementById('pick-grid'); if(!grid) return;
    try{
      const params=new URLSearchParams({media_type:'photo',page_size:'96'}); if(q) params.set('q',q);
      const r=await api('/media/photos?'+params.toString()); const items=cache(r.items||[]);
      grid.innerHTML=items.length?items.map(it=>`<button class="pick-tile ${PICK_SET.has(it.id)?'selected':''}" data-id="${esc(it.id)}" onclick="phxPickToggle(this)"><img loading="lazy" src="${streamOf(it.id)}" alt="${esc(titleOf(it))}"><span class="pick-check">${ico('i-check')}</span></button>`).join(''):'<div class="empty">没有找到照片</div>';
    }catch(e){ grid.innerHTML=`<div class="empty">${esc(e.message)}</div>`; }
  }
  window.phxPickSearch = () => phxPickFetch(field('pick-q'));
  window.phxPickToggle = el => {
    const id=el.dataset.id; if(PICK_SET.has(id)) PICK_SET.delete(id); else PICK_SET.add(id);
    el.classList.toggle('selected',PICK_SET.has(id));
    const c=document.getElementById('pick-count'); if(c) c.textContent=`已选 ${PICK_SET.size} 张`;
  };
  window.phxPickConfirm = async () => {
    if(!PICK_SET.size) return toast('请先选择照片','err');
    const id=PH.albumId; if(!id) return;
    const btn=document.querySelector('#modal-body .btn.primary'); if(btn){ btn.disabled=true; btn.textContent='添加中…'; }
    try{ for(const pid of PICK_SET){ await api(`/media/albums/${encodeURIComponent(id)}/items`,{method:'POST',body:{photo_id:pid}}); } closeModal(); toast(`已添加 ${PICK_SET.size} 张照片`,'ok'); await phxLoadAlbum(); }catch(e){ showErr(e); if(btn){ btn.disabled=false; btn.textContent='添加所选'; } }
  };
  window.phxShareAlbum = async id => {
    try{
      const [shares,users,groups]=await Promise.all([api(`/media/albums/${encodeURIComponent(id)}/shares`),api('/users?page_size=200'),api('/groups')]);
      window._SHARE_TARGETS={users:users.items||[],groups:groups.items||[]};
      const sl=shares.items||[];
      modal('相册共享', `<div class="share-list">${sl.length?sl.map(s=>{ const name = s.subject_type==='user' ? ((window._SHARE_TARGETS.users.find(u=>u.id===s.subject_id)||{}).display_name||(window._SHARE_TARGETS.users.find(u=>u.id===s.subject_id)||{}).username||s.subject_id) : ((window._SHARE_TARGETS.groups.find(g=>g.id===s.subject_id)||{}).name||s.subject_id); return `<div class="share-row"><span>${s.subject_type==='user'?'用户':'用户组'} · ${esc(name)}</span><span class="sub">${s.permission==='edit'?'可编辑':'只读'}</span><button class="btn sm danger" onclick="phxRemoveAlbumShare(${js(id)},${js(s.id)})">移除</button></div>`; }).join(''):'<p class="sub">还没有共享成员。</p>'}</div><hr class="soft-line"><label>共享给</label><div class="form-row"><select id="phx-share-type" onchange="phxShareTypeChange()"><option value="user">用户</option><option value="group">用户组</option></select><select id="phx-share-subject">${(window._SHARE_TARGETS.users||[]).map(u=>`<option value="${esc(u.id)}">${esc(u.display_name||u.username)}</option>`).join('')}</select><select id="phx-share-perm"><option value="view">只读</option><option value="edit">可编辑</option></select></div><div class="form-actions"><button class="btn primary" onclick="phxAddAlbumShare(${js(id)})">添加共享</button></div>`);
    }catch(e){ showErr(e); }
  };
  window.phxShareTypeChange = () => {
    const type=field('phx-share-type'); const sel=document.getElementById('phx-share-subject'); if(!sel) return;
    const t=window._SHARE_TARGETS||{users:[],groups:[]}; const list=type==='group'?t.groups:t.users;
    sel.innerHTML=list.map(x=>`<option value="${esc(x.id)}">${esc(x.name||x.display_name||x.username||x.id)}</option>`).join('')||'<option value="">暂无可选对象</option>';
  };
  window.phxAddAlbumShare = async id => {
    const subject_type=field('phx-share-type'), subject_id=field('phx-share-subject'), permission=field('phx-share-perm');
    if(!subject_id) return toast('没有可共享的对象','err');
    try{ await api(`/media/albums/${encodeURIComponent(id)}/shares`,{method:'POST',body:{subject_type,subject_id,permission}}); toast('相册已共享','ok'); await phxShareAlbum(id); }catch(e){ showErr(e); }
  };
  window.phxRemoveAlbumShare = async (id,shareId) => {
    try{ await api(`/media/albums/${encodeURIComponent(id)}/shares/${encodeURIComponent(shareId)}`,{method:'DELETE'}); toast('已移除共享','ok'); await phxShareAlbum(id); }catch(e){ showErr(e); }
  };

  /* 人物 */
  async function phxLoadPeople(){
    const body=document.getElementById('phx-body'); if(!body) return;
    body.innerHTML='<div class="empty">正在识别人物…</div>';
    try{
      const r=await api('/media/people'); PH.people=r.items||[]; PH.loadedPeople=true;
      const head=`<div class="people-head card"><div><h3>人物聚类</h3><p class="sub">基于本机照片推理（${esc(r.engine||'local')}）；可重命名、合并或隐藏，原图保持不变。</p></div><button class="btn sm" onclick="aiIndexMedia()">${ico('i-sparkles')} 重建视觉索引</button></div>`;
      if(!PH.people.length){ body.innerHTML=head+emptyBlock('i-users','还没有人物聚类','先在「片源与设备」中扫描包含照片的媒体库，再运行本地视觉索引，人物会自动聚在一起。'); return; }
      body.innerHTML=head+`<div class="people-grid2">${PH.people.map(p=>`<article class="person-card card"><button class="person-cover" onclick="phxViewPerson(${js(p.name)})">${p.cover_photo_id?`<img loading="lazy" src="${streamOf(p.cover_photo_id)}" alt="${esc(p.name)}" onerror="this.remove()">`:''}<span class="person-cover-empty">${ico('i-user')}</span></button><div class="person-info"><b>${esc(p.name)}</b><span class="sub">${p.face_count||0} 张人脸${p.state==='hidden'?' · 已隐藏':''}</span><div class="row-actions"><button class="btn sm primary" onclick="phxViewPerson(${js(p.name)})">看照片</button><button class="btn sm" onclick="phxRenamePerson(${js(p.id)},${js(p.name)})">重命名</button><button class="btn sm" onclick="phxMergePerson(${js(p.id)},${js(p.name)})">合并</button><button class="btn sm danger" onclick="phxHidePerson(${js(p.id)},${js(p.name)})">${p.state==='hidden'?'恢复':'隐藏'}</button></div></div></article>`).join('')}</div>`;
    }catch(e){ body.innerHTML=emptyBlock('i-users','人物加载失败',e.message,'<button class="btn" onclick="phxLoadPeople()">重试</button>'); }
  }
  window.phxViewPerson = name => { PH.q=name||''; PH.filter='all'; PH.tab='timeline'; PH.items=[]; document.querySelectorAll('#phx-tabs .seg-btn').forEach(b=>b.classList.toggle('active',b.dataset.tab==='timeline')); phxLoad(); };
  window.phxPersonPhotos = window.phxViewPerson;
  window.phxRenamePerson = (id,name) => { modal('重命名人物', `<label>人物名称</label><input id="person-name" maxlength="64" value="${esc(name)}"><p class="sub">重命名会同步更新关联照片上的人物标签。</p><div class="form-actions"><button class="btn primary" onclick="phxDoRenamePerson(${js(id)})">保存</button></div>`); setTimeout(()=>{ const el=document.getElementById('person-name'); if(el){ el.focus(); el.select(); } },30); };
  window.phxDoRenamePerson = async id => {
    const name=field('person-name'); if(!name) return toast('请输入人物名称','err');
    try{ await api(`/media/people/${encodeURIComponent(id)}/rename`,{method:'POST',body:{name}}); closeModal(); toast('人物已重命名','ok'); phxLoadPeople(); }catch(e){ showErr(e); }
  };
  window.phxMergePerson = (id,name) => {
    const others=(PH.people||[]).filter(p=>p.id!==id && p.state!=='hidden');
    if(!others.length) return toast('没有其他可合并的人物','info');
    modal('合并人物', `<p class="sub">将「${esc(name)}」合并到另一个人物，原人物下的照片会归入目标人物。</p><label>合并到</label><select id="person-target">${others.map(p=>`<option value="${esc(p.id)}">${esc(p.name)}（${p.face_count||0} 张）</option>`).join('')}</select><div class="form-actions"><button class="btn primary" onclick="phxDoMergePerson(${js(id)})">确认合并</button></div>`);
  };
  window.phxDoMergePerson = async id => {
    const target=field('person-target'); if(!target) return;
    if(!await uiConfirm('确认将这两个人物合并？')) return;
    try{ await api('/media/people/merge',{method:'POST',body:{source_id:id,target_id:target}}); closeModal(); toast('人物已合并','ok'); phxLoadPeople(); }catch(e){ showErr(e); }
  };
  window.phxHidePerson = async (id,name) => {
    if(!await uiConfirm(`隐藏人物「${name}」？可随时恢复。`)) return;
    try{ await api(`/media/people/${encodeURIComponent(id)}/hide`,{method:'POST'}); toast('人物状态已更新','ok'); phxLoadPeople(); }catch(e){ showErr(e); }
  };

  /* 收藏 */
  async function phxLoadFavorites(){
    const body=document.getElementById('phx-body'); if(!body) return;
    body.innerHTML='<div class="empty">加载收藏…</div>';
    try{
      const r=await api('/media/photos?media_type=photo&favorite=1&page_size=200'); const items=cache(r.items||[]); PH.favItems=items;
      if(!items.length){ body.innerHTML=emptyBlock('i-star','还没有收藏的照片','在时光轴或查看器里点一下星标，喜欢的照片会出现在这里。','<button class="btn" onclick="phxViewPerson(\'\')">去时光轴</button>'); return; }
      body.innerHTML=`<div class="section-head"><div><h3>收藏照片</h3><p class="sub">${items.length} 张 · 星标照片集中回看</p></div></div>${gridHtml(items)}`;
    }catch(e){ body.innerHTML=emptyBlock('i-star','收藏加载失败',e.message,'<button class="btn" onclick="phxLoadFavorites()">重试</button>'); }
  }
  window.phxFavRefresh = () => { if(PH.tab==='favorites') phxLoadFavorites(); };

  /* 重复与相似项：仅移出索引，原文件保留 */
  window.showMediaDuplicates = async () => {
    modal('重复与相似媒体', `<p class="sub">按文件 SHA-256 与感知哈希检测。移出索引只删除数据库记录，原文件仍保留在数据集中。</p><div id="dup-body"><div class="empty">正在检测重复项…</div></div>`);
    try{
      const r=await api('/media/duplicates?threshold=90'); const exact=r.exact_groups||[], sim=r.similar_groups||[];
      const grp=(g,kind)=>`<div class="dup-group"><div class="dup-group-head"><span>${kind} · ${g.items.length} 项</span><span class="sub">建议保留：${esc((g.items.find(x=>x.id===g.suggested_keep)||{}).filename||'—')}</span></div><div class="dup-items-grid">${g.items.map(x=>`<div class="dup-item"><div class="dup-thumb"><img loading="lazy" src="${streamOf(x.id)}" alt="${esc(x.filename)}" onerror="this.remove()">${x.id===g.suggested_keep?tag('保留','ok'):''}</div><div class="dup-meta"><b title="${esc(x.filename)}">${esc(x.filename)}</b><span class="sub">${fmtSize(x.size_bytes)}${x.width&&x.height?` · ${x.width}×${x.height}`:''}${x.favorite?' · <svg class="nav-ico dup-star" aria-hidden="true"><use href="/icons.svg#i-star"></use></svg>':''}</span>${x.id!==g.suggested_keep?`<button class="btn sm danger" onclick="deindexMedia(${js(x.id)})">移出索引</button>`:''}</div></div>`).join('')}</div></div>`;
      const body=document.getElementById('dup-body');
      if(!exact.length&&!sim.length){ body.innerHTML=emptyBlock('i-check-circle','没有发现重复项','当前媒体索引里没有完全重复或高度相似的照片/视频。'); return; }
      body.innerHTML=`${exact.length?`<h4 class="dup-title">完全重复 <span class="sub">${exact.length} 组</span></h4>${exact.map(g=>grp(g,'完全重复')).join('')}`:''}${sim.length?`<h4 class="dup-title">相似画面 <span class="sub">${sim.length} 组</span></h4>${sim.map(g=>grp(g,'相似画面')).join('')}`:''}`;
    }catch(e){ const b=document.getElementById('dup-body'); if(b) b.innerHTML=emptyBlock('i-alert-triangle','检测失败',e.message,'<button class="btn" onclick="showMediaDuplicates()">重试</button>'); }
  };
  window.deindexMedia = async id => {
    if(!await uiConfirm('从媒体索引中移除该条目？原文件仍会保留在数据集目录中。')) return;
    try{ await api(`/media/photos/${encodeURIComponent(id)}`,{method:'DELETE'}); remCache([id]); PROG.delete(id); toast('已移出索引，原文件已保留','ok'); await showMediaDuplicates(); phxRefreshLight(); mmxRerender(); }catch(e){ showErr(e); }
  };

  /* 兼容旧入口 #/media 与 APP_MODE=app=media：统一回到独立影视应用 */
  VIEWS.media = async () => { if(typeof APP_MODE!=='undefined' && APP_MODE==='media'){ location.replace('/desktop?app=videos#/videos'); return; } if(typeof go==='function') go('videos'); };

  window.lmediaFavorite=lmediaFavorite; window.renderViewer=renderViewer;
  window.LMedia={C,PROG,cache,get,streamOf,transcodeOf,ico,fmt,fmtSize,clamp,arr,dateObj,dateShort,titleOf,kindText,resText,pct,debounce,openViewer,closeViewer,progOf,resumeOf,setProg,openApp,renderViewer,favorite:lmediaFavorite};
  window.closeViewer=closeViewer;
})();