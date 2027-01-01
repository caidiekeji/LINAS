/*!
 * LINAS 文件管理器 · 交互层
 *
 * 目标：对齐 fnOS「右键即管理」的桌面文件管理范式——
 *   ① 右键菜单   ② 多选 / 框选 / 批量   ③ 拖拽移动
 *   ④ 图标/列表视图切换 + 排序   ⑤ 详情预览面板   ⑥ 剪贴板（复制/剪切/粘贴）
 *
 * 全部行为规则集中在 fm-core.js（纯逻辑、可被 Node 回归测试覆盖），
 * 本文件只负责 DOM 渲染与事件绑定。
 */
(function () {
  'use strict';

  const C = window.FMCore;
  if (!C) { console.error('[fm] FMCore 未加载，文件管理器交互层禁用'); return; }

  const escHtml = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const attrJson = v => escHtml(JSON.stringify(v));
  const FMT = {
    bytes: (typeof fmtBytes === 'function') ? fmtBytes : (n) => String(n || 0),
    date: (typeof fmtDate === 'function') ? fmtDate : (s) => String(s || '—')
  };

  const LS = {
    get(k, d) { try { const v = localStorage.getItem('linas.fm.' + k); return v == null ? d : v; } catch (_) { return d; } },
    set(k, v) { try { localStorage.setItem('linas.fm.' + k, v); } catch (_) { /* 无痕模式等场景忽略 */ } }
  };

  const S = {
    view: LS.get('view', 'list'),
    sortKey: LS.get('sortKey', 'name'),
    sortDir: LS.get('sortDir', 'asc'),
    selected: new Set(),
    anchor: null,
    clipboard: null,
    detailPath: null,
    ds: '', path: '', items: [], readonly: false, search: null,
    mount: null, actions: {}, sorted: [], seq: 0
  };

  /* ---------------- 工具 ---------------- */

  function iconFor(item) {
    if (C.isDir(item)) return 'i-folder';
    if (item.kind === 'symlink') return 'i-link';
    const pv = C.previewKind(item);
    if (pv === 'image') return 'i-image';
    if (pv === 'text') return 'i-file-text';
    return 'i-file';
  }
  function selectedItems() { return S.sorted.filter(i => S.selected.has(i.path)); }
  function itemByPath(p) { return S.sorted.find(i => i.path === p) || null; }
  function contentUrl(path, inline) {
    return '/api/v1/files/content?dataset_id=' + encodeURIComponent(S.ds) + '&path=' + encodeURIComponent(path)
      + (inline ? '&inline=1' : '');
  }
  function isSearch() { return S.search !== null && S.search !== undefined && S.search !== ''; }
  function datasetName() { return (S.actions.datasetName && S.actions.datasetName()) || ''; }

  /* ---------------- 渲染 ---------------- */

  // 图标按钮：能图标化的一律图标化，文字只放在 title 与 aria-label 里，
  // 既保持桌面文件管理器的紧凑密度，又不丢无障碍名称。
  function ibtn(opts) {
    const attrs = opts.attrs || '';
    const cls = 'fm-ibtn' + (opts.active ? ' is-active' : '') + (opts.danger ? ' is-danger' : '') + (opts.always ? ' is-always' : '');
    return `<button class="${cls}"${attrs} title="${escHtml(opts.title)}" aria-label="${escHtml(opts.label || opts.title)}">` +
      `<svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#${opts.icon}"></use></svg></button>`;
  }
  function itext(text, title) {
    return `<button class="fm-itext" disabled title="${escHtml(title || text)}">${escHtml(text)}</button>`;
  }

  function breadcrumbHtml() {
    if (isSearch()) {
      return ibtn({ icon: 'i-arrow-left', title: '返回文件', attrs: ' onclick="FM.clearSearch()"' }) +
        `<span class="fm-crumb-cur">搜索：${escHtml(S.search)}</span>`;
    }
    const crumbs = S.path ? S.path.split('/') : [];
    let html = ibtn({ icon: 'i-home', title: '返回根目录', attrs: ` onclick="FM.go('')"` });
    if (!crumbs.length) return html + '<span class="fm-crumb-cur">根目录</span>';
    crumbs.forEach((c, i) => {
      html += `<svg class="fm-crumb-sep" aria-hidden="true"><use href="/icons.svg#i-chevron-right"></use></svg>`;
      const last = i === crumbs.length - 1;
      html += last
        ? `<span class="fm-crumb-cur">${escHtml(c)}</span>`
        : ibtn({ icon: '', title: c, label: c, attrs: ` onclick="FM.go(${attrJson(crumbs.slice(0, i + 1).join('/'))})"` });
    });
    return html;
  }

  function toolbarHtml() {
    const targetView = C.nextView(S.view);
    const targetDir = S.sortDir === 'asc' ? 'desc' : 'asc';
    const sortOpts = C.SORT_KEYS.map(k => `<option value="${k}" ${k === S.sortKey ? 'selected' : ''}>${C.SORT_LABEL[k]}</option>`).join('');
    return `<div class="toolbar fm-toolbar">
      <div class="crumb fm-crumb">${breadcrumbHtml()}</div>
      <div class="fm-search" role="search">
        <input id="fm-search" class="fm-search-input" aria-label="搜索当前数据集文件" placeholder="搜索文件" value="${escHtml(S.search == null ? '' : S.search)}" onkeydown="if(event.key==='Enter')FM.doSearch()">
        ${ibtn({ icon: 'i-search', title: '搜索', attrs: ' onclick="FM.doSearch()"' })}
      </div>
      <div class="fm-sort">
        <select id="fm-sort" class="fm-sort-select" aria-label="排序方式" onchange="FM.onSort(this.value)">${sortOpts}</select>
        ${ibtn({ icon: S.sortDir === 'asc' ? 'i-arrow-up' : 'i-arrow-down', title: '切换为' + (targetDir === 'asc' ? '升序' : '降序'), attrs: ' onclick="FM.toggleSortDir()"' })}
      </div>
      <div class="fm-toolbar-sub">
        ${ibtn({ icon: S.view === 'grid' ? 'i-list' : 'i-grid', title: '切换到' + C.viewLabel(targetView), attrs: ' onclick="FM.toggleView()"' })}
        ${ibtn({ icon: 'i-archive', title: '回收站', attrs: ` onclick="FM.goView('trash')"` })}
        ${ibtn({ icon: 'i-link', title: '分享链接', attrs: ` onclick="FM.goView('links')"` })}
        ${ibtn({ icon: 'i-inbox', title: '文件请求', attrs: ` onclick="FM.goView('requests')"` })}
      </div>
    </div>`;
  }

  function selbarHtml() {
    const n = S.selected.size;
    if (!n) return '';
    const clip = S.clipboard;
    return `<div class="fm-selbar">
      <span class="fm-sel-count">已选 ${n} 项</span>
      <span class="fm-sel-acts">
        ${ibtn({ icon: 'i-copy', title: '复制', attrs: ' data-act="copy" data-scope="selection"' })}
        ${ibtn({ icon: 'i-scissors', title: '剪切', attrs: ' data-act="cut" data-scope="selection"' })}
        ${ibtn({ icon: 'i-clipboard', title: '粘贴', attrs: ` data-act="paste" data-scope="current"${clip ? '' : ' disabled'}` })}
        ${ibtn({ icon: 'i-download', title: '下载', attrs: ' data-act="download" data-scope="selection"' })}
        ${ibtn({ icon: 'i-share', title: '共享链接', attrs: ' data-act="share" data-scope="selection"' })}
        ${ibtn({ icon: 'i-trash', title: '删除', danger: true, attrs: ' data-act="delete" data-scope="selection"' })}
      </span>
      <span class="fm-sel-clip">${clip ? (clip.mode === 'cut' ? '已剪切' : '已复制') : ''}</span>
      ${ibtn({ icon: 'i-x', title: '取消选择', attrs: ' data-act="clearSelection"' })}
    </div>`;
  }

  function itemHtml(item) {
    const sel = S.selected.has(item.path);
    const dir = C.isDir(item);
    // 列表视图用三列（名称 / 大小 / 修改时间）承载信息，列头可点排序；
    // 目录的大小没有意义，用占位符而不是编造数字。
    const sizeTxt = dir ? '—' : FMT.bytes(C.sizeOf(item));
    return `<div class="fm-item${sel ? ' is-selected' : ''}" data-path="${escHtml(item.path)}" data-kind="${escHtml(item.kind || 'other')}"
        draggable="true" tabindex="0" role="option" aria-selected="${sel ? 'true' : 'false'}" title="${escHtml(item.path)}">
      <span class="fm-check" aria-hidden="true"><svg class="nav-ico"><use href="/icons.svg#i-check"></use></svg></span>
      <span class="fm-ico"><svg class="file-ico" aria-hidden="true"><use href="/icons.svg#${iconFor(item)}"></use></svg></span>
      <span class="fm-name">${escHtml(item.name)}</span>
      <span class="fm-meta fm-size">${escHtml(sizeTxt)}</span>
      <span class="fm-meta fm-time">${escHtml(FMT.date(item.modified_at))}</span>
      ${ibtn({ icon: 'i-more-horizontal', title: '更多操作', always: true, attrs: ` data-act="more" data-path="${escHtml(item.path)}"` })}
    </div>`;
  }

  // 列头：与条目用同一套栅格，保证三列严格对齐；点击即切换该列排序
  function headHtml() {
    if (S.view !== 'list') return '';
    const mark = k => (S.sortKey === k ? (S.sortDir === 'asc' ? ' ↑' : ' ↓') : '');
    const cls = k => 'fm-h fm-h-' + k + (S.sortKey === k ? ' is-active' : '');
    return `<div class="fm-head">
      <span class="fm-h-blank"></span>
      <span class="fm-h-blank"></span>
      <span class="${cls('name')}" data-act="sort" data-key="name" role="button" tabindex="0">名称${mark('name')}</span>
      <span class="${cls('size')}" data-act="sort" data-key="size" role="button" tabindex="0">大小${mark('size')}</span>
      <span class="${cls('time')}" data-act="sort" data-key="modified_at" role="button" tabindex="0">修改时间${mark('modified_at')}</span>
      <span class="fm-h-blank"></span>
    </div>`;
  }

  function itemsHtml() {
    const list = S.sorted;
    if (!list.length) return '<div class="empty">此目录为空</div>';
    return headHtml() + list.map(itemHtml).join('');
  }

  function detailHtml() {
    const item = S.detailPath ? itemByPath(S.detailPath) : null;
    if (!item) return '';
    const pv = C.previewKind(item);
    let preview;
    if (pv === 'image') {
      preview = `<div class="fm-preview fm-preview-img"><img src="${escHtml(contentUrl(item.path, true))}" alt="${escHtml(item.name)}" loading="lazy"></div>`;
    } else if (pv === 'text') {
      preview = `<div class="fm-preview fm-preview-text" id="fm-preview-text" data-path="${escHtml(item.path)}"><span class="sub">正在读取…</span></div>`;
    } else {
      preview = `<div class="fm-preview fm-preview-none"><svg class="file-ico"><use href="/icons.svg#${iconFor(item)}"></use></svg><span class="sub">${C.isDir(item) ? '文件夹' : '此类型不支持预览'}</span></div>`;
    }
    return `<aside class="fm-detail" id="fm-detail">
      <div class="fm-detail-head">
        <div class="fm-detail-title" title="${escHtml(item.path)}">${escHtml(item.name)}</div>
        <button class="icon-btn" data-act="closeDetail" aria-label="关闭详情面板">✕</button>
      </div>
      <div class="fm-detail-body">
        ${preview}
        <div class="kv">
          <div class="k">类型</div><div>${escHtml(C.kindLabel(item))}</div>
          <div class="k">大小</div><div>${escHtml(FMT.bytes(C.sizeOf(item)))}</div>
          <div class="k">修改时间</div><div>${escHtml(FMT.date(item.modified_at))}</div>
          <div class="k">只读</div><div>${item.readonly ? '是' : '否'}</div>
          <div class="k">路径</div><div class="code fm-break">/${escHtml(item.path)}</div>
        </div>
        <div class="fm-detail-actions">
          ${C.isDir(item)
            ? ibtn({ icon: 'i-folder-open', title: '打开', attrs: ` data-act="open" data-path="${escHtml(item.path)}"` })
            : ibtn({ icon: 'i-download', title: '下载', attrs: ` data-act="download" data-path="${escHtml(item.path)}"` })}
          ${ibtn({ icon: 'i-share', title: '共享链接', attrs: ` data-act="share" data-path="${escHtml(item.path)}"` })}
          ${C.isDir(item) ? '' : ibtn({ icon: 'i-history', title: '版本历史', attrs: ` data-act="versions" data-path="${escHtml(item.path)}"` })}
          ${ibtn({ icon: 'i-edit', title: '重命名', attrs: ` data-act="rename" data-path="${escHtml(item.path)}"` })}
          ${ibtn({ icon: 'i-trash', title: '删除', danger: true, attrs: ` data-act="delete" data-path="${escHtml(item.path)}"` })}
        </div>
      </div>
    </aside>`;
  }

  function render() {
    if (!S.mount) return;
    S.sorted = C.sortItems(S.items, { key: S.sortKey, dir: S.sortDir });
    // 选中项若已不在当前目录（删除/移动/切换目录后），自动剔除，避免"幽灵选中"
    const visible = new Set(S.sorted.map(i => i.path));
    for (const p of Array.from(S.selected)) if (!visible.has(p)) S.selected.delete(p);
    if (S.detailPath && !visible.has(S.detailPath)) S.detailPath = null;

    S.mount.innerHTML = toolbarHtml() + selbarHtml() +
      `<div class="fm-main${S.detailPath ? ' has-detail' : ''}">
        <div class="fm-items fm-view-${S.view}" id="fm-items" role="listbox" aria-multiselectable="true">${itemsHtml()}</div>
        ${detailHtml()}
      </div>`;
    ensureBound();
    if (S.detailPath) loadTextPreview(S.detailPath);
  }

  // 事件用委托绑定在挂载点上，因此同一个挂载点只能绑定一次；
  // 否则每次重渲染都会叠加一层监听器，一次点击被处理多次。
  function ensureBound() {
    if (!S.mount || S.mount.__fmBound) return;
    bind(S.mount);
    S.mount.__fmBound = true;
  }

  function syncSelection() {
    const root = S.mount; if (!root) return;
    for (const el of root.querySelectorAll('.fm-item')) {
      const sel = S.selected.has(el.dataset.path);
      el.classList.toggle('is-selected', sel);
      el.setAttribute('aria-selected', sel ? 'true' : 'false');
    }
    const bar = root.querySelector('.fm-selbar');
    const tmp = document.createElement('div');
    tmp.innerHTML = selbarHtml();
    const fresh = tmp.firstElementChild;
    if (bar && fresh) bar.replaceWith(fresh);
    else if (!bar && fresh) {
      const main = root.querySelector('.fm-main');
      if (main) root.insertBefore(fresh, main);
    }
  }

  /* ---------------- 事件 ---------------- */

  let marquee = null;

  function bind(root) {
    root.addEventListener('click', onClick);
    root.addEventListener('dblclick', onDblClick);
    root.addEventListener('contextmenu', onContextMenu);
    root.addEventListener('keydown', onKeyDown);
    root.addEventListener('dragstart', onDragStart);
    root.addEventListener('dragend', onDragEnd);
    root.addEventListener('dragover', onDragOver);
    root.addEventListener('dragleave', onDragLeave);
    root.addEventListener('drop', onDrop);
    root.addEventListener('mousedown', onMouseDown);
  }

  function onClick(e) {
    const btn = e.target.closest('[data-act]');
    if (btn) {
      e.stopPropagation();
      const act = btn.dataset.act;
      const scope = btn.dataset.scope;
      if (act === 'sort') { FM.onSort(btn.dataset.key); return; }
      if (act === 'more') {
        // 行内"更多"只是右键菜单的快捷入口，菜单内容与右键完全一致
        const r = btn.getBoundingClientRect();
        const path = btn.dataset.path;
        if (!S.selected.has(path)) { S.selected = new Set([path]); S.anchor = path; syncSelection(); }
        openMenu(r.left - 180, r.bottom + 4, path);
        return;
      }
      if (act === 'clearSelection') { S.selected.clear(); S.anchor = null; syncSelection(); return; }
      if (act === 'closeDetail') { S.detailPath = null; render(); return; }
      if (scope === 'selection') { doAction(act, null, 'selection'); return; }
      if (scope === 'current') { doAction(act, null, 'current'); return; }
      doAction(act, btn.dataset.path, 'single');
      return;
    }
    const item = e.target.closest('.fm-item');
    if (item) {
      const st = C.applyClick({ selected: S.selected, anchor: S.anchor }, {
        items: S.sorted, path: item.dataset.path, ctrl: e.ctrlKey || e.metaKey, shift: e.shiftKey
      });
      S.selected = st.selected; S.anchor = st.anchor;
      syncSelection();
      return;
    }
    if (e.target.closest('#fm-items')) {
      S.selected.clear(); S.anchor = null; syncSelection();
    }
  }

  function onDblClick(e) {
    const item = e.target.closest('.fm-item');
    if (!item) return;
    openItem(item.dataset.path);
  }

  function onKeyDown(e) {
    const item = e.target.closest && e.target.closest('.fm-item');
    if (!item) {
      if (e.key === 'Escape') { closeMenu(); if (S.detailPath) { S.detailPath = null; render(); } }
      return;
    }
    if (e.key === 'Enter') { e.preventDefault(); openItem(item.dataset.path); }
    else if (e.key === ' ') { e.preventDefault(); doAction('rename', item.dataset.path, 'single'); }
    else if (e.key === 'Delete') { e.preventDefault(); doAction('delete', item.dataset.path, 'single'); }
    else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      const idx = S.sorted.findIndex(i => i.path === item.dataset.path);
      const next = S.sorted[idx + (e.key === 'ArrowDown' ? 1 : -1)];
      if (next) {
        const st = C.applyClick({ selected: S.selected, anchor: S.anchor }, {
          items: S.sorted, path: next.path, ctrl: e.ctrlKey || e.metaKey, shift: e.shiftKey
        });
        S.selected = st.selected; S.anchor = st.anchor; syncSelection();
        const el = S.mount.querySelector('.fm-item[data-path="' + CSS.escape(next.path) + '"]');
        if (el) el.focus();
      }
    } else if (e.key === 'Escape') { closeMenu(); }
  }

  function onContextMenu(e) {
    const item = e.target.closest('.fm-item');
    if (!item) {
      // 空白处右键：给出目录级菜单（新建文件夹 / 粘贴 / 全选 / 视图 / 刷新）
      if (!e.target.closest('#fm-items')) { closeMenu(); return; }
      e.preventDefault();
      openMenu(e.clientX, e.clientY, null, true);
      return;
    }
    e.preventDefault();
    const path = item.dataset.path;
    // 右键未选中的条目时，先把选择切到该条目（与桌面文件管理器一致）
    if (!S.selected.has(path)) {
      S.selected = new Set([path]); S.anchor = path; syncSelection();
    }
    openMenu(e.clientX, e.clientY, path);
  }

  function onMouseDown(e) {
    const host = e.target.closest('#fm-items');
    if (!host || e.target.closest('.fm-item')) return;
    if (e.button !== 0) return;
    marquee = { x0: e.clientX, y0: e.clientY, x1: e.clientX, y1: e.clientY, box: null };
    const box = document.createElement('div');
    box.className = 'fm-marquee';
    document.body.appendChild(box);
    marquee.box = box;
    const move = ev => {
      if (!marquee) return;
      marquee.x1 = ev.clientX; marquee.y1 = ev.clientY;
      const l = Math.min(marquee.x0, marquee.x1), t = Math.min(marquee.y0, marquee.y1);
      const w = Math.abs(marquee.x1 - marquee.x0), h = Math.abs(marquee.y1 - marquee.y0);
      box.style.left = l + 'px'; box.style.top = t + 'px';
      box.style.width = w + 'px'; box.style.height = h + 'px';
    };
    const up = ev => {
      document.removeEventListener('mousemove', move);
      document.removeEventListener('mouseup', up);
      if (!marquee) return;
      const l = Math.min(marquee.x0, marquee.x1), t = Math.min(marquee.y0, marquee.y1);
      const r = Math.max(marquee.x0, marquee.x1), b = Math.max(marquee.y0, marquee.y1);
      if (r - l > 4 || b - t > 4) {
        const picked = new Set();
        for (const el of S.mount.querySelectorAll('.fm-item')) {
          const rect = el.getBoundingClientRect();
          if (rect.right > l && rect.left < r && rect.bottom > t && rect.top < b) picked.add(el.dataset.path);
        }
        if (picked.size) { S.selected = picked; S.anchor = Array.from(picked)[0]; syncSelection(); }
      }
      if (marquee.box) marquee.box.remove();
      marquee = null;
    };
    document.addEventListener('mousemove', move);
    document.addEventListener('mouseup', up);
  }

  /* ---------------- 拖拽 ---------------- */

  function onDragStart(e) {
    const item = e.target.closest('.fm-item');
    if (!item) return;
    const path = item.dataset.path;
    if (!S.selected.has(path)) { S.selected = new Set([path]); S.anchor = path; syncSelection(); }
    const paths = Array.from(S.selected);
    e.dataTransfer.effectAllowed = 'move';
    try { e.dataTransfer.setData('text/plain', JSON.stringify({ paths, ds: S.ds })); } catch (_) { /* IE 兼容 */ }
    e.dataTransfer.setData('application/x-linas-files', JSON.stringify({ paths, ds: S.ds }));
  }
  function onDragEnd() { clearDropMarks(); }

  function onDragOver(e) {
    const item = e.target.closest('.fm-item');
    const host = e.target.closest('#fm-items');
    if (!item && !host) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = 'move';
    clearDropMarks();
    if (item && item.dataset.kind === 'directory') item.classList.add('fm-drop-target');
    else if (host) host.classList.add('fm-drop-bg');
  }
  function onDragLeave(e) {
    const item = e.target.closest('.fm-item');
    if (item && !item.contains(e.relatedTarget)) item.classList.remove('fm-drop-target');
  }
  function onDrop(e) {
    const item = e.target.closest('.fm-item');
    const host = e.target.closest('#fm-items');
    if (!item && !host) return;
    e.preventDefault();
    clearDropMarks();
    let payload = null;
    try { payload = JSON.parse(e.dataTransfer.getData('application/x-linas-files')); } catch (_) { /* ignore */ }
    if (!payload || !payload.paths || !payload.paths.length) return;
    const targetDir = item && item.dataset.kind === 'directory' ? item.dataset.path : S.path;
    movePaths(payload.paths, targetDir);
  }
  function clearDropMarks() {
    if (!S.mount) return;
    for (const el of S.mount.querySelectorAll('.fm-drop-target,.fm-drop-bg')) el.classList.remove('fm-drop-target', 'fm-drop-bg');
  }

  /* ---------------- 右键菜单 ---------------- */

  let menuEl = null;

  function closeMenu() {
    if (menuEl) { menuEl.remove(); menuEl = null; }
    document.removeEventListener('mousedown', onDocDown, true);
    document.removeEventListener('keydown', onMenuKey, true);
  }
  function onDocDown(e) { if (menuEl && !menuEl.contains(e.target)) closeMenu(); }
  function onMenuKey(e) { if (e.key === 'Escape') { e.stopPropagation(); closeMenu(); } }

  function openMenu(x, y, path, background) {
    closeMenu();
    const items = selectedItems();
    const multi = items.length > 1;
    const target = path ? itemByPath(path) : null;
    const spec = C.buildMenu({
      multi, isDir: C.isDir(target), readonly: S.readonly,
      hasClipboard: C.clipHas(S.clipboard), clipboardMode: S.clipboard ? S.clipboard.mode : '',
      background: !!background, view: S.view
    });
    menuEl = document.createElement('div');
    menuEl.className = 'fm-menu';
    menuEl.setAttribute('role', 'menu');
    menuEl.innerHTML = spec.map(m => {
      if (m.divider) return '<div class="fm-menu-sep" role="separator"></div>';
      return `<button class="fm-menu-item${m.danger ? ' is-danger' : ''}" role="menuitem" data-act="${escHtml(m.id)}"${m.disabled ? ' disabled' : ''} title="${escHtml(m.hint || m.label)}">
        <svg class="nav-ico" aria-hidden="true"><use href="/icons.svg#${escHtml(m.icon || 'i-more-horizontal')}"></use></svg>
        <span>${escHtml(m.label)}</span></button>`;
    }).join('');
    document.body.appendChild(menuEl);
    const rect = menuEl.getBoundingClientRect();
    const left = Math.min(x, window.innerWidth - rect.width - 8);
    const top = Math.min(y, window.innerHeight - rect.height - 8);
    menuEl.style.left = Math.max(4, left) + 'px';
    menuEl.style.top = Math.max(4, top) + 'px';
    menuEl.addEventListener('click', e => {
      const b = e.target.closest('[data-act]');
      if (!b || b.disabled) return;
      closeMenu();
      doAction(b.dataset.act, path, multi ? 'selection' : 'single');
    });
    // 在菜单上再右键：直接收起。不在 document 上挂 contextmenu 监听，
    // 因为那会在同一次右键事件的分发过程中被触发，把刚打开的菜单立刻关掉。
    menuEl.addEventListener('contextmenu', e => { e.preventDefault(); closeMenu(); });
    // 用 mousedown 做"点击空白处关闭"：右键的完整事件序是 mousedown → contextmenu，
    // mousedown 早于菜单打开，不存在竞态。
    document.addEventListener('mousedown', onDocDown, true);
    document.addEventListener('keydown', onMenuKey, true);
  }

  /* ---------------- 动作 ---------------- */

  async function doAction(action, path, scope) {
    const sel = selectedItems();
    let targets = [];
    if (scope === 'selection') targets = sel;
    else if (path) { const it = itemByPath(path); if (it) targets = [it]; }
    else if (scope === 'current') targets = [];

    switch (action) {
      case 'open': if (path) openItem(path); break;
      case 'download': await downloadTargets(targets); break;
      case 'copy': setClipboard('copy', targets); break;
      case 'cut': setClipboard('cut', targets); break;
      case 'paste': await pasteInto(scope === 'current' ? S.path : (path || S.path)); break;
      case 'rename': await renameOne(targets[0]); break;
      case 'share': await shareTargets(targets); break;
      case 'versions': await showVersions(targets[0]); break;
      case 'createVersion': await createVersion(targets[0]); break;
      case 'copyTo': await copyMoveTo('copy', targets); break;
      case 'moveTo': await copyMoveTo('move', targets); break;
      case 'delete': await deleteTargets(targets); break;
      case 'newFolder': await newFolder(scope === 'current' ? S.path : (path || S.path)); break;
      case 'selectAll': { const st = C.selectAll({ selected: S.selected, anchor: S.anchor }, S.sorted); S.selected = st.selected; syncSelection(); break; }
      case 'toggleView': FM.toggleView(); break;
      case 'refresh': refresh(); break;
    }
  }

  async function newFolder(targetDir) {
    const name = await promptText('新建文件夹', '名称', '');
    if (!name) return;
    try {
      await api('/files/mkdir', { method: 'POST', body: { dataset_id: S.ds, path: C.normPath(targetDir), name } });
      toast('已创建', 'ok'); refresh();
    } catch (e) { showErr(e); }
  }

  function openItem(path) {
    const item = itemByPath(path);
    if (!item) return;
    if (C.isDir(item)) { S.selected.clear(); S.anchor = null; go(path); return; }
    S.detailPath = path; render();
  }

  function go(path) {
    if (S.actions.navigate) S.actions.navigate(path);
    else { S.path = path; S.selected.clear(); render(); }
  }

  function setClipboard(mode, targets) {
    if (!targets.length) return;
    S.clipboard = C.clipSet(mode, S.ds, targets.map(t => t.path));
    toast(mode === 'cut' ? `已剪切 ${targets.length} 项` : `已复制 ${targets.length} 项`, 'ok');
    render();
  }

  async function downloadTargets(targets) {
    if (!targets.length) return;
    for (const t of targets) {
      if (C.isDir(t)) { window.location.href = '/api/v1/files/archive?dataset_id=' + encodeURIComponent(S.ds) + '&path=' + encodeURIComponent(t.path); }
      else {
        const a = document.createElement('a');
        a.href = contentUrl(t.path); a.download = t.name; a.rel = 'noopener';
        document.body.appendChild(a); a.click(); a.remove();
      }
      await new Promise(r => setTimeout(r, 120));
    }
  }

  // 目标同名冲突时的自动改名重试：后端对"目标已存在"返回 409，
  // 前端不应该把一次粘贴变成整批失败——按 fnOS 的做法自动加序号改名。
  const CONFLICT_RE = /已存在|同名|冲突|conflict/i;
  async function transfer(op, from, to, overwrite) {
    const dir = C.parentPath(to), name = C.baseName(to);
    let candidate = to;
    for (let i = 0; i < 20; i++) {
      try {
        await api('/files/' + op, { method: 'POST', body: { dataset_id: S.ds, from, to: candidate, overwrite: !!overwrite } });
        return candidate;
      } catch (e) {
        const msg = String((e && e.message) || '');
        if (overwrite || !CONFLICT_RE.test(msg) || i >= 19) throw e;
        candidate = C.joinPath(dir, C.bumpName(name, i + 1));
      }
    }
    return null;
  }

  async function pasteInto(targetDir) {
    if (!C.clipHas(S.clipboard)) { toast('剪贴板为空', 'err'); return; }
    const existing = S.sorted.filter(i => C.parentPath(i.path) === C.normPath(targetDir)).map(i => i.path);
    const plan = C.planPaste(S.clipboard, targetDir, existing);
    if (!plan.ok) { toast(plan.reason || '无法粘贴', 'err'); return; }
    let ok = 0, fail = 0;
    for (const op of plan.ops) {
      try {
        await transfer(op.op, op.from, op.to, false);
        ok++;
      } catch (e) { fail++; console.warn('[fm] ' + op.op + ' 失败', op, e); }
    }
    if (S.clipboard && S.clipboard.mode === 'cut') S.clipboard = null;
    toast(ok ? `已粘贴 ${ok} 项` + (fail ? `，${fail} 项失败` : '') : '粘贴失败', fail ? 'err' : 'ok');
    refresh();
  }

  async function renameOne(item) {
    if (!item) return;
    const name = await promptText('重命名', '新名称', item.name);
    if (!name || name === item.name) return;
    const parent = C.parentPath(item.path);
    const to = C.joinPath(parent, name);
    try {
      await api('/files/move', { method: 'POST', body: { dataset_id: S.ds, from: item.path, to, overwrite: false } });
      toast('已重命名', 'ok'); refresh();
    } catch (e) { showErr(e); }
  }

  async function shareTargets(targets) {
    if (!targets.length) return;
    const item = targets[0];
    const multi = targets.length > 1;
    const path = item.path;
    const html = `<p class="sub">${multi ? '将为所选的第一项创建外链，多项请分别创建。' : ''}为 <b>${escHtml(path)}</b> 创建分享链接。</p>
      <label>权限</label><select id="sh-up"><option value="0">仅下载</option><option value="1">允许上传</option></select>
      <label>下载次数上限（0 不限）</label><input id="sh-max" type="number" min="0" value="0">
      <div class="form-actions"><button class="btn primary" onclick="FM.doShare(${attrJson(path)})">生成链接</button></div>`;
    modal('创建分享链接', html);
  }

  async function doShare(path) {
    const allowUpload = (typeof field === 'function' ? field('sh-up') : '') === '1';
    const max = Number((typeof field === 'function' ? field('sh-max') : '') || 0) || null;
    try {
      const body = { dataset_id: S.ds, subpath: path, allow_upload: allowUpload, max_downloads: max };
      const r = await api('/shares/links', { method: 'POST', body });
      closeModal();
      modal('分享链接已创建', `<p>链接：<a href="/s/${escHtml(r.token)}" target="_blank">${escHtml(location.origin)}/s/${escHtml(r.token)}</a></p><div class="form-actions"><button class="btn primary" onclick="closeModal()">完成</button></div>`);
    } catch (e) { showErr(e); }
  }

  function resolveItem(x) {
    if (!x) return null;
    if (typeof x === 'string') return itemByPath(x);
    return x.path ? x : null;
  }

  async function showVersions(itemOrPath) {
    const item = resolveItem(itemOrPath);
    if (!item) return;
    try {
      const r = await api('/files/versions?dataset_id=' + encodeURIComponent(S.ds) + '&path=' + encodeURIComponent(item.path));
      const items = r.items || [];
      const rows = items.map(v => [
        'v' + v.version,
        FMT.bytes(v.size_bytes),
        (v.sha256 || '').slice(0, 12),
        escHtml(v.created_by || '-'),
        FMT.date(v.created_at),
        `<button class="btn sm" onclick="FM.restoreVersion(${attrJson(v.id)})">恢复</button>`
      ]).join('');
      modal('版本历史 · ' + (item.name || C.baseName(item.path)),
        `<div class="toolbar"><button class="btn sm primary" onclick="FM.createVersion(${attrJson(item.path)})">创建当前版本快照</button></div>` +
        (items.length
          ? `<div class="table-wrap"><table class="tbl"><thead><tr><th>版本</th><th>大小</th><th>SHA256</th><th>创建者</th><th>时间</th><th>操作</th></tr></thead><tbody>${rows}</tbody></table></div>`
          : '<div class="empty">该文件还没有版本快照</div>'));
    } catch (e) { showErr(e); }
  }

  async function createVersion(itemOrPath) {
    const item = resolveItem(itemOrPath);
    const path = item ? item.path : null;
    if (!path) return;
    try {
      await api('/files/versions', { method: 'POST', body: { dataset_id: S.ds, path } });
      toast('已创建版本快照', 'ok');
      showVersions(item);
    } catch (e) { showErr(e); }
  }

  async function restoreVersion(id) {
    if (!await uiConfirm('恢复该版本？当前内容将被覆盖。')) return;
    try {
      await api('/files/versions/' + encodeURIComponent(id) + '/restore', { method: 'POST', body: {} });
      closeModal(); toast('已恢复到所选版本', 'ok'); refresh();
    } catch (e) { showErr(e); }
  }

  async function copyMoveTo(op, targets) {
    if (!targets.length) return;
    const first = targets[0];
    const html = `<p class="sub">${op === 'copy' ? '复制' : '移动'} <b>${targets.length}</b> 项到目标目录（相对数据集根）。</p>
      <label>目标目录</label><input id="cm-dest" value="${escHtml(C.parentPath(first.path))}" placeholder="例如 docs/备份">
      <label class="acc-check"><input id="cm-over" type="checkbox"><span>目标已存在时覆盖</span></label>
      <div class="form-actions"><button class="btn primary" onclick="FM.doCopyMove(${attrJson(op)},${attrJson(targets.map(t => t.path))})">开始</button></div>`;
    modal(op === 'copy' ? '复制到…' : '移动到…', html);
  }

  async function doCopyMove(op, paths) {
    const dest = (typeof field === 'function' ? field('cm-dest') : '').trim();
    if (!dest) { toast('请填写目标目录', 'err'); return; }
    const overwrite = typeof checked === 'function' ? checked('cm-over') : false;
    let ok = 0, fail = 0;
    for (const from of paths) {
      const to = C.joinPath(dest, C.baseName(from));
      try {
        await transfer(op, from, to, overwrite);
        ok++;
      } catch (e) { fail++; console.warn('[fm] ' + op + ' 失败', from, e); }
    }
    closeModal();
    toast(ok ? `已${op === 'copy' ? '复制' : '移动'} ${ok} 项` + (fail ? `，${fail} 项失败` : '') : '操作失败', fail ? 'err' : 'ok');
    refresh();
  }

  async function movePaths(paths, targetDir) {
    const plan = C.planPaste({ mode: 'cut', datasetId: S.ds, paths }, targetDir, []);
    if (!plan.ok) { toast(plan.reason || '无法移动', 'err'); return; }
    let ok = 0, fail = 0;
    for (const op of plan.ops) {
      try {
        await transfer('move', op.from, op.to, false);
        ok++;
      } catch (e) { fail++; console.warn('[fm] move 失败', op, e); }
    }
    toast(ok ? `已移动 ${ok} 项` + (fail ? `，${fail} 项失败` : '') : '移动失败', fail ? 'err' : 'ok');
    refresh();
  }

  async function deleteTargets(targets) {
    if (!targets.length) return;
    const label = targets.length === 1 ? '“' + targets[0].name + '”' : `所选 ${targets.length} 项`;
    if (!await uiConfirm('确定删除 ' + label + '？文件将移入回收站。')) return;
    let ok = 0, fail = 0;
    for (const t of targets) {
      try {
        await api('/files/delete', { method: 'POST', body: { dataset_id: S.ds, path: t.path } });
        ok++;
      } catch (e) { fail++; console.warn('[fm] delete 失败', t, e); }
    }
    toast(ok ? `已删除 ${ok} 项` + (fail ? `，${fail} 项失败` : '') : '删除失败', fail ? 'err' : 'ok');
    refresh();
  }

  async function loadTextPreview(path) {
    const host = document.getElementById('fm-preview-text');
    if (!host || host.dataset.path !== path) return;
    try {
      const res = await fetch(contentUrl(path, true), { credentials: 'same-origin' });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const text = (await res.text()).slice(0, 64 * 1024);
      host.textContent = text;
      host.classList.add('is-loaded');
    } catch (e) {
      host.innerHTML = '<span class="sub">预览不可用</span>';
    }
  }

  async function promptText(title, label, value) {
    return new Promise(resolve => {
      modal(title, `<label>${escHtml(label)}</label><input id="fm-prompt" value="${escHtml(value || '')}">
        <div class="form-actions"><button class="btn primary" onclick="FM.resolvePrompt(true)">确定</button><button class="btn" onclick="FM.resolvePrompt(false)">取消</button></div>`);
      window.FM._promptResolve = (ok) => {
        const v = ok ? ((typeof field === 'function' ? field('fm-prompt') : '') || '').trim() : null;
        closeModal();
        resolve(v);
      };
      setTimeout(() => { const el = document.getElementById('fm-prompt'); if (el) { el.focus(); el.select(); } }, 30);
    });
  }

  /* ---------------- 对外接口 ---------------- */

  const FM = {
    S,
    mount(opts) {
      const changedDir = S.path !== (opts.path || '') || S.ds !== opts.ds;
      S.ds = opts.ds; S.path = opts.path || ''; S.items = opts.items || [];
      S.readonly = !!opts.readonly; S.search = (opts.search === undefined ? null : opts.search);
      S.actions = opts.actions || S.actions;
      S.mount = opts.mount;
      if (changedDir) { S.selected.clear(); S.anchor = null; S.detailPath = null; }
      render();
    },
    go(path) { go(path); },
    goView(v) { if (S.actions.setView) S.actions.setView(v); },
    clearSearch() { if (S.actions.search) S.actions.search(''); },
    doSearch() { const el = document.getElementById('fm-search'); if (S.actions.search) S.actions.search(el ? el.value.trim() : ''); },
    onSort(key) {
      const st = C.nextSort(S.sortKey, S.sortDir, key);
      S.sortKey = st.key; S.sortDir = st.dir;
      LS.set('sortKey', st.key); LS.set('sortDir', st.dir);
      render();
    },
    toggleSortDir() {
      S.sortDir = S.sortDir === 'asc' ? 'desc' : 'asc';
      LS.set('sortDir', S.sortDir); render();
    },
    toggleView() {
      S.view = C.nextView(S.view);
      LS.set('view', S.view); render();
    },
    doShare(path) { return doShare(path); },
    showVersions(path) { return showVersions(path); },
    createVersion(path) { return createVersion(path); },
    restoreVersion(id) { return restoreVersion(id); },
    doCopyMove(op, paths) { return doCopyMove(op, paths); },
    resolvePrompt(ok) { if (window.FM._promptResolve) window.FM._promptResolve(ok); },
    refresh() { refresh(); }
  };

  function refresh() {
    if (S.actions.refresh) S.actions.refresh();
    else render();
  }

  window.FM = FM;
})();
