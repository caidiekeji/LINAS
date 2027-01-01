/*!
 * LINAS 文件管理器 · 交互内核（纯逻辑，无 DOM 依赖）
 *
 * 设计意图：文件管理器的"手感"（排序、选择语义、剪贴板行为、右键菜单内容、
 * 粘贴冲突处理）才是 fnOS 对标的真正差距所在，而这些行为如果只写在事件回调里，
 * 就只有人工点击才能验证。这里把它们抽成纯函数：
 *   - 浏览器端通过 window.FMCore 使用；
 *   - Node 端通过 require() 使用，由 frontend/tests/fm-core.test.js 做回归门禁。
 *
 * 约定：本文件不得引用 document / window / localStorage 等浏览器对象。
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.FMCore = factory();
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const KIND_LABEL = { directory: '文件夹', file: '文件', symlink: '符号链接', other: '其他' };
  const SORT_KEYS = ['name', 'size', 'modified_at'];
  const SORT_LABEL = { name: '名称', size: '大小', modified_at: '修改时间' };
  const VIEW_MODES = ['list', 'grid'];

  const IMAGE_EXT = ['png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'svg', 'avif', 'heic', 'ico', 'jfif'];
  const TEXT_EXT = [
    'txt', 'md', 'markdown', 'json', 'yaml', 'yml', 'toml', 'ini', 'conf', 'cfg', 'log', 'csv', 'tsv',
    'xml', 'html', 'htm', 'css', 'js', 'mjs', 'cjs', 'jsx', 'ts', 'tsx', 'rs', 'py', 'sh', 'bash', 'zsh',
    'go', 'java', 'kt', 'c', 'h', 'cpp', 'hpp', 'cs', 'rb', 'php', 'swift', 'sql', 'env', 'properties',
    'gitignore', 'dockerfile', 'makefile', 'lock'
  ];

  /* ---------- 路径工具 ---------- */

  function normPath(p) { return String(p == null ? '' : p).replace(/^\/+/, '').replace(/\/+$/, ''); }
  function baseName(p) { const s = normPath(p); const i = s.lastIndexOf('/'); return i >= 0 ? s.slice(i + 1) : s; }
  function parentPath(p) { const s = normPath(p); const i = s.lastIndexOf('/'); return i < 0 ? '' : s.slice(0, i); }
  function joinPath(dir, name) { const d = normPath(dir); return d ? d + '/' + name : String(name || ''); }
  function extOf(name) {
    const s = String(name || '');
    const i = s.lastIndexOf('.');
    if (i <= 0) return '';
    const e = s.slice(i + 1).toLowerCase();
    return /^[a-z0-9]{1,8}$/.test(e) ? e : '';
  }
  function isSameOrUnder(child, parent) {
    const c = normPath(child), p = normPath(parent);
    if (!p) return true;
    return c === p || c.startsWith(p + '/');
  }

  /* ---------- 条目语义 ---------- */

  function kindOf(item) { return item && item.kind ? String(item.kind) : 'other'; }
  function isDir(item) { return kindOf(item) === 'directory'; }
  function kindLabel(item) { return KIND_LABEL[kindOf(item)] || KIND_LABEL.other; }
  function previewKind(item) {
    if (!item || isDir(item)) return 'none';
    const e = extOf(item.name);
    if (IMAGE_EXT.includes(e)) return 'image';
    if (TEXT_EXT.includes(e)) return 'text';
    return 'none';
  }
  function sizeOf(item) { return item && item.kind === 'directory' ? 0 : Number(item && item.size) || 0; }

  /* ---------- 排序 ---------- */

  // 目录恒在文件之前（与后端 list_dir 的默认顺序一致），升降序只作用于同层内容。
  function sortItems(items, opts) {
    const o = opts || {};
    const key = SORT_KEYS.indexOf(o.key) >= 0 ? o.key : 'name';
    const dir = o.dir === 'desc' ? -1 : 1;
    const dirs = [], files = [];
    for (const it of items || []) (isDir(it) ? dirs : files).push(it);
    const nameCmp = (a, b) => String((a && a.name) || '')
      .localeCompare(String((b && b.name) || ''), 'zh-Hans-CN', { numeric: true, sensitivity: 'base' });
    const cmp = (a, b) => {
      let r = 0;
      if (key === 'size') r = sizeOf(a) - sizeOf(b);
      else if (key === 'modified_at') r = (Date.parse(a && a.modified_at) || 0) - (Date.parse(b && b.modified_at) || 0);
      else r = nameCmp(a, b);
      if (r !== 0) return r * dir;
      // 次级排序恒为名称升序：切换排序列时，目录之间的相对顺序不应跟着翻转，
      // 否则"按大小排序"会让文件夹顺序莫名其妙地倒过来。
      return key === 'name' ? 0 : nameCmp(a, b);
    };
    dirs.sort(cmp); files.sort(cmp);
    return dirs.concat(files);
  }

  function nextSort(currentKey, currentDir, wanted) {
    // 首次点击某列：名称升序 / 大小与时间降序（大文件与最近修改优先，更符合直觉）。
    if (!wanted || wanted === currentKey) {
      if (currentKey === 'size' || currentKey === 'modified_at') return { key: currentKey, dir: currentDir === 'desc' ? 'asc' : 'desc' };
      return { key: currentKey, dir: currentDir === 'asc' ? 'desc' : 'asc' };
    }
    return { key: wanted, dir: (wanted === 'size' || wanted === 'modified_at') ? 'desc' : 'asc' };
  }

  /* ---------- 选择语义 ---------- */

  function toggleIn(set, path) {
    const s = new Set(set || []);
    if (s.has(path)) s.delete(path); else s.add(path);
    return s;
  }

  function selectRange(paths, fromPath, toPath) {
    const list = paths || [];
    const a = list.indexOf(fromPath), b = list.indexOf(toPath);
    if (a < 0 || b < 0) return toPath == null ? [] : [toPath];
    const lo = Math.min(a, b), hi = Math.max(a, b);
    return list.slice(lo, hi + 1);
  }

  /**
   * 统一的点击选择语义：
   *   - 普通点击：单选并把锚点移到该条目
   *   - Ctrl/Cmd 点击：切换该条目，不清空其它
   *   - Shift 点击：从锚点连续选择到目标条目
   */
  function applyClick(state, opts) {
    const o = opts || {};
    const paths = (o.items || []).map((i) => i.path);
    const prev = (state && state.selected) || new Set();
    let selected = new Set(prev);
    let anchor = (state && state.anchor) || null;
    const path = o.path;

    if (o.shift && anchor) {
      if (!o.ctrl) selected = new Set();
      for (const p of selectRange(paths, anchor, path)) selected.add(p);
    } else if (o.ctrl) {
      selected = toggleIn(selected, path);
      anchor = path;
    } else {
      selected = new Set([path]);
      anchor = path;
    }
    return { selected, anchor };
  }

  function selectAll(state, items) {
    const selected = new Set((state && state.selected) || []);
    for (const it of items || []) selected.add(it.path);
    return { selected, anchor: (state && state.anchor) || null };
  }

  /* ---------- 剪贴板 ---------- */

  function clipSet(mode, datasetId, paths) {
    return { mode: mode === 'cut' ? 'cut' : 'copy', datasetId: datasetId || '', paths: (paths || []).slice() };
  }
  function clipHas(c) { return !!(c && c.paths && c.paths.length); }
  function clipIsCut(c) { return !!(c && c.mode === 'cut'); }
  function clipPaths(c) { return c && c.paths ? c.paths.slice() : []; }

  function bumpName(name, i) {
    const s = String(name || '');
    const dot = s.lastIndexOf('.');
    if (dot > 0) return s.slice(0, dot) + ' (' + i + ')' + s.slice(dot);
    return s + ' (' + i + ')';
  }

  /**
   * 规划一次粘贴。
   *   - 剪切到同一目录视为无操作（跳过），不做无意义的自移动。
   *   - 复制到同一目录时，源文件本身占用目标名，必须改名，否则会自我覆盖。
   *   - 目标已存在时自动改名 "name (1).ext"，不静默覆盖。
   *   - 目标位于源内部时拒绝（与后端 copy/move 的自校验一致）。
   */
  function planPaste(clip, targetDir, existingPaths) {
    if (!clipHas(clip)) return { ok: false, reason: '剪贴板为空', ops: [] };
    const dir = normPath(targetDir);
    const used = new Set((existingPaths || []).map(normPath));
    const ops = [];
    for (const src of clipPaths(clip)) {
      const srcDir = normPath(parentPath(src));
      if (clipIsCut(clip) && srcDir === dir) continue;
      if (isSameOrUnder(dir, src)) return { ok: false, reason: '不能粘贴到自身或其子目录', ops: [] };
      // 复制到源所在目录时，源文件名已经"占用"了目标名，必须让位。
      if (!clipIsCut(clip) && srcDir === dir) used.add(normPath(src));
      const name = baseName(src);
      let finalName = name, i = 1;
      while (used.has(normPath(joinPath(dir, finalName)))) finalName = bumpName(name, i++);
      used.add(normPath(joinPath(dir, finalName)));
      ops.push({ op: clipIsCut(clip) ? 'move' : 'copy', from: src, to: joinPath(dir, finalName), name: finalName });
    }
    if (!ops.length) return { ok: false, reason: '没有可粘贴的项目', ops: [] };
    return { ok: true, ops, reason: '' };
  }

  /* ---------- 批量操作规划 ---------- */

  /**
   * 规划一次批量操作。批量删除/移动/复制的共同点是"逐项执行、单点失败不影响其余"，
   * 因此这里只负责产出有序的操作序列与去重后的路径集合。
   */
  function planBatch(op, items) {
    const list = (items || []).filter(Boolean);
    const seen = new Set();
    const targets = [];
    for (const it of list) {
      const p = it && it.path != null ? it.path : it;
      if (p == null) continue;
      const key = normPath(p);
      if (seen.has(key)) continue;
      seen.add(key);
      targets.push({ path: p, name: (it && it.name) || baseName(p), kind: kindOf(it) });
    }
    return { op, targets, count: targets.length };
  }

  /* ---------- 右键菜单 ---------- */

  /**
   * 生成右键菜单条目序列。返回值是纯数据（id/label/icon/disabled/danger/divider），
   * 由视图层渲染成 DOM——菜单内容因此也可以被 Node 测试断言。
   *
   * 两种上下文：
   *   - ctx.background=true：右键空白处（目录背景）的菜单；
   *   - 否则：右键某个条目（单选或多选）的菜单。
   */
  function buildMenu(ctx) {
    const c = ctx || {};
    const multi = !!c.multi;
    const dir = !!c.isDir;
    const ro = !!c.readonly;
    const hasClip = !!c.hasClipboard;
    const out = [];
    const add = (id, label, icon, opts) => {
      const o = opts || {};
      out.push({ id, label, icon: icon || '', disabled: !!o.disabled, danger: !!o.danger, divider: false, hint: o.hint || '' });
    };
    const sep = () => out.push({ id: '__sep', label: '', icon: '', disabled: false, danger: false, divider: true, hint: '' });

    if (c.background) {
      add('newFolder', '新建文件夹', 'i-folder-plus', { disabled: ro });
      add('paste', '粘贴到此处', 'i-clipboard', { disabled: !hasClip || ro, hint: hasClip ? '' : '剪贴板为空' });
      sep();
      add('selectAll', '全选', 'i-check');
      add('toggleView', c.view === 'grid' ? '切换为列表视图' : '切换为图标视图', 'i-grid');
      add('refresh', '刷新', 'i-activity');
      return out;
    }

    if (multi) add('open', '打开所在位置', 'i-folder-open');
    else if (dir) add('open', '打开', 'i-folder-open');
    else add('open', '预览', 'i-eye');
    sep();
    add('download', multi ? '下载所选（逐个）' : '下载', 'i-download', { disabled: !multi && dir });
    add('copy', '复制', 'i-copy');
    add('cut', '剪切', 'i-edit', { disabled: ro });
    if (dir) add('paste', '粘贴到此处', 'i-clipboard', { disabled: !hasClip || ro, hint: hasClip ? '' : '剪贴板为空' });
    sep();
    if (dir) add('newFolder', '在此新建文件夹', 'i-folder-plus', { disabled: ro });
    if (!multi) add('rename', '重命名', 'i-edit', { disabled: ro });
    if (!multi) add('share', '共享链接（外链）', 'i-link', { disabled: ro });
    if (!multi && !dir) {
      add('versions', '版本历史', 'i-history');
      add('createVersion', '创建版本快照', 'i-layers');
    }
    sep();
    add('copyTo', multi ? '复制到…' : '复制到…', 'i-copy', { disabled: ro });
    add('moveTo', '移动到…', 'i-folder', { disabled: ro });
    sep();
    add('delete', multi ? '删除所选' : '删除', 'i-trash', { disabled: ro, danger: true });

    return out;
  }

  /* ---------- 其他 ---------- */

  function nextView(current) { return current === 'grid' ? 'list' : 'grid'; }
  function viewLabel(v) { return v === 'grid' ? '图标视图' : '列表视图'; }

  return {
    KIND_LABEL, SORT_KEYS, SORT_LABEL, VIEW_MODES, IMAGE_EXT, TEXT_EXT,
    normPath, baseName, parentPath, joinPath, extOf, isSameOrUnder,
    kindOf, isDir, kindLabel, previewKind, sizeOf,
    sortItems, nextSort,
    toggleIn, selectRange, applyClick, selectAll,
    clipSet, clipHas, clipIsCut, clipPaths, planPaste, bumpName,
    planBatch, buildMenu,
    nextView, viewLabel
  };
});
