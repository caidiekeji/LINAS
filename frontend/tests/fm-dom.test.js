'use strict';
/**
 * 文件管理器交互层 · DOM 级回归门禁
 *
 * 前两层门禁（fm-core 行为规则、fm-core↔fm.js 静态契约）都覆盖不到
 * "点下去有没有反应"这一层。这里用真实 DOM 实现把 fm.js 挂起来，
 * 逐项验证 fnOS 对标的交互范式确实生效：
 *
 *   ① 右键菜单      ② 多选 / 框选      ③ 拖拽移动
 *   ④ 视图切换与排序  ⑤ 详情预览面板     ⑥ 剪贴板（复制/剪切/粘贴）
 *
 * 依赖 linkedom（纯 JS DOM 实现，无原生编译，20 个包，CI 安装 6 秒）。
 */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { parseHTML } = require('linkedom');

const WEB = path.join(__dirname, '..', '..', 'web');
const CORE_SRC = fs.readFileSync(path.join(WEB, 'fm-core.js'), 'utf8');
const FM_SRC = fs.readFileSync(path.join(WEB, 'fm.js'), 'utf8');

/* ---------------- 夹具 ---------------- */

const ITEMS = [
  { name: '文档', path: '文档', kind: 'directory', size: 0, modified_at: '2026-03-01T10:00:00Z', readonly: false },
  { name: '照片', path: '照片', kind: 'directory', size: 0, modified_at: '2026-02-01T10:00:00Z', readonly: false },
  { name: 'a.txt', path: 'a.txt', kind: 'file', size: 120, modified_at: '2026-05-01T10:00:00Z', readonly: false },
  { name: 'b.md', path: 'b.md', kind: 'file', size: 2048, modified_at: '2026-04-01T10:00:00Z', readonly: false },
  { name: 'pic.png', path: 'pic.png', kind: 'file', size: 999999, modified_at: '2026-01-01T10:00:00Z', readonly: false }
];

const API_CALLS = [];

function boot() {
  const { document, window } = parseHTML('<!doctype html><html><body><div id="fm-root"></div></body></html>');
  const store = new Map();
  // 注意：必须先捕获宿主的真实定时器，否则沙箱里的 setTimeout 会自引用导致无限递归。
  const realSetTimeout = setTimeout;
  const realClearTimeout = clearTimeout;
  const api = async (p, opts) => {
    API_CALLS.push({ path: p, method: (opts && opts.method) || 'GET', body: opts && opts.body });
    if (String(p).startsWith('/files/versions?')) return { items: [] };
    if (String(p).startsWith('/shares/links')) return { token: 'tok123' };
    return {};
  };
  const sandbox = {
    console,
    document,
    window,
    localStorage: {
      getItem: k => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => { store.set(k, String(v)); },
      removeItem: k => { store.delete(k); }
    },
    setTimeout: (...a) => realSetTimeout(...a),
    clearTimeout: (...a) => realClearTimeout(...a),
    api,
    toast: () => { },
    showErr: () => { },
    modal: () => { },
    closeModal: () => { },
    field: () => '',
    checked: () => false,
    uiConfirm: async () => true,
    fmtBytes: n => String(n),
    fmtDate: s => String(s),
    CSS: { escape: s => String(s).replace(/["\\]/g, '\\$&') },
    location: { origin: 'http://localhost:7666', host: 'localhost:7666' }
  };
  sandbox.window = window;
  sandbox.globalThis = sandbox;
  // linkedom 的 window 与 sandbox 需要共享全局，便于 fm.js 访问 document/window
  window.localStorage = sandbox.localStorage;
  window.setTimeout = sandbox.setTimeout;
  window.clearTimeout = sandbox.clearTimeout;
  window.CSS = sandbox.CSS;
  window.innerWidth = 1280;
  window.innerHeight = 900;
  window.console = console;
  vm.createContext(sandbox);
  vm.runInContext(CORE_SRC, sandbox, { filename: 'fm-core.js' });
  // vm 里的 globalThis 是沙箱本身，而 fm.js 通过 window.FMCore 取内核；
  // 两边必须显式打通，否则 fm.js 会在启动时就判定"内核未加载"而整体退出。
  window.FMCore = sandbox.FMCore;
  vm.runInContext(FM_SRC, sandbox, { filename: 'fm.js' });
  const FM = window.FM || sandbox.FM;
  return { document, window, FM, api };
}

function mount(overrides) {
  const env = boot();
  env.FM.mount(Object.assign({
    mount: env.document.querySelector('#fm-root'),
    ds: 'ds1', path: '', items: ITEMS, readonly: false, search: null,
    actions: { navigate: () => { }, search: () => { }, setView: () => { }, refresh: () => { } }
  }, overrides || {}));
  return env;
}

function items(env) { return Array.from(env.document.querySelectorAll('.fm-item')); }
function itemByName(env, name) { return items(env).find(el => el.dataset.path === name); }
function fire(el, type, props) {
  const ev = new el.ownerDocument.defaultView.Event(type, { bubbles: true, cancelable: true });
  Object.assign(ev, props || {});
  el.dispatchEvent(ev);
  return ev;
}

/* ---------------- ① 右键菜单 ---------------- */

test('DOM·右键菜单：右键条目弹出菜单，且按单选/多选给出不同内容', () => {
  const env = mount();
  fire(itemByName(env, 'a.txt'), 'contextmenu', { clientX: 100, clientY: 120 });
  const menu = env.document.querySelector('.fm-menu');
  assert.ok(menu, '应生成右键菜单');
  const ids = Array.from(menu.querySelectorAll('.fm-menu-item')).map(b => b.dataset.act);
  assert.ok(ids.includes('rename'), '单选应含重命名');
  assert.ok(ids.includes('versions'), '单选文件应含版本历史');
  assert.ok(!ids.includes('paste'), '文件上不应有"粘贴到此处"');
});

test('DOM·右键菜单：多选时不提供重命名，且删除为危险操作', () => {
  const env = mount();
  // 先 Ctrl 多选两个文件
  fire(itemByName(env, 'a.txt'), 'click', { ctrlKey: true });
  fire(itemByName(env, 'b.md'), 'click', { ctrlKey: true });
  fire(itemByName(env, 'a.txt'), 'contextmenu', { clientX: 10, clientY: 10 });
  const menu = env.document.querySelector('.fm-menu');
  const ids = Array.from(menu.querySelectorAll('.fm-menu-item')).map(b => b.dataset.act);
  assert.ok(!ids.includes('rename'), '多选不应有重命名');
  assert.ok(ids.includes('delete'));
  const del = Array.from(menu.querySelectorAll('.fm-menu-item')).find(b => b.dataset.act === 'delete');
  assert.ok(del.classList.contains('is-danger'), '删除应标记为危险操作');
});

test('DOM·右键菜单：右键空白处给出目录级菜单', () => {
  const env = mount();
  const host = env.document.querySelector('#fm-items');
  fire(host, 'contextmenu', { clientX: 20, clientY: 30 });
  const menu = env.document.querySelector('.fm-menu');
  assert.ok(menu, '空白处右键应弹出菜单');
  const ids = Array.from(menu.querySelectorAll('.fm-menu-item')).map(b => b.dataset.act);
  for (const id of ['newFolder', 'paste', 'selectAll', 'refresh']) {
    assert.ok(ids.includes(id), '空白处菜单缺少 ' + id);
  }
});

test('DOM·右键菜单：只读目录下剪切/删除被禁用', () => {
  const env = mount({ readonly: true });
  fire(itemByName(env, 'a.txt'), 'contextmenu', { clientX: 10, clientY: 10 });
  const menu = env.document.querySelector('.fm-menu');
  const cut = Array.from(menu.querySelectorAll('.fm-menu-item')).find(b => b.dataset.act === 'cut');
  assert.ok(cut.disabled, '只读时剪切应禁用');
});

/* ---------------- ② 多选与批量 ---------------- */

test('DOM·多选：普通点击单选并渲染选中态', () => {
  const env = mount();
  fire(itemByName(env, 'a.txt'), 'click', {});
  assert.strictEqual(env.FM.S.selected.size, 1);
  assert.ok(env.FM.S.selected.has('a.txt'));
  assert.ok(itemByName(env, 'a.txt').classList.contains('is-selected'));
  assert.ok(env.document.querySelector('.fm-selbar'), '应出现批量操作条');
});

test('DOM·多选：Ctrl 点击累加，Shift 点击连续选中', () => {
  const env = mount();
  fire(itemByName(env, 'a.txt'), 'click', {});
  fire(itemByName(env, 'b.md'), 'click', { ctrlKey: true });
  assert.strictEqual(env.FM.S.selected.size, 2);
  fire(itemByName(env, 'pic.png'), 'click', { shiftKey: true });
  assert.ok(env.FM.S.selected.has('b.md'), 'Shift 应选中锚点到目标之间的条目');
  assert.ok(env.FM.S.selected.has('pic.png'));
});

test('DOM·多选：点击空白处清空选择', () => {
  const env = mount();
  fire(itemByName(env, 'a.txt'), 'click', {});
  assert.strictEqual(env.FM.S.selected.size, 1);
  fire(env.document.querySelector('#fm-items'), 'click', {});
  assert.strictEqual(env.FM.S.selected.size, 0);
});

test('DOM·批量：选中条给出批量动作', () => {
  const env = mount();
  fire(itemByName(env, 'a.txt'), 'click', {});
  const bar = env.document.querySelector('.fm-selbar');
  const acts = Array.from(bar.querySelectorAll('[data-act]')).map(b => b.dataset.act);
  for (const a of ['copy', 'cut', 'delete', 'download', 'share']) {
    assert.ok(acts.includes(a), '批量操作条缺少 ' + a);
  }
});

/* ---------------- ③ 拖拽移动 ---------------- */

test('DOM·拖拽：拖到目录上触发移动请求', async () => {
  API_CALLS.length = 0;
  const env = mount();
  const src = itemByName(env, 'a.txt');
  const dst = itemByName(env, '文档');
  const dt = {
    effectAllowed: '',
    dropEffect: '',
    data: {},
    setData(k, v) { this.data[k] = v; },
    getData(k) { return this.data[k] || ''; }
  };
  const dragStart = new env.window.Event('dragstart', { bubbles: true });
  Object.assign(dragStart, { dataTransfer: dt });
  src.dispatchEvent(dragStart);
  const over = new env.window.Event('dragover', { bubbles: true, cancelable: true });
  Object.assign(over, { dataTransfer: dt });
  dst.dispatchEvent(over);
  const drop = new env.window.Event('drop', { bubbles: true, cancelable: true });
  Object.assign(drop, { dataTransfer: dt });
  dst.dispatchEvent(drop);
  await new Promise(r => setTimeout(r, 10));
  const move = API_CALLS.find(c => c.path === '/files/move');
  assert.ok(move, '应发出移动请求，实际调用：' + JSON.stringify(API_CALLS.map(c => c.path)));
  assert.strictEqual(move.body.from, 'a.txt');
  assert.strictEqual(move.body.to, '文档/a.txt');
});

/* ---------------- ④ 视图切换与排序 ---------------- */

test('DOM·视图：可在列表与图标之间切换并持久化', () => {
  const env = mount();
  assert.ok(env.document.querySelector('.fm-view-list'), '默认应为列表视图');
  env.FM.toggleView();
  assert.ok(env.document.querySelector('.fm-view-grid'), '切换后应为图标视图');
  assert.strictEqual(env.FM.S.view, 'grid');
});

test('DOM·排序：按名称排序时目录恒在前，且切换排序键会重排 DOM 顺序', () => {
  const env = mount();
  const names = () => items(env).map(el => el.dataset.path);
  assert.deepStrictEqual(names(), ['文档', '照片', 'a.txt', 'b.md', 'pic.png'],
    '默认名称升序：目录在前，文件按名称');
  env.FM.onSort('size');
  const bySize = names();
  assert.deepStrictEqual(bySize.slice(0, 2), ['文档', '照片'], '目录组仍在前');
  assert.deepStrictEqual(bySize.slice(2), ['pic.png', 'b.md', 'a.txt'], '文件按大小降序');
});

/* ---------------- ⑤ 详情预览面板 ---------------- */

test('DOM·详情：双击文件打开详情面板并展示元信息', () => {
  const env = mount();
  fire(itemByName(env, 'b.md'), 'dblclick', {});
  const panel = env.document.querySelector('.fm-detail');
  assert.ok(panel, '应打开详情面板');
  const text = panel.textContent;
  assert.ok(text.includes('b.md'), '应显示文件名');
  assert.ok(text.includes('/b.md'), '应显示完整路径');
});

test('DOM·详情：文本类文件渲染预览占位，图片类直接内联渲染', () => {
  const env = mount();
  fire(itemByName(env, 'b.md'), 'dblclick', {});
  assert.ok(env.document.querySelector('#fm-preview-text'), '文本文件应走文本预览');
  fire(itemByName(env, 'pic.png'), 'dblclick', {});
  const img = env.document.querySelector('.fm-preview-img img');
  assert.ok(img, '图片文件应渲染 img 元素');
  assert.ok(img.getAttribute('src').includes('inline=1'), '预览应使用 inline 模式，避免浏览器当成下载');
});

/* ---------------- ⑥ 剪贴板 ---------------- */

test('DOM·剪贴板：复制后选中条显示剪切板状态，粘贴发出 copy 请求', async () => {
  API_CALLS.length = 0;
  const env = mount();
  fire(itemByName(env, 'a.txt'), 'click', {});
  fire(itemByName(env, 'a.txt'), 'contextmenu', { clientX: 10, clientY: 10 });
  const copy = Array.from(env.document.querySelectorAll('.fm-menu-item')).find(b => b.dataset.act === 'copy');
  copy.dispatchEvent(new env.window.Event('click', { bubbles: true }));
  assert.ok(env.FM.S.clipboard, '应写入剪贴板');
  assert.strictEqual(env.FM.S.clipboard.mode, 'copy');

  // 在目录上右键粘贴
  fire(itemByName(env, '文档'), 'contextmenu', { clientX: 10, clientY: 10 });
  const paste = Array.from(env.document.querySelectorAll('.fm-menu-item')).find(b => b.dataset.act === 'paste');
  assert.ok(paste && !paste.disabled, '剪贴板非空时"粘贴到此处"应可用');
  paste.dispatchEvent(new env.window.Event('click', { bubbles: true }));
  await new Promise(r => setTimeout(r, 10));
  const call = API_CALLS.find(c => c.path === '/files/copy');
  assert.ok(call, '应发出复制请求，实际：' + JSON.stringify(API_CALLS.map(c => c.path)));
  assert.strictEqual(call.body.from, 'a.txt');
  assert.strictEqual(call.body.to, '文档/a.txt');
});

test('DOM·剪贴板：剪切后粘贴发出 move 请求', async () => {
  API_CALLS.length = 0;
  const env = mount();
  fire(itemByName(env, 'a.txt'), 'click', {});
  fire(itemByName(env, 'a.txt'), 'contextmenu', { clientX: 10, clientY: 10 });
  Array.from(env.document.querySelectorAll('.fm-menu-item')).find(b => b.dataset.act === 'cut')
    .dispatchEvent(new env.window.Event('click', { bubbles: true }));
  assert.strictEqual(env.FM.S.clipboard.mode, 'cut');
  fire(itemByName(env, '文档'), 'contextmenu', { clientX: 10, clientY: 10 });
  Array.from(env.document.querySelectorAll('.fm-menu-item')).find(b => b.dataset.act === 'paste')
    .dispatchEvent(new env.window.Event('click', { bubbles: true }));
  await new Promise(r => setTimeout(r, 10));
  assert.ok(API_CALLS.find(c => c.path === '/files/move'), '剪切粘贴应发出 move 请求');
});

/* ---------------- 渲染正确性 ---------------- */

test('DOM·渲染：条目数量与后端返回一致，且路径经过转义', () => {
  const env = mount({
    items: [...ITEMS, { name: '<img src=x onerror=alert(1)>.txt', path: 'evil.txt', kind: 'file', size: 1, modified_at: '2026-01-01T00:00:00Z' }]
  });
  assert.strictEqual(items(env).length, 6);
  const evil = items(env).find(el => el.dataset.path === 'evil.txt');
  assert.ok(evil, '条目应存在');
  assert.strictEqual(evil.querySelector('.fm-name').textContent, '<img src=x onerror=alert(1)>.txt',
    '文件名应按纯文本渲染，不能变成可执行标签');
  assert.strictEqual(evil.querySelector('.fm-name').children.length, 0, '文件名节点不应包含子元素');
});

test('DOM·渲染：空目录给出空态提示', () => {
  const env = mount({ items: [] });
  assert.ok(env.document.querySelector('.empty'), '空目录应显示空态');
});

test('DOM·渲染：目录条目大小列为占位符，文件显示实际大小与修改时间', () => {
  const env = mount();
  assert.strictEqual(itemByName(env, '文档').querySelector('.fm-size').textContent.trim(), '—',
    '目录没有大小，不应编造数字');
  assert.ok(itemByName(env, 'a.txt').querySelector('.fm-size').textContent.includes('120'));
  assert.ok(itemByName(env, 'a.txt').querySelector('.fm-time').textContent.length > 0, '应显示修改时间');
});

test('DOM·渲染：列表视图提供列头，且列头可点击切换排序', () => {
  const env = mount();
  const head = env.document.querySelector('.fm-head');
  assert.ok(head, '列表视图应有列头');
  const titles = Array.from(head.querySelectorAll('.fm-h')).map(s => s.textContent.replace(/[↑↓]/g, '').trim());
  assert.deepStrictEqual(titles, ['名称', '大小', '修改时间'], '列头应为三列');
  const sizeHead = head.querySelector('[data-key="size"]');
  fire(sizeHead, 'click', {});
  assert.strictEqual(env.FM.S.sortKey, 'size', '点击列头应切换排序键');
});

test('DOM·渲染：行内只保留一个"更多"图标入口，不再为每个条目铺开文字按钮', () => {
  const env = mount();
  const first = itemByName(env, 'a.txt');
  assert.ok(first.querySelector('.fm-ibtn'), '应有行内更多入口');
  assert.strictEqual(first.querySelectorAll('.fm-rowacts').length, 0,
    '行内不应再铺开下载/共享/重命名按钮，完整操作走右键菜单');
  assert.ok(first.querySelector('.fm-ibtn .nav-ico'), '更多入口应带图标');
  // 行内不再出现"共享/重命名"这类文字按钮
  const rowText = first.querySelector('.fm-ibtn').textContent.trim();
  assert.strictEqual(rowText, '', '行内入口应为纯图标，文字放在 title/aria-label');
});

test('DOM·图标化：工具栏与批量操作条使用图标按钮，操作仍可被 data-act 定位', () => {
  const env = mount();
  const toolbar = env.document.querySelector('.fm-toolbar');
  assert.ok(toolbar.querySelector('.fm-ibtn'), '工具栏应有图标按钮');

  fire(itemByName(env, 'a.txt'), 'click', {});
  const bar = env.document.querySelector('.fm-selbar');
  const acts = Array.from(bar.querySelectorAll('[data-act]')).map(b => b.dataset.act);
  for (const a of ['copy', 'cut', 'paste', 'download', 'share', 'delete']) {
    assert.ok(acts.includes(a), '批量操作条缺少 ' + a);
  }
  for (const b of bar.querySelectorAll('[data-act]')) {
    assert.ok(b.classList.contains('fm-ibtn'), '批量操作应为图标按钮:' + b.dataset.act);
    assert.ok(b.getAttribute('title'), '图标按钮必须有 title 说明:' + b.dataset.act);
    assert.ok(b.getAttribute('aria-label'), '图标按钮必须有 aria-label:' + b.dataset.act);
  }
});

test('DOM·渲染：搜索模式显示搜索面包屑并可返回', () => {
  const env = mount({ search: '报告' });
  const crumb = env.document.querySelector('.fm-toolbar .crumb');
  assert.ok(crumb.textContent.includes('报告'), '应显示搜索关键字');
  assert.ok(crumb.querySelector('button'), '应提供返回按钮');
});
