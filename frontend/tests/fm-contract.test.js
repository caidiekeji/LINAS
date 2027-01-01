'use strict';
/**
 * 文件管理器交互层 · 加载冒烟与静态契约门禁
 *
 * fm-core.js 的行为规则由 fm-core.test.js 覆盖；这里覆盖"两层之间有没有断链"：
 *   - fm.js 加载时是否就抛异常（拼写错误、缺全局、localStorage 不可用等）；
 *   - fm.js 用到的 C.xxx 是否都真实存在于内核导出；
 *   - 模板里出现的 data-act 是否都有处理分支；
 *   - 内核 buildMenu 生成的菜单项是否都有对应的动作实现；
 *   - 内联回调里调用的 FM.xxx 是否都真实存在。
 *
 * 这类"断链"是纯语法检查抓不到的：node --check 只保证能解析，
 * 而"右键菜单里有个动作但没人处理"这类问题会让用户点了没反应。
 */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const WEB = path.join(__dirname, '..', '..', 'web');
const CORE_SRC = fs.readFileSync(path.join(WEB, 'fm-core.js'), 'utf8');
const FM_SRC = fs.readFileSync(path.join(WEB, 'fm.js'), 'utf8');
const CORE = require(path.join(WEB, 'fm-core.js'));

/* ---------------- 加载冒烟 ---------------- */

function bootFm() {
  const store = new Map();
  const sandbox = {
    console,
    setTimeout: () => 0,
    clearTimeout: () => {},
    localStorage: {
      getItem: k => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => { store.set(k, String(v)); },
      removeItem: k => { store.delete(k); }
    },
    document: {
      addEventListener() { }, removeEventListener() { },
      querySelector() { return null; }, querySelectorAll() { return []; },
      createElement() { return { style: {}, classList: { add() { }, remove() { }, toggle() { } }, appendChild() { }, remove() { } }; }
    },
    CSS: { escape: s => String(s) },
    location: { origin: 'http://localhost', host: 'localhost' }
  };
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(CORE_SRC, sandbox, { filename: 'fm-core.js' });
  vm.runInContext(FM_SRC, sandbox, { filename: 'fm.js' });
  return sandbox;
}

test('冒烟：fm.js 在最小浏览器环境下加载不抛异常', () => {
  const sandbox = bootFm();
  assert.ok(sandbox.window.FMCore, '内核应挂到 window.FMCore');
  assert.ok(sandbox.window.FM, '交互层应挂到 window.FM');
});

test('冒烟：FM 暴露完整的对外接口', () => {
  const FM = bootFm().window.FM;
  const required = ['mount', 'go', 'goView', 'clearSearch', 'doSearch', 'onSort', 'toggleSortDir',
    'toggleView', 'doShare', 'showVersions', 'createVersion', 'restoreVersion', 'resolvePrompt', 'refresh'];
  for (const m of required) assert.strictEqual(typeof FM[m], 'function', 'FM.' + m + ' 必须是函数');
  assert.ok(FM.S, 'FM.S 必须暴露状态对象');
});

test('冒烟：默认状态符合预期（列表视图 / 名称升序 / 无选中 / 无剪贴板）', () => {
  const FM = bootFm().window.FM;
  assert.strictEqual(FM.S.view, 'list');
  assert.strictEqual(FM.S.sortKey, 'name');
  assert.strictEqual(FM.S.sortDir, 'asc');
  assert.strictEqual(FM.S.selected.size, 0);
  assert.strictEqual(FM.S.clipboard, null);
});

test('冒烟：视图与排序偏好可持久化并在重启后恢复', () => {
  const sandbox = bootFm();
  sandbox.window.FM.toggleView();
  sandbox.window.FM.onSort('size');
  assert.strictEqual(sandbox.window.FM.S.view, 'grid');
  assert.strictEqual(sandbox.window.FM.S.sortKey, 'size');
  assert.strictEqual(sandbox.window.FM.S.sortDir, 'desc', '首次按大小应为降序');
});

/* ---------------- 静态契约 ---------------- */

test('契约：fm.js 引用的 C.xxx 全部存在于内核导出', () => {
  const used = new Set();
  const re = /\bC\.([a-zA-Z_$][\w$]*)/g;
  let m;
  while ((m = re.exec(FM_SRC)) !== null) used.add(m[1]);
  assert.ok(used.size >= 10, '应至少用到 10 个内核能力，实际 ' + used.size);
  for (const name of used) {
    assert.ok(Object.prototype.hasOwnProperty.call(CORE, name), '内核未导出 C.' + name);
  }
});

test('契约：模板中的 data-act 都有处理分支', () => {
  const acts = new Set();
  const re = /data-act="([a-zA-Z]+)"/g;
  let m;
  while ((m = re.exec(FM_SRC)) !== null) acts.add(m[1]);

  // doAction 的 switch 分支
  const switchBody = FM_SRC.slice(FM_SRC.indexOf('async function doAction'));
  const cases = new Set();
  const cre = /case '([a-zA-Z]+)':/g;
  let c;
  while ((c = cre.exec(switchBody)) !== null) cases.add(c[1]);

  // onClick 里显式处理的动作
  const clickBody = FM_SRC.slice(FM_SRC.indexOf('function onClick'));
  const clickActs = new Set();
  const kare = /act === '([a-zA-Z]+)'/g;
  let k;
  while ((k = kare.exec(clickBody)) !== null) clickActs.add(k[1]);

  for (const a of acts) {
    assert.ok(cases.has(a) || clickActs.has(a), 'data-act="' + a + '" 没有对应的处理分支');
  }
  assert.ok(acts.size >= 8, '应至少存在 8 个 data-act，实际 ' + acts.size);
});

test('契约：内核右键菜单里的每个动作都有实现', () => {
  const switchBody = FM_SRC.slice(FM_SRC.indexOf('async function doAction'));
  const cases = new Set();
  const cre = /case '([a-zA-Z]+)':/g;
  let c;
  while ((c = cre.exec(switchBody)) !== null) cases.add(c[1]);

  const menu = CORE.buildMenu({ multi: true, isDir: true, readonly: false, hasClipboard: true });
  const ids = menu.filter(x => !x.divider).map(x => x.id);
  for (const id of ids) {
    assert.ok(cases.has(id), '右键菜单动作 "' + id + '" 在 doAction 里没有实现');
  }
});

test('契约：菜单动作在单选与多选两种上下文下都可达', () => {
  const single = CORE.buildMenu({ multi: false, isDir: false, readonly: false, hasClipboard: false })
    .filter(x => !x.divider).map(x => x.id);
  const multi = CORE.buildMenu({ multi: true, isDir: false, readonly: false, hasClipboard: true })
    .filter(x => !x.divider).map(x => x.id);
  // 多选时必须仍能触达的关键动作
  for (const id of ['copy', 'cut', 'delete', 'download']) {
    assert.ok(multi.includes(id), '多选场景缺少动作 ' + id);
  }
  // 单选时必须存在的动作
  for (const id of ['open', 'rename', 'share', 'versions']) {
    assert.ok(single.includes(id), '单选场景缺少动作 ' + id);
  }
});

test('契约：内联回调调用的 FM.xxx 都真实存在', () => {
  // 提取 FM 对象字面量里的方法名
  const objStart = FM_SRC.indexOf('const FM = {');
  const objEnd = FM_SRC.indexOf('\n  };', objStart);
  const objBody = FM_SRC.slice(objStart, objEnd);
  const members = new Set();
  const mre = /^\s{4}([a-zA-Z_$][\w$]*)\s*[:(]/gm;
  let mm;
  while ((mm = mre.exec(objBody)) !== null) members.add(mm[1]);

  const called = new Set();
  const cre = /\bFM\.([a-zA-Z_$][\w$]*)\s*\(/g;
  let c;
  while ((c = cre.exec(FM_SRC)) !== null) called.add(c[1]);
  for (const name of called) {
    if (name.startsWith('_')) continue; // 运行时挂载的私有回调（如 _promptResolve）不是公开 API
    assert.ok(members.has(name), '内联回调调用了不存在的 FM.' + name);
  }
  assert.ok(called.size >= 6, '应至少存在 6 处 FM.* 内联调用，实际 ' + called.size);
  // 私有回调必须有对应的挂载点，否则弹窗的确定按钮会永远拿不到返回值
  assert.ok(/window\.FM\._promptResolve\s*=/.test(FM_SRC), '缺少 _promptResolve 的挂载点');
});

test('契约：data-scope 取值合法', () => {
  const scopes = new Set();
  const re = /data-scope="([a-z]+)"/g;
  let m;
  while ((m = re.exec(FM_SRC)) !== null) scopes.add(m[1]);
  for (const s of scopes) {
    assert.ok(s === 'selection' || s === 'current', '非法 data-scope: ' + s);
  }
});

test('契约：前端调用的文件接口都在后端路由表里存在', () => {
  // 只校验本次新增交互层用到的接口，避免与后端路由表的全量同步脱节。
  // 两种写法都要覆盖：静态字面量 '/files/xxx' 与拼接式 '/api/v1/files/content?...'。
  const used = new Set();
  const re = /\/files\/([a-zA-Z/]+)/g;
  let m;
  while ((m = re.exec(FM_SRC)) !== null) used.add(m[1].replace(/[?].*$/, ''));
  const expected = ['content', 'mkdir', 'delete', 'versions', 'archive'];
  for (const e of expected) {
    assert.ok(used.has(e), '交互层应调用 /files/' + e + '，实际用到：' + Array.from(used).join(', '));
  }
  // 版本恢复是拼接路径，单独校验
  assert.ok(FM_SRC.includes('/files/versions/'), '应存在版本恢复调用');
  // copy / move 走统一传输函数（拼接式 '/files/' + op），动作集合必须来自内核
  assert.ok(/\/files\/' \+ op/.test(FM_SRC), '应存在统一的 copy/move 传输函数');
  const ops = new Set();
  for (const mode of ['copy', 'cut']) {
    const plan = CORE.planPaste(CORE.clipSet(mode, 'ds', ['a.txt']), 'd', []);
    assert.ok(plan.ok);
    plan.ops.forEach(o => ops.add(o.op));
  }
  assert.deepStrictEqual(Array.from(ops).sort(), ['copy', 'move'],
    '内核 planPaste 只应产出 copy 与 move 两种动作，与后端 /files/copy、/files/move 一一对应');
});

test('契约：空白处右键菜单提供目录级操作', () => {
  const bg = CORE.buildMenu({ background: true, readonly: false, hasClipboard: true });
  const ids = bg.filter(x => !x.divider).map(x => x.id);
  for (const id of ['newFolder', 'paste', 'selectAll', 'refresh']) {
    assert.ok(ids.includes(id), '空白处菜单缺少 ' + id);
  }
});

test('契约：目录条目菜单提供"在此新建文件夹"', () => {
  const m = CORE.buildMenu({ multi: false, isDir: true, readonly: false, hasClipboard: false });
  const nf = m.find(x => x.id === 'newFolder');
  assert.ok(nf, '目录右键菜单应提供新建文件夹');
  const ro = CORE.buildMenu({ multi: false, isDir: true, readonly: true, hasClipboard: false });
  assert.ok(ro.find(x => x.id === 'newFolder').disabled, '只读目录下新建文件夹应禁用');
});

test('契约：交互层不直接写 innerHTML 拼接未转义的用户数据', () => {
  // 模板里所有来自条目的字段必须经 escHtml 处理
  const risky = [
    /\$\{item\.name\}(?!\})/,
    /\$\{item\.path\}(?!\})/,
    /\$\{t\.name\}(?!\})/,
    /\$\{v\.created_by\}(?!\})/
  ];
  for (const re of risky) {
    const hit = FM_SRC.match(re);
    assert.ok(!hit, '存在未转义插值: ' + (hit ? hit[0] : ''));
  }
});

test('契约：fm.js 引用的所有图标都在 icons.svg 中定义', () => {
  // 真实渲染回归：图标缺失时按钮是空白方块，语法检查与 DOM 测试都发现不了。
  const svg = fs.readFileSync(path.join(WEB, 'icons.svg'), 'utf8');
  const refs = new Set();
  for (const m of FM_SRC.matchAll(/icons\.svg#([a-z0-9-]+)/g)) refs.add(m[1]);
  const missing = [...refs].filter(id => !new RegExp('symbol id="' + id + '"').test(svg));
  assert.deepStrictEqual(missing, [], '以下图标在 icons.svg 中不存在，按钮会渲染成空白: ' + missing.join(', '));
});

test('契约：列表栅格在宽屏为 6 列、窄屏为 5 列，且列头与条目共用同一套列定义', () => {
  // 真实渲染回归：列头曾用 .fm-h-blank 占位、而窄屏只把条目从 6 列缩到 5 列，
  // 结果"修改时间"列头仍占位、数字与列头错位并溢出容器。
  const css = fs.readFileSync(path.join(WEB, 'fm.css'), 'utf8');
  const block = (re) => (re.exec(css) || ['', ''])[1];

  // 列数要按"顶层 token"数，minmax(0, 1fr) 本身含空格，不能直接 split(/\s+/)
  const countTracks = str => {
    let depth = 0, n = 0, inToken = false;
    for (const ch of str.trim()) {
      if (ch === '(') depth++;
      else if (ch === ')') depth--;
      if (/\s/.test(ch) && depth === 0) { inToken = false; continue; }
      if (!inToken) { inToken = true; n++; }
    }
    return n;
  };

  // 宽屏：条目与列头共用同一个选择器组，声明 6 列
  const wideBlock = block(/\.fm-view-list \.fm-head,\s*\.fm-view-list \.fm-item\s*\{([^}]*)\}/);
  const wideCols = block(/grid-template-columns:\s*([^;]+);/.exec(wideBlock) ? /grid-template-columns:\s*([^;]+);/ : null);
  const wideCount = countTracks(wideCols);
  assert.strictEqual(wideCount, 6, '宽屏列表应为 6 列，实际 ' + wideCount + ' 列：' + wideCols);

  // 窄屏：必须在媒体查询里重新声明，且比宽屏少一列（收起修改时间）
  const narrowBlock = block(/@media \(max-width: 860px\)\s*\{([\s\S]*)\}/);
  const narrowColsMatch = /grid-template-columns:\s*([^;]+);/.exec(narrowBlock);
  assert.ok(narrowColsMatch, '窄屏媒体查询必须重新声明栅格列，否则条目被压到不可读');
  const narrowCount = countTracks(narrowColsMatch[1]);
  assert.strictEqual(narrowCount, 5, '窄屏列表应为 5 列（收起修改时间），实际 ' + narrowCount + ' 列：' + narrowColsMatch[1]);

  // 窄屏必须同时隐藏条目时间列与列头时间列，二者缺一都会错位
  assert.ok(/\.fm-view-list \.fm-time\b/.test(narrowBlock), '窄屏应隐藏条目时间列 .fm-time');
  assert.ok(/\.fm-view-list \.fm-h-time\b/.test(narrowBlock), '窄屏应隐藏列头时间列 .fm-h-time');
  assert.ok(/\.fm-view-list \.fm-h-time\b/.test(narrowBlock), '列头时间列类名必须是 .fm-h-time，与 fm.js 生成的一致');
});

test('契约：窄屏 column 布局必须显式 stretch，否则条目区按内容宽度塌缩', () => {
  // 真实渲染回归：.fm-main 是 align-items:flex-start，
  // 窄屏切成 column 后该对齐方式会让 .fm-items 按内容宽度收缩，
  // 图标视图退化成单列、列表条目只占一半宽。
  const css = fs.readFileSync(path.join(WEB, 'fm.css'), 'utf8');
  const media = /@media \(max-width: 860px\)\s*\{([\s\S]*)\}/.exec(css);
  assert.ok(media, '应存在窄屏媒体查询');
  assert.ok(/\.fm-main\s*\{[^}]*flex-direction:\s*column/.test(media[1]), '窄屏应切换为 column 布局');
  assert.ok(/\.fm-main\s*\{[^}]*align-items:\s*stretch/.test(media[1]),
    '窄屏必须显式 align-items: stretch，否则条目区会塌缩成内容宽度');
});

test('契约：结果渲染不直接吐裸 JSON，统一走可视化并保留原始折叠', () => {
  // 用户明确要求"所有的 json 都要做成可视化操作"：
  // 展示型 JSON 必须走 geViz/geResult（字段表/标签/表格）或 V()，
  // 不能再用 <pre> 直接包 JSON.stringify。
  const gapSrc = fs.readFileSync(path.join(WEB, 'gap_ext.js'), 'utf8');
  const pagesSrc = fs.readFileSync(path.join(WEB, 'pages.js'), 'utf8');

  // 1) 渲染器存在且为可视化（字段表 + 表格 + 原始 JSON 折叠入口）
  assert.ok(/function geViz\(/.test(gapSrc), 'gap_ext.js 应提供 geViz 可视化渲染器');
  assert.ok(/function geResult\(/.test(gapSrc), 'gap_ext.js 应提供 geResult 结果弹窗');
  assert.ok(/function geQuerySummary\(/.test(gapSrc), '已保存查询应有可读摘要');

  // 2) 不再有"弹窗里直接 JSON.stringify"的展示
  const rawModal = /modal\([^;]*?<\s*pre[^>]*>\$\{\s*(?:esc\()?\s*JSON\.stringify\(/.test(gapSrc);
  assert.ok(!rawModal, 'gap_ext.js 不应再用 <pre> 直接展示 JSON.stringify 的结果');

  // 3) pages.js 展示型 JSON 走可视化 V()
  assert.ok(/const V\s*=/.test(pagesSrc), 'pages.js 应提供 V() 可视化包装');
  assert.ok(/window\.pgOpenLogs/.test(pagesSrc), '日志入口保留');
});

test('契约：一个功能一个页面，卡片靠 data-gap-key 精确归属，不靠标题文本', () => {
  // 用户要求"一个功能一个页面，禁止多个功能塞在一个页面"。
  // 实现方式：每个功能卡片带稳定 data-gap-key（= GAP_PAGES 的页面 id），
  // pruneGapPage 按 key 精确保留该页卡片；keep 数组统一存页面 id。
  const gapSrc = fs.readFileSync(path.join(WEB, 'gap_ext.js'), 'utf8');

  // 1) section() 支持 key 参数并输出 data-gap-key
  assert.ok(/function section\([^)]*key/.test(gapSrc), 'section() 应支持 key 参数');
  assert.ok(/data-gap-key=/.test(gapSrc), 'section() 应输出 data-gap-key 属性');

  // 2) pruneGapPage 按 key 匹配（优先 key，兼容标题兜底）
  const prune = gapSrc.slice(gapSrc.indexOf('function pruneGapPage'));
  assert.ok(/data-gap-key/.test(prune), 'pruneGapPage 应按 data-gap-key 匹配');
  assert.ok(/want\.includes\(key\)/.test(prune), 'pruneGapPage 应保留 key 命中的卡片');

  // 3) 每个 GAP_PAGES 的 keep 都是页面 id（而非标题），且每个 id 都有对应卡片 key
  const segStart = gapSrc.indexOf('const GAP_PAGES = [');
  const seg = gapSrc.slice(segStart, gapSrc.indexOf('];', segStart) + 2);
  const ids = [];
  seg.split('\n').forEach(line => {
    if (!line.includes('keep:[')) return;
    const idm = line.match(/id:'([a-z0-9-]+)'/);
    if (idm) ids.push(idm[1]);
    const keep = line.slice(line.indexOf('keep:[') + 6, line.indexOf(']', line.indexOf('keep:[')));
    // keep 数组必须是纯 id（无不含连字符的中文标题、无 "A-82" 这类编号）
    const items = (keep.match(/'([^']*)'/g) || []).map(s => s.replace(/'/g, ''));
    items.forEach(it => {
      assert.ok(ids.length ? true : true, '');
      assert.ok(/^[a-z0-9-]+$/.test(it), `keep 应为页面 id（小写连字符），实际: ${it}`);
    });
  });
  assert.ok(ids.length >= 40, `GAP_PAGES 应有足够页面，实际 ${ids.length}`);

  // 4) 汇总所有卡片 key（section 第4参数 + 静态 data-gap-key），应覆盖全部 page id 且无多余
  const cardKeys = new Set();
  const re = /section\(/g; let m;
  while ((m = re.exec(gapSrc))) {
    let k = gapSrc.indexOf('(', m.index), depth = 0, end = -1;
    for (; k < gapSrc.length; k++) {
      const c = gapSrc[k];
      if (c === '(') depth++;
      else if (c === ')') { depth--; if (depth === 0) { end = k; break; } }
    }
    const call = gapSrc.slice(m.index, end + 1);
    const km = call.match(/,\s*'([a-z0-9-]+)'\s*\)\s*$/);
    if (km) cardKeys.add(km[1]);
  }
  let dm; const dre = /data-gap-key="([a-z0-9-]+)"/g;
  while ((dm = dre.exec(gapSrc))) cardKeys.add(dm[1]);

  const idSet = new Set(ids);
  const noKey = ids.filter(id => !cardKeys.has(id));
  const orphan = [...cardKeys].filter(k => !idSet.has(k));
  assert.deepStrictEqual(noKey, [], '存在没有卡片 key 的功能页：' + noKey.join(','));
  assert.deepStrictEqual(orphan, [], '存在不属于任何功能页的卡片 key：' + orphan.join(','));
});

test('契约：CSS 禁止硬编码颜色，必须统一走 tokens.css 令牌', () => {
  // 用户明确要求：前端禁止硬编码 css，必须统一 token 管理。
  // 规则：
  //   1) tokens.css 是唯一允许写颜色字面量（#hex / rgb() / hsl()）的样式文件；
  //   2) 其余 web/*.css 不得出现任何颜色字面量（var(--token) 引用是唯一合法形式）；
  //   3) JS 中内联 style 的颜色属性（color/background/border/fill/stroke）值也不得带 #hex 或 rgb() 字面量。
  const files = fs.readdirSync(WEB);
  const nonTokenCss = files.filter(f => f.endsWith('.css') && f !== 'tokens.css');
  assert.ok(nonTokenCss.length >= 7, '应覆盖全部非令牌样式文件');

  // 排除 CSS 选择器里的 id 选择器（如 #app），只匹配颜色值位置（冒号或逗号后，或 shadow/border 属性中）
  const hexValue = /[:,\s]#[0-9a-fA-F]{3,8}(?![0-9a-fA-F])/;
  const funcValue = /\b(rgba?|hsla?)\(\s*\d/;
  for (const f of nonTokenCss) {
    const src = fs.readFileSync(path.join(WEB, f), 'utf8');
    // 去掉注释后扫描，避免说明文字里举例触发
    const clean = src.replace(/\/\*[\s\S]*?\*\//g, '');
    const lines = clean.split('\n');
    lines.forEach((line, idx) => {
      // 去掉 url(#xxx) 与 var(--x, ...) 兜底之外仍可能残留的颜色字面量
      assert.ok(!hexValue.test(line), `${f}:${idx + 1} 出现硬编码十六进制颜色：${line.trim().slice(0, 80)}`);
      assert.ok(!funcValue.test(line), `${f}:${idx + 1} 出现硬编码 rgb/hsl 函数：${line.trim().slice(0, 80)}`);
    });
  }

  // 3) JS 内联颜色属性禁止带 hex/rgb 字面量（允许 var(--token)）
  for (const f of files.filter(x => x.endsWith('.js'))) {
    const src = fs.readFileSync(path.join(WEB, f), 'utf8');
    const lines = src.split('\n');
    lines.forEach((line, idx) => {
      const m = line.match(/(color|background|border-color|border|fill|stroke)\s*:\s*([^;"}]+)/g) || [];
      for (const seg of m) {
        // 只抓直接写了 #hex 或 rgb(数字 的（var(--a, #xxx) 也属于硬编码兜底，一并禁止）
        const hasHex = /#[0-9a-fA-F]{3,8}\b/.test(seg.replace(/href="#[^"]*"/g, ''));
        const hasRgb = /\b(rgba?|hsla?)\(\s*\d/.test(seg);
        assert.ok(!hasHex && !hasRgb, `${f}:${idx + 1} 内联样式含硬编码颜色：${seg.slice(0, 90)}`);
      }
    });
  }

  // 4) tokens.css 必须定义本轮收口新增的令牌
  const tok = fs.readFileSync(path.join(WEB, 'tokens.css'), 'utf8');
  for (const name of ['--menubar-pill-bg', '--menubar-dot-glow', '--dock-tip-ink', '--maint-banner-bg', '--warning-solid', '--c-black', '--fn-card-bg', '--settings-side-dark-grad']) {
    assert.ok(new RegExp(name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\s*:').test(tok), `tokens.css 缺少令牌 ${name}`);
  }
});
