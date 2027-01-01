'use strict';
/**
 * LINAS 文件管理器交互内核 · 回归门禁
 *
 * 为什么需要这层测试：文件管理器"手感"的核心（选择语义、排序、剪贴板冲突处理、
 * 右键菜单内容）如果只存在于事件回调里，就只有人工点击才能验证。
 * fm-core.js 把这些规则抽成纯函数，这里逐条钉死，让"改坏了没人发现"变成 CI 立刻变红。
 *
 * 运行：node --test frontend/tests/
 */
const test = require('node:test');
const assert = require('node:assert');
const path = require('node:path');

const C = require(path.join(__dirname, '..', '..', 'web', 'fm-core.js'));

/* ---------------- 夹具 ---------------- */

const item = (name, kind, size, modified_at, path) => ({
  name, kind: kind || 'file', size: size || 0, modified_at: modified_at || '2026-01-01T00:00:00Z',
  path: path == null ? name : path
});
const dir = (name, path) => item(name, 'directory', 0, '2026-01-01T00:00:00Z', path);
const file = (name, size, path, mtime) => item(name, 'file', size, mtime, path);

/* ---------------- 路径工具 ---------------- */

test('路径工具：basename / parent / join / 归一化', () => {
  assert.strictEqual(C.baseName('a/b/c.txt'), 'c.txt');
  assert.strictEqual(C.baseName('c.txt'), 'c.txt');
  assert.strictEqual(C.baseName(''), '');
  assert.strictEqual(C.parentPath('a/b/c.txt'), 'a/b');
  assert.strictEqual(C.parentPath('c.txt'), '');
  assert.strictEqual(C.joinPath('a/b', 'c.txt'), 'a/b/c.txt');
  assert.strictEqual(C.joinPath('', 'c.txt'), 'c.txt');
  assert.strictEqual(C.normPath('/a/b/'), 'a/b');
  assert.strictEqual(C.normPath(null), '');
});

test('路径工具：isSameOrUnder 判定自身与子目录', () => {
  assert.ok(C.isSameOrUnder('a/b', 'a'));
  assert.ok(C.isSameOrUnder('a', 'a'));
  assert.ok(C.isSameOrUnder('a/b/c', 'a/b'));
  assert.ok(!C.isSameOrUnder('ab', 'a'), '"ab" 不是 "a" 的子目录');
  assert.ok(C.isSameOrUnder('anything', ''), '空父路径匹配一切（数据集根）');
});

/* ---------------- 排序 ---------------- */

test('排序：目录恒排在文件之前，且不受升降序影响', () => {
  const items = [file('b.txt'), dir('z-dir'), file('a.txt'), dir('a-dir')];
  const asc = C.sortItems(items, { key: 'name', dir: 'asc' });
  assert.deepStrictEqual(asc.map(i => i.name), ['a-dir', 'z-dir', 'a.txt', 'b.txt']);
  const desc = C.sortItems(items, { key: 'name', dir: 'desc' });
  assert.deepStrictEqual(desc.map(i => i.name), ['z-dir', 'a-dir', 'b.txt', 'a.txt'],
    '目录组整体在前，组内随排序方向翻转（与 macOS Finder 一致）');
  // 不变量：任何方向下，所有目录都排在所有文件之前
  for (const dirn of ['asc', 'desc']) {
    const out = C.sortItems(items, { key: 'name', dir: dirn });
    const lastDir = out.reduce((acc, it, ix) => C.isDir(it) ? ix : acc, -1);
    const firstFile = out.reduce((acc, it, ix) => C.isDir(it) ? acc : Math.max(acc, ix), -1);
    assert.ok(lastDir < firstFile, dirn + ' 方向下目录组必须整体位于文件组之前');
  }
});

test('排序：按大小与修改时间排序，数值型比较而非字典序', () => {
  const items = [file('big', 900), file('small', 10), file('mid', 500)];
  assert.deepStrictEqual(C.sortItems(items, { key: 'size', dir: 'asc' }).map(i => i.name),
    ['small', 'mid', 'big']);
  assert.deepStrictEqual(C.sortItems(items, { key: 'size', dir: 'desc' }).map(i => i.name),
    ['big', 'mid', 'small']);

  const byTime = [
    file('old', 1, 'old', '2026-01-01T00:00:00Z'),
    file('new', 1, 'new', '2026-06-01T00:00:00Z'),
    file('mid', 1, 'mid', '2026-03-01T00:00:00Z')
  ];
  assert.deepStrictEqual(C.sortItems(byTime, { key: 'modified_at', dir: 'desc' }).map(i => i.name),
    ['new', 'mid', 'old']);
});

test('排序：名称使用自然序（file2 排在 file10 之前）', () => {
  const items = [file('file10'), file('file2'), file('file1')];
  assert.deepStrictEqual(C.sortItems(items, { key: 'name', dir: 'asc' }).map(i => i.name),
    ['file1', 'file2', 'file10']);
});

test('排序：次级排序恒为名称升序，切换排序列时目录相对顺序不翻转', () => {
  const items = [dir('z-dir'), dir('a-dir'), file('f1', 10), file('f2', 20)];
  const bySizeDesc = C.sortItems(items, { key: 'size', dir: 'desc' });
  assert.deepStrictEqual(bySizeDesc.map(i => i.name), ['a-dir', 'z-dir', 'f2', 'f1'],
    '目录按大小排序时，目录之间仍按名称升序，不随主排序方向翻转');
  const byTimeDesc = C.sortItems(items, { key: 'modified_at', dir: 'desc' });
  assert.deepStrictEqual(byTimeDesc.slice(0, 2).map(i => i.name), ['a-dir', 'z-dir']);
});

test('排序：非法排序键回落到名称，不抛异常', () => {
  const items = [file('b'), file('a')];
  assert.deepStrictEqual(C.sortItems(items, { key: '__evil__', dir: 'asc' }).map(i => i.name), ['a', 'b']);
  assert.deepStrictEqual(C.sortItems(items, { dir: 'asc' }).map(i => i.name), ['a', 'b']);
});

test('排序：原数组不被就地修改', () => {
  const items = [file('b'), file('a')];
  C.sortItems(items, { key: 'name', dir: 'asc' });
  assert.deepStrictEqual(items.map(i => i.name), ['b', 'a'], '排序必须返回新数组');
});

test('排序：nextSort 在切换列时给出符合直觉的初始方向', () => {
  assert.deepStrictEqual(C.nextSort('name', 'asc', 'size'), { key: 'size', dir: 'desc' },
    '首次按大小排序：降序（最大优先）');
  assert.deepStrictEqual(C.nextSort('name', 'asc', 'modified_at'), { key: 'modified_at', dir: 'desc' },
    '首次按时间排序：降序（最近优先）');
  assert.deepStrictEqual(C.nextSort('name', 'asc', 'name'), { key: 'name', dir: 'desc' },
    '同列再次点击：翻转方向');
  assert.deepStrictEqual(C.nextSort('size', 'desc', 'size'), { key: 'size', dir: 'asc' },
    '大小列在降序态再点击：回到升序');
});

/* ---------------- 选择语义 ---------------- */

test('选择：普通点击单选并重设锚点', () => {
  const items = [dir('d1', 'd1'), file('f1', 1, 'f1'), file('f2', 1, 'f2')];
  const st = C.applyClick({ selected: new Set(['f2']), anchor: 'f2' }, { items, path: 'd1' });
  assert.deepStrictEqual(Array.from(st.selected), ['d1']);
  assert.strictEqual(st.anchor, 'd1');
});

test('选择：Ctrl 点击切换单项且不清空其它', () => {
  const items = [dir('d1', 'd1'), file('f1', 1, 'f1'), file('f2', 1, 'f2')];
  let st = C.applyClick({ selected: new Set(), anchor: null }, { items, path: 'f1' });
  st = C.applyClick(st, { items, path: 'f2', ctrl: true });
  assert.deepStrictEqual(Array.from(st.selected).sort(), ['f1', 'f2']);
  st = C.applyClick(st, { items, path: 'f1', ctrl: true });
  assert.deepStrictEqual(Array.from(st.selected), ['f2'], '再次 Ctrl 点击取消选中');
});

test('选择：Shift 点击从锚点连续选中', () => {
  const items = [file('a', 1, 'a'), file('b', 1, 'b'), file('c', 1, 'c'), file('d', 1, 'd')];
  const st = C.applyClick({ selected: new Set(['a']), anchor: 'a' }, { items, path: 'c', shift: true });
  assert.deepStrictEqual(Array.from(st.selected), ['a', 'b', 'c']);
});

test('选择：Shift 点击在未设锚点时不产生范围', () => {
  const items = [file('a', 1, 'a'), file('b', 1, 'b')];
  const st = C.applyClick({ selected: new Set(), anchor: null }, { items, path: 'b', shift: true });
  assert.deepStrictEqual(Array.from(st.selected), ['b']);
});

test('选择：Shift 点击保留 Ctrl 已有的其它选中项', () => {
  const items = [file('a', 1, 'a'), file('b', 1, 'b'), file('c', 1, 'c')];
  const st = C.applyClick({ selected: new Set(['c']), anchor: 'a' }, { items, path: 'b', shift: true, ctrl: true });
  assert.deepStrictEqual(Array.from(st.selected).sort(), ['a', 'b', 'c']);
});

test('选择：selectRange 支持反向区间', () => {
  assert.deepStrictEqual(C.selectRange(['a', 'b', 'c', 'd'], 'c', 'a'), ['a', 'b', 'c']);
  assert.deepStrictEqual(C.selectRange(['a', 'b', 'c', 'd'], 'a', 'c'), ['a', 'b', 'c']);
});

test('选择：selectAll 累加而非覆盖', () => {
  const items = [file('a', 1, 'a'), file('b', 1, 'b')];
  const st = C.selectAll({ selected: new Set(['x']), anchor: 'x' }, items);
  assert.deepStrictEqual(Array.from(st.selected).sort(), ['a', 'b', 'x']);
});

/* ---------------- 剪贴板 ---------------- */

test('剪贴板：复制与剪切状态可辨识', () => {
  const cp = C.clipSet('cut', 'ds1', ['a', 'b']);
  assert.ok(C.clipHas(cp));
  assert.ok(C.clipIsCut(cp));
  assert.strictEqual(C.clipIsCut(C.clipSet('copy', 'ds1', ['a'])), false);
  assert.strictEqual(C.clipHas(null), false);
  assert.deepStrictEqual(C.clipPaths(C.clipSet('copy', 'ds1', ['a', 'b'])), ['a', 'b']);
});

test('粘贴：目标已存在时自动改名，不静默覆盖', () => {
  const cp = C.clipSet('copy', 'ds', ['docs/a.txt']);
  const plan = C.planPaste(cp, 'backup', ['backup/a.txt']);
  assert.ok(plan.ok);
  assert.strictEqual(plan.ops.length, 1);
  assert.strictEqual(plan.ops[0].op, 'copy');
  assert.strictEqual(plan.ops[0].from, 'docs/a.txt');
  assert.strictEqual(plan.ops[0].to, 'backup/a (1).txt');
});

test('粘贴：多次同名冲突时序号递增', () => {
  const cp = C.clipSet('copy', 'ds', ['a.txt']);
  const plan = C.planPaste(cp, 'd', ['d/a.txt', 'd/a (1).txt']);
  assert.strictEqual(plan.ops[0].to, 'd/a (2).txt');
});

test('粘贴：剪切到同一目录视为无操作', () => {
  const cp = C.clipSet('cut', 'ds', ['docs/a.txt']);
  const plan = C.planPaste(cp, 'docs', []);
  assert.strictEqual(plan.ok, false);
  assert.strictEqual(plan.ops.length, 0);
});

test('粘贴：复制到同一目录允许（生成副本）', () => {
  const cp = C.clipSet('copy', 'ds', ['docs/a.txt']);
  const plan = C.planPaste(cp, 'docs', []);
  assert.ok(plan.ok);
  assert.strictEqual(plan.ops[0].to, 'docs/a (1).txt');
});

test('粘贴：拒绝粘贴到自身或其子目录', () => {
  const cp = C.clipSet('copy', 'ds', ['docs/sub']);
  const plan = C.planPaste(cp, 'docs/sub/inner', []);
  assert.strictEqual(plan.ok, false);
  assert.match(plan.reason, /自身|子目录/);
});

test('粘贴：空剪贴板给出明确原因', () => {
  const plan = C.planPaste(null, 'd', []);
  assert.strictEqual(plan.ok, false);
  assert.match(plan.reason, /空/);
});

test('粘贴：剪切产生 move 操作，复制产生 copy 操作', () => {
  assert.strictEqual(C.planPaste(C.clipSet('copy', 'ds', ['a.txt']), 'd', []).ops[0].op, 'copy');
  assert.strictEqual(C.planPaste(C.clipSet('cut', 'ds', ['a.txt']), 'd', []).ops[0].op, 'move');
});

test('粘贴：bumpName 处理无扩展名与多级扩展名', () => {
  assert.strictEqual(C.bumpName('a.txt', 1), 'a (1).txt');
  assert.strictEqual(C.bumpName('a', 2), 'a (2)');
  assert.strictEqual(C.bumpName('archive.tar.gz', 1), 'archive.tar (1).gz');
});

/* ---------------- 批量操作 ---------------- */

test('批量：planBatch 去重且保留顺序', () => {
  const plan = C.planBatch('delete', [file('a', 1, 'x/a'), file('a2', 1, 'x/a'), file('b', 1, 'x/b')]);
  assert.strictEqual(plan.count, 2);
  assert.deepStrictEqual(plan.targets.map(t => t.path), ['x/a', 'x/b']);
});

test('批量：planBatch 接受纯路径数组', () => {
  const plan = C.planBatch('copy', ['a', 'b']);
  assert.deepStrictEqual(plan.targets.map(t => t.path), ['a', 'b']);
  assert.strictEqual(plan.targets[0].name, 'a');
});

/* ---------------- 右键菜单 ---------------- */

test('菜单：单选文件时提供预览/下载/版本，不提供粘贴', () => {
  const m = C.buildMenu({ multi: false, isDir: false, readonly: false, hasClipboard: false });
  const ids = m.filter(x => !x.divider).map(x => x.id);
  assert.ok(ids.includes('open'));
  assert.ok(ids.includes('download'));
  assert.ok(ids.includes('versions'));
  assert.ok(ids.includes('createVersion'));
  assert.ok(!ids.includes('paste'), '文件上不出现"粘贴到此处"');
  assert.strictEqual(m.find(x => x.id === 'open').label, '预览');
});

test('菜单：单选目录时提供打开与粘贴到此处', () => {
  const m = C.buildMenu({ multi: false, isDir: true, readonly: false, hasClipboard: true });
  const ids = m.filter(x => !x.divider).map(x => x.id);
  assert.strictEqual(m.find(x => x.id === 'open').label, '打开');
  assert.ok(ids.includes('paste'));
  assert.ok(!ids.includes('versions'), '目录没有版本历史');
  assert.ok(!ids.includes('createVersion'));
});

test('菜单：多选时不提供重命名与版本', () => {
  const m = C.buildMenu({ multi: true, isDir: false, readonly: false, hasClipboard: false });
  const ids = m.filter(x => !x.divider).map(x => x.id);
  assert.ok(!ids.includes('rename'));
  assert.ok(!ids.includes('versions'));
  assert.ok(ids.includes('delete'));
});

test('菜单：只读目录下剪切与删除被禁用', () => {
  const m = C.buildMenu({ multi: false, isDir: true, readonly: true, hasClipboard: true });
  const cut = m.find(x => x.id === 'cut');
  const del = m.find(x => x.id === 'delete');
  const paste = m.find(x => x.id === 'paste');
  assert.ok(cut.disabled, '只读目录不能剪切');
  assert.ok(del.disabled, '只读目录不能删除');
  assert.ok(paste.disabled);
});

test('菜单：剪贴板为空时"粘贴到此处"禁用并给出提示', () => {
  const m = C.buildMenu({ multi: false, isDir: true, readonly: false, hasClipboard: false });
  const p = m.find(x => x.id === 'paste');
  assert.ok(p.disabled);
  assert.match(p.hint, /剪贴板为空/);
});

test('菜单：删除项标记为危险操作', () => {
  const m = C.buildMenu({ multi: false, isDir: false, readonly: false });
  assert.ok(m.find(x => x.id === 'delete').danger);
  assert.strictEqual(m.find(x => x.id === 'rename').danger, false);
});

test('菜单：结构以分隔线组织，且条目 id 唯一', () => {
  const m = C.buildMenu({ multi: true, isDir: false, readonly: false, hasClipboard: true });
  const ids = m.filter(x => !x.divider).map(x => x.id);
  assert.strictEqual(new Set(ids).size, ids.length, '菜单 id 不允许重复');
  assert.ok(m.some(x => x.divider), '菜单应包含分组分隔线');
});

/* ---------------- 条目语义 ---------------- */

test('条目：目录判定与预览类型识别', () => {
  assert.ok(C.isDir(dir('d', 'd')));
  assert.strictEqual(C.isDir(file('f')), false);
  assert.strictEqual(C.previewKind(dir('d', 'd')), 'none');
  assert.strictEqual(C.previewKind(file('a.png')), 'image');
  assert.strictEqual(C.previewKind(file('a.JPG')), 'image', '扩展名大小写不敏感');
  assert.strictEqual(C.previewKind(file('a.md')), 'text');
  assert.strictEqual(C.previewKind(file('a.bin')), 'none');
});

test('条目：目录大小按 0 计，避免排序时被误判', () => {
  assert.strictEqual(C.sizeOf(dir('d', 'd')), 0);
  assert.strictEqual(C.sizeOf(file('f', 42)), 42);
});

test('条目：扩展名提取对无扩展名与隐藏文件安全', () => {
  assert.strictEqual(C.extOf('a.txt'), 'txt');
  assert.strictEqual(C.extOf('a'), '');
  assert.strictEqual(C.extOf('.bashrc'), '');
  assert.strictEqual(C.extOf('archive.tar.gz'), 'gz');
});
