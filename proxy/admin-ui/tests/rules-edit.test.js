// Run with `node --test` in the directory above; no package is needed (Node 22.7 or later reads these as modules).
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { LIMITS } from '../js/waf/import.js';
import { eolOf, toLf, withEol } from '../js/waf/files.js';
import { DIFF_D_MAX, DIFF_FILE_LINES, DIFF_PANEL_LINES, diffFiles, diffLines } from '../js/waf/edit/diff.js';
import { Api, ApiError } from '../js/api.js';
import { CRS_SETUP, EDIT_MAX, RuleDraft, forgetRuleDraft, frameOf, heldRuleDraft, holdRuleDraft, startProblem } from '../js/waf/edit/draft.js';
import { saved, sendSaving } from '../js/waf/edit/save.js';

const lines = (count, prefix) => Array.from({ length: count }, (_, at) => `${prefix}${at}`).join('\n') + '\n';
const shown = (diff) => diff.hunks.map((hunk) => hunk.lines.map((line) => `${{ context: ' ', add: '+', remove: '-' }[line.kind]}${line.text}`));

// ---- the difference of two texts ----

test('an equal text has no difference, a line that is added, dropped or changed is one, and the line ends count only as they are', () => {
  assert.equal(diffLines('a\nb\nc\n', 'a\nb\nc\n').hunks.length, 0);
  assert.deepEqual(shown(diffLines('a\nb\nc\nd\n', 'a\nb\nx\nc\nd\n')), [[' a', ' b', '+x', ' c', ' d']]);
  assert.deepEqual(shown(diffLines('a\nb\nc\n', 'a\nc\n')), [[' a', '-b', ' c']]);
  const changed = diffLines('a\nb\nc\n', 'a\nB\nc\n');
  assert.deepEqual([changed.added, changed.removed, changed.coarse, changed.hunks[0].oldStart, changed.hunks[0].newStart], [1, 1, false, 1, 1]);
  // Lines that both texts begin and end with are left out, and the context is the three lines around a change.
  const big = lines(100, 'l');
  const edit = diffLines(big, big.replace('l50\n', 'changed\n'));
  assert.deepEqual(shown(edit), [[' l47', ' l48', ' l49', '-l50', '+changed', ' l51', ' l52', ' l53']]);
  assert.equal(edit.hunks[0].oldStart, 48);
  assert.deepEqual(shown(diffLines('', 'x\ny\n')), [['+x', '+y']]);
  assert.deepEqual(shown(diffLines('x\ny\n', '')), [['-x', '-y']]);
  assert.equal(diffLines('', '').hunks.length, 0);
  // CRLF and LF are the same line end.
  assert.equal(diffLines('a\r\nb\r\n', 'a\nb\n').hunks.length, 0);
  // A last line without a line feed is not the same as one with it, so the difference of only that is a change.
  const eol = diffLines('a\nb', 'a\nb\n');
  assert.deepEqual([eol.added, eol.removed], [1, 1]);
  assert.deepEqual(eol.hunks[0].lines.map((line) => [line.kind, line.text, line.bare]), [['context', 'a', false], ['remove', 'b', true], ['add', 'b', false]]);
});

test('a change of more than the most lines is one block, and the lines that are shown have a limit', () => {
  const half = DIFF_D_MAX / 2;
  // `half` lines that are all replaced are `DIFF_D_MAX` lines of difference; one more is over the limit.
  const within = diffLines(lines(half, 'a'), lines(half, 'b'), { shown: Infinity });
  assert.deepEqual([within.coarse, within.added, within.removed], [false, half, half]);
  const over = diffLines(lines(half + 1, 'a'), lines(half + 1, 'b'), { shown: Infinity });
  assert.deepEqual([over.coarse, over.added, over.removed, over.hunks.length], [true, half + 1, half + 1, 1]);
  // The lines that are shown: the last one that fits, and the first that does not.
  const fits = diffLines(lines(DIFF_FILE_LINES, 'a'), '');
  assert.deepEqual([fits.removed, fits.hunks[0].lines.length, fits.cut], [DIFF_FILE_LINES, DIFF_FILE_LINES, false]);
  const cut = diffLines(lines(DIFF_FILE_LINES + 1, 'a'), '');
  assert.deepEqual([cut.removed, cut.hunks[0].lines.length, cut.cut], [DIFF_FILE_LINES + 1, DIFF_FILE_LINES, true]);
  // A panel shows no more than its lines, whatever the files are, and every file still counts its lines.
  const files = [1, 2, 3, 4].map((at) => ({ path: `rules/${at}.conf`, before: lines(DIFF_FILE_LINES, `f${at}-`), after: '' }));
  const all = diffFiles(files);
  assert.equal(all.reduce((sum, file) => sum + file.hunks.reduce((n, hunk) => n + hunk.lines.length, 0), 0), DIFF_PANEL_LINES);
  assert.deepEqual(all.map((file) => [file.removed, file.cut]), [[DIFF_FILE_LINES, false], [DIFF_FILE_LINES, false], [DIFF_FILE_LINES, false], [DIFF_FILE_LINES, true]]);
});

// ---- the draft ----

const SETUP = { path: CRS_SETUP, size: 40, sha256: 's0' };
const files = [
  SETUP,
  { path: 'crs/rules/REQUEST-901-INIT.conf', size: 100, sha256: 'c1' },
  { path: 'crs/rules/REQUEST-949-BLOCK.conf', size: 200, sha256: 'c2' },
  { path: 'crs/rules/example.data', size: 10, sha256: 'd1' },
  { path: 'rules/after.conf', size: 30, sha256: 'r2' },
  { path: 'rules/before.conf', size: 20, sha256: 'r1' },
  { path: 'rules/words.data', size: 5, sha256: 'r3' },
];
const detail = (patch = {}) => ({
  fingerprint: 'a'.repeat(64),
  mode: 'block',
  engine: 'coraza',
  made: 1,
  load: [CRS_SETUP, 'rules/before.conf', 'crs/rules/REQUEST-901-INIT.conf', 'crs/rules/REQUEST-949-BLOCK.conf', 'rules/after.conf'],
  files,
  routes: [{ host: 'admin.example.com', path: '/api/generations', action: 'bypass' }],
  ...patch,
});
const draftOf = (patch, session) => new RuleDraft({ detail: detail(patch), session });
const decoded = (put) => put.map(({ path, data }) => [path, Buffer.from(data, 'base64').toString()]);

test('a load order has the form of a CRS generation, or no draft is made of it', () => {
  const load = detail().load;
  assert.deepEqual(frameOf(load), { setup: true, before: ['rules/before.conf'], confs: ['crs/rules/REQUEST-901-INIT.conf', 'crs/rules/REQUEST-949-BLOCK.conf'], after: ['rules/after.conf'] });
  // Without a file of the CRS the rule files are in any order, and a CRS that is not loaded has no setup file.
  assert.deepEqual(frameOf(['rules/b.conf', 'rules/a.conf']).before, ['rules/b.conf', 'rules/a.conf']);
  const [setup, before, first, second, after] = load;
  for (const other of [[before, setup, first, second], [setup, first, after, second], [setup, second, first], [setup, 'rules/a/b'], [setup, 'crs/rules/example.data']]) assert.equal(frameOf(other), null, other.join(' '));
  assert.equal(startProblem(detail()), null);
  assert.equal(startProblem(detail({ load: [before, setup] })), 'frame');
  assert.equal(startProblem(detail({ mode: 'unknown' })), 'unreadable');
  assert.equal(startProblem(detail({ load: ['rules/gone.conf'] })), 'unreadable');
});

test('a draft that was not changed has nothing to send, and an edit sends only what it changed', () => {
  const draft = draftOf();
  assert.equal(draft.changed, false);
  assert.deepEqual(draft.build(), { body: { base: 'a'.repeat(64) }, changes: [] });
  draft.fill('rules/before.conf', { encoding: 'utf8', data: '# before\n' });
  assert.equal(draft.write('rules/before.conf', '# before\n'), true);
  assert.equal(draft.changed, false);
  draft.write('rules/before.conf', '# changed\n');
  assert.equal(draft.changed, true);
  const built = draft.build();
  assert.deepEqual(Object.keys(built.body), ['base', 'put']);
  assert.deepEqual(decoded(built.body.put), [['rules/before.conf', '# changed\n']]);
  assert.deepEqual(built.changes, [{ area: 'file', action: 'change', path: 'rules/before.conf', before: 20, after: 10 }]);
  // The edit is given up by writing the text it began with.
  draft.write('rules/before.conf', '# before\n');
  assert.equal(draft.changed, false);
});

test('a file that is taken out is removed, and one that is put again with its name is put only', () => {
  const draft = draftOf();
  draft.remove('rules/after.conf');
  const removed = draft.build();
  // The load order is the base's without the file that is removed, so it is not sent.
  assert.deepEqual(removed.body, { base: 'a'.repeat(64), remove: ['rules/after.conf'] });
  draft.restore('rules/after.conf');
  assert.equal(draft.changed, false);
  draft.remove('rules/after.conf');
  assert.deepEqual(draft.add({ name: 'after.conf', placement: 'after', text: 'again\n' }), { ok: true });
  const again = draft.build().body;
  assert.deepEqual(Object.keys(again), ['base', 'put']);
  assert.deepEqual(decoded(again.put), [['rules/after.conf', 'again\n']]);
  // The same name twice, and a name that a bundle does not hold, are refused when they are added.
  assert.deepEqual(draft.add({ name: 'after.conf', placement: 'after' }), { ok: false, code: 'twice' });
  assert.deepEqual(draft.add({ name: '.hidden', placement: 'after' }), { ok: false, code: 'name' });
  assert.deepEqual(draft.add({ name: 'a/b', placement: 'after' }), { ok: false, code: 'name' });
  // A file that is taken out and that is not loaded any more leaves the order in two steps, and the order is sent.
  draft.remove('rules/before.conf');
  draft.place('rules/after.conf', 'off');
  assert.deepEqual(draft.build().body.load, [CRS_SETUP, 'crs/rules/REQUEST-901-INIT.conf', 'crs/rules/REQUEST-949-BLOCK.conf']);
});

test('a new rule file is loaded where it is placed, and a data file is put and not loaded', () => {
  const draft = draftOf();
  draft.add({ name: 'early.conf', placement: 'before', text: 'a\n' });
  draft.add({ name: 'late.conf', placement: 'after', text: 'b\n' });
  draft.add({ name: 'list.data', placement: 'off', text: 'c\n' });
  const { body } = draft.build();
  assert.deepEqual(body.load, [CRS_SETUP, 'rules/before.conf', 'rules/early.conf', 'crs/rules/REQUEST-901-INIT.conf', 'crs/rules/REQUEST-949-BLOCK.conf', 'rules/after.conf', 'rules/late.conf']);
  assert.deepEqual(decoded(body.put).map(([path]) => path), ['rules/early.conf', 'rules/late.conf', 'rules/list.data']);
  assert.equal(frameOf(body.load) !== null, true);
  // The order that is sent is the form of a CRS generation whatever the user did: files are moved among their own place, the CRS is turned on and off.
  draft.move('rules/late.conf', -1);
  draft.toggle('crs/rules/REQUEST-901-INIT.conf', false);
  draft.place('rules/before.conf', 'after');
  assert.deepEqual(draft.build().body.load, [CRS_SETUP, 'rules/early.conf', 'crs/rules/REQUEST-949-BLOCK.conf', 'rules/late.conf', 'rules/after.conf', 'rules/before.conf']);
  assert.equal(frameOf(draft.build().body.load) !== null, true);
  // Without a CRS in the order there are no places before and after it.
  const bare = draftOf({ load: ['rules/before.conf'], files: files.slice(4) });
  assert.deepEqual(bare.placements(), ['before', 'off']);
  assert.equal(bare.place('rules/after.conf', 'after'), false);
  assert.equal(bare.toggle('crs/rules/REQUEST-901-INIT.conf', false), false);
});

test('the routes and the mode are sent only when they changed, and an empty list is sent', () => {
  const draft = draftOf();
  draft.setRows([{ host: 'admin.example.com', path: ' /api/generations ' }]);
  assert.equal(draft.changed, false);
  draft.setRows([{ host: '', path: '' }]);
  assert.deepEqual(draft.build().body.routes, []);
  draft.setRows([{ host: 'admin.example.com', path: '/api/generations' }, { host: '', path: '/x' }]);
  assert.deepEqual(draft.build().body.routes, [{ host: 'admin.example.com', path: '/api/generations', action: 'bypass' }, { path: '/x', action: 'bypass' }]);
  draft.setRows([{ host: 'h.example.com', path: '' }]);
  assert.deepEqual(draft.build().faults, [{ code: 'route', at: 0 }]);
  // The mode: not sent while it is the base's, and sent in either direction when it is not.
  const modes = (mode, detect) => {
    const one = draftOf({ mode });
    one.setDetectOnly(detect);
    return one.build().body.detect_only;
  };
  assert.deepEqual([modes('block', false), modes('block', true), modes('detect', true), modes('detect', false)], [undefined, true, undefined, false]);
});

test('a file that was not changed keeps its line ends, and one that was changed is written with them', () => {
  assert.deepEqual(['', 'a', 'a\nb\n', 'a\r\nb\r\n', 'a\r\nb\n', 'a\rb', 'a\r'].map(eolOf), ['none', 'none', 'lf', 'crlf', 'mixed', 'cr', 'cr']);
  assert.equal(toLf('a\r\nb\r\n'), 'a\nb\n');
  assert.equal(withEol('a\nb\n', 'crlf'), 'a\r\nb\r\n');
  assert.equal(withEol('a\nb\n', 'mixed'), 'a\nb\n');
  assert.equal(withEol('a\nb\n', 'lf'), 'a\nb\n');
  const crlf = 'SecRule A "@rx x" "id:1"\r\nSecRule B "@rx y" "id:2"\r\n';
  const draft = draftOf();
  draft.fill('rules/before.conf', { encoding: 'utf8', data: crlf });
  // A text area gives LF, so a file that was not touched reads the same as the one with CRLF.
  draft.write('rules/before.conf', toLf(crlf));
  assert.equal(draft.changed, false);
  draft.write('rules/before.conf', `${toLf(crlf)}# more\n`);
  assert.deepEqual(decoded(draft.build().body.put), [['rules/before.conf', `${crlf}# more\r\n`]]);
  const mixed = draftOf();
  mixed.fill('rules/before.conf', { encoding: 'utf8', data: 'a\r\nb\n' });
  mixed.write('rules/before.conf', 'a\nb\nc\n');
  assert.deepEqual(decoded(mixed.build().body.put), [['rules/before.conf', 'a\nb\nc\n']]);
  // A file with a CR that no LF follows, with a NUL, or that is not UTF-8 is read and not changed.
  for (const [data, encoding, lock] of [['a\rb', 'utf8', 'cr'], ['a\0b', 'utf8', 'nul'], ['AAEC', 'base64', null]]) {
    const locked = draftOf();
    locked.fill('rules/before.conf', { encoding, data });
    assert.equal(locked.write('rules/before.conf', 'new'), false, data);
    assert.equal(locked.file('rules/before.conf').lock, lock);
  }
  // A file that is over what a text area is given is read and not changed.
  const large = draftOf({ files: files.map((file) => (file.path === 'rules/before.conf' ? { ...file, size: EDIT_MAX + 1 } : file)) });
  assert.equal(large.canEdit(large.file('rules/before.conf')), false);
});

test('the limits of the files are counted before the body is sent, at the limit and one past it', () => {
  const rule = (at, size = 1) => ({ path: `rules/f${String(at).padStart(3, '0')}.conf`, size, sha256: `x${at}` });
  const many = Array.from({ length: LIMITS.files - 1 }, (_, at) => rule(at));
  const crowded = () => draftOf({ files: many, load: many.map((file) => file.path) });
  const full = crowded();
  assert.deepEqual(full.add({ name: 'last.conf', placement: 'before', text: 'x' }), { ok: true });
  assert.equal(full.build().faults, undefined);
  full.add({ name: 'one-too-many.conf', placement: 'before', text: 'x' });
  // The order that is sent has the same files, and the API takes no more than the most of them.
  assert.deepEqual(full.build().faults, [{ code: 'count' }, { code: 'many' }]);
  // A file of 2 MiB is the most; and 8 MiB is the most for all the files.
  const size = LIMITS.file;
  const heavy = draftOf({ files: [rule(1, size), rule(2, size), rule(3, size)], load: ['rules/f001.conf', 'rules/f002.conf', 'rules/f003.conf'] });
  heavy.add({ name: 'big.conf', placement: 'before', text: 'x'.repeat(size) });
  assert.equal(heavy.build().faults, undefined);
  heavy.add({ name: 'one-more.conf', placement: 'before', text: 'x' });
  assert.deepEqual(heavy.build().faults, [{ code: 'total' }]);
  heavy.remove('rules/one-more.conf');
  heavy.remove('rules/big.conf');
  heavy.add({ name: 'big.conf', placement: 'before', text: 'x'.repeat(size + 1) });
  assert.deepEqual(heavy.build().faults, [{ code: 'size', path: 'rules/big.conf' }, { code: 'total' }]);
});

test('a saving gives up the draft only if it was not changed while the request went, and a session that ended keeps nothing', async () => {
  // The page asks before it is left while the draft has a change; this stands in for the page.
  globalThis.addEventListener = () => {};
  globalThis.removeEventListener = () => {};
  const answer = { fingerprint: 'b'.repeat(64), result: 'created', trial: { passed: true, accepted: [] } };
  const send = async (call, edit) => {
    const draft = draftOf();
    holdRuleDraft(draft);
    draft.add({ name: 'new.conf', placement: 'after', text: 'x\n' });
    const revision = draft.revision;
    const api = {
      call: async () => {
        edit?.(draft);
        return call();
      },
    };
    const sent = await sendSaving({ api, refreshStatus() {} }, { base: draft.base }, 'edit', { draft, revision });
    return { draft, sent, end: saved.take() };
  };
  const ok = await send(async () => answer);
  assert.deepEqual([ok.sent, heldRuleDraft(), ok.end.kept], [true, null, false]);
  const edited = await send(async () => answer, (draft) => draft.add({ name: 'later.conf', placement: 'after', text: 'y\n' }));
  assert.deepEqual([edited.sent, heldRuleDraft() === edited.draft, edited.end.kept], [true, true, true]);
  forgetRuleDraft();
  const lost = await send(async () => {
    throw new ApiError('session', 401, 'unauthorized');
  });
  assert.deepEqual([lost.sent, lost.end], [false, null]);
  forgetRuleDraft();
});

test('a saving that was sent before the session ended gives nothing to the next sign-in', async () => {
  globalThis.addEventListener = () => {};
  globalThis.removeEventListener = () => {};
  const answered = (status, body) => ({ status, headers: { get: (name) => (name.toLowerCase() === 'content-type' ? 'application/json' : null) }, json: async () => body });
  let open;
  const gate = new Promise((resolve) => {
    open = resolve;
  });
  const names = ['ola', 'bo'];
  const refused = { error: 'the trial failed', trial: { passed: false, failure: 'probe: blocked by rule 1 in phase 2, status 403', accepted: [] } };
  const api = new Api(async (path) => {
    if (path === '/api/login') return answered(200, { name: names.shift(), role: 'operator', csrf: 'token', mfa: 'off' });
    if (path === '/api/logout') return answered(200, {});
    await gate;
    return answered(422, refused);
  });
  await api.call('POST', '/api/login', {}, { auth: false });
  const draft = draftOf();
  holdRuleDraft(draft);
  draft.add({ name: 'new.conf', placement: 'after', text: 'x\n' });
  const sending = sendSaving({ api, refreshStatus() {} }, { base: draft.base }, 'edit', { draft, revision: draft.revision });
  await api.logout();
  await api.call('POST', '/api/login', {}, { auth: false });
  open();
  // The refusal of the saving of the user who signed out is not kept for the screen of the user who signed in.
  assert.equal(await sending, false);
  assert.equal(saved.take(), null);
  forgetRuleDraft();
});
